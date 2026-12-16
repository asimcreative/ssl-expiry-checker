import { setTimeout as delay } from 'node:timers/promises';
import { describeError } from './check.js';
import { DEFAULT_USER_AGENT } from './config.js';
import { redact } from './logger.js';

/**
 * A message handed to notifiers:
 * {
 *   kind: 'alert' | 'summary' | 'test',
 *   title: string,          one line
 *   text: string,           plain text body
 *   monospace?: boolean,    render the body as a code block (tables)
 *   data?: object           structured payload for the generic webhook
 * }
 */

export const LIMITS = { telegram: 4096, discord: 2000, slack: 39000 };

export function truncate(text, max) {
  if (text.length <= max) return text;
  const suffix = '\n... (truncated)';
  return text.slice(0, Math.max(0, max - suffix.length)) + suffix;
}

const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escapeSlack = escapeHtml; // Slack requires exactly &, < and > to be escaped.

export class NotifyError extends Error {
  constructor(message, { status, body } = {}) {
    super(message);
    this.name = 'NotifyError';
    this.status = status;
    this.body = body;
  }
}

/** POSTs JSON and throws NotifyError on network errors, timeouts and non-2xx responses. */
export async function postJson(url, payload, { headers = {}, timeoutMs = 10000, fetchImpl = fetch } = {}) {
  let res;
  try {
    res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': DEFAULT_USER_AGENT, ...headers },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err?.name === 'TimeoutError') throw new NotifyError(`timed out after ${timeoutMs} ms`);
    throw new NotifyError(describeError(err.cause ?? err));
  }
  const body = await res.text().catch(() => '');
  if (!res.ok) {
    const snippet = body ? `: ${body.slice(0, 200).replace(/\s+/g, ' ')}` : '';
    throw new NotifyError(`HTTP ${res.status}${snippet}`, { status: res.status, body });
  }
  return { status: res.status, body };
}

// --- payload builders (pure, exported for tests) ---------------------------

export function telegramPayload(cfg, message) {
  const budget = LIMITS.telegram - 200; // room for markup and escaping growth
  const body = escapeHtml(truncate(message.text, budget));
  const text = `<b>${escapeHtml(message.title)}</b>\n${message.monospace ? `<pre>${body}</pre>` : body}`;
  const payload = { chat_id: cfg.chatId, text, parse_mode: 'HTML', disable_web_page_preview: true };
  if (cfg.messageThreadId !== undefined) payload.message_thread_id = cfg.messageThreadId;
  if (cfg.disableNotification) payload.disable_notification = true;
  return payload;
}

export function slackPayload(cfg, message) {
  const body = escapeSlack(truncate(message.text, LIMITS.slack));
  return { text: `*${escapeSlack(message.title)}*\n${message.monospace ? '```\n' + body + '\n```' : body}` };
}

export function discordPayload(cfg, message) {
  const head = `**${message.title}**\n`;
  const wrap = message.monospace ? ['```\n', '\n```'] : ['', ''];
  const room = LIMITS.discord - head.length - wrap[0].length - wrap[1].length;
  const payload = {
    content: head + wrap[0] + truncate(message.text, room) + wrap[1],
    allowed_mentions: { parse: [] },
  };
  if (cfg.username) payload.username = cfg.username;
  return payload;
}

export function webhookPayload(cfg, message, now = Date.now()) {
  return {
    source: 'ssl-expiry-checker',
    kind: message.kind,
    title: message.title,
    text: message.text,
    data: message.data ?? null,
    sentAt: new Date(now).toISOString(),
  };
}

// --- notifier factories ----------------------------------------------------

function parseTelegram(body) {
  try {
    return JSON.parse(body);
  } catch {
    return null;
  }
}

export function createNotifier(cfg, { fetchImpl = fetch, stream = process.stdout } = {}) {
  const opts = { timeoutMs: cfg.timeoutMs ?? 10000, fetchImpl };
  switch (cfg.type) {
    case 'console':
      return {
        name: 'console',
        async send(message) {
          stream.write(`[${message.title}]\n${message.text}\n\n`);
        },
      };
    case 'telegram':
      return {
        name: 'telegram',
        async send(message) {
          const url = `${cfg.apiBase}/bot${cfg.botToken}/sendMessage`;
          let res;
          try {
            res = await postJson(url, telegramPayload(cfg, message), opts);
          } catch (err) {
            // Telegram explains failures in a JSON "description"; surface it.
            const description = parseTelegram(err.body)?.description;
            if (err.status && description) throw new NotifyError(`HTTP ${err.status}: ${description}`);
            throw err;
          }
          const parsed = parseTelegram(res.body);
          if (parsed && parsed.ok === false) throw new NotifyError(parsed.description || 'Telegram returned ok=false');
        },
      };
    case 'slack':
      return { name: 'slack', send: (message) => postJson(cfg.webhookUrl, slackPayload(cfg, message), opts) };
    case 'discord':
      return { name: 'discord', send: (message) => postJson(cfg.webhookUrl, discordPayload(cfg, message), opts) };
    case 'webhook':
      return {
        name: 'webhook',
        send: (message) => postJson(cfg.url, webhookPayload(cfg, message), { ...opts, headers: cfg.headers }),
      };
    default:
      throw new Error(`unknown notifier type ${cfg.type}`);
  }
}

/**
 * Sends a message through every notifier in parallel. Each failed delivery is
 * retried once; failures are logged (redacted) and never thrown.
 */
export async function notifyAll(notifiers, message, { logger, retryDelayMs = 1500, sleep = delay } = {}) {
  const outcomes = await Promise.all(
    notifiers.map(async (n) => {
      for (let attempt = 1; attempt <= 2; attempt++) {
        try {
          await n.send(message);
          return { name: n.name, ok: true };
        } catch (err) {
          if (attempt === 2) {
            const error = redact(err.message, logger?.secrets);
            logger?.error(`${n.name} notification failed: ${error}`);
            return { name: n.name, ok: false, error };
          }
          await sleep(retryDelayMs);
        }
      }
      return { name: n.name, ok: false };
    }),
  );
  return {
    sent: outcomes.filter((o) => o.ok).map((o) => o.name),
    failed: outcomes.filter((o) => !o.ok),
  };
}
