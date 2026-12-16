/**
 * Logging that can never leak credentials: every message is passed through
 * redact() with the secrets collected from the config, plus generic patterns
 * for Telegram bot tokens and Slack/Discord webhook URLs.
 */

const PATTERNS = [
  [/bot\d{5,}:[A-Za-z0-9_-]{20,}/g, 'bot[REDACTED]'],
  [/\b\d{6,}:[A-Za-z0-9_-]{30,}\b/g, '[REDACTED]'],
  [/https:\/\/hooks\.slack\.com\/[^\s"'<>]+/g, 'https://hooks.slack.com/[REDACTED]'],
  [/https:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s"'<>]+/g, 'https://discord.com/api/webhooks/[REDACTED]'],
];

export function redact(text, secrets = []) {
  let out = String(text);
  const sorted = [...secrets].filter((s) => typeof s === 'string' && s.length > 0).sort((a, b) => b.length - a.length);
  for (const secret of sorted) out = out.split(secret).join('[REDACTED]');
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return out;
}

/**
 * @param {object} [opts]
 * @param {string[]} [opts.secrets]
 * @param {NodeJS.WritableStream} [opts.stream]  defaults to stderr so stdout stays clean for --json
 * @param {boolean} [opts.quiet]                 hide info messages
 */
export function createLogger({ secrets = [], stream = process.stderr, quiet = false } = {}) {
  const write = (level, msg) => stream.write(`${level}${redact(msg, secrets)}\n`);
  return {
    secrets,
    info: (msg) => {
      if (!quiet) write('', msg);
    },
    warn: (msg) => write('warning: ', msg),
    error: (msg) => write('error: ', msg),
  };
}
