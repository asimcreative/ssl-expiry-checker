import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { formatDigest } from '../src/digest.js';
import { evaluate, DAY_MS } from '../src/evaluate.js';
import { createNotifier, notifyAll, telegramPayload, slackPayload, discordPayload, webhookPayload, LIMITS } from '../src/notifiers.js';
import { createLogger, redact } from '../src/logger.js';
import { validateConfig, collectSecrets } from '../src/config.js';
import { startPlainServer } from './helpers.js';

const TOKEN = '222333444:AAFakeTokenForSslTests_abcdefghijklmno';
const NOW = Date.parse('2026-12-16T12:00:00Z');
const opts = { warnDays: 21, criticalDays: 7, now: NOW };

function cert(label, days, extra = {}) {
  return evaluate(
    {
      target: { host: label, port: 443, label, ...extra.target },
      error: null,
      certificate: { subject: label, issuer: "Let's Encrypt", san: [label], validFrom: '2026-10-01T00:00:00.000Z', validTo: new Date(NOW + days * DAY_MS).toISOString() },
      authorized: true,
      authorizationError: null,
      hostnameMatch: true,
      verifiedName: label,
      ...extra.result,
    },
    opts,
  );
}

const results = [
  cert('fine.example', 80),
  cert('soon.example', 12),
  cert('urgent.example', 2),
  evaluate({ target: { host: 'gone.example', port: 443, label: 'gone.example' }, error: 'DNS lookup failed (host not found) (ENOTFOUND)' }),
  cert('<b>tricky</b>.example', 200, { result: { hostnameMatch: false, hostnameError: 'cert is for other.example' } }),
];

function sink() {
  let text = '';
  return {
    stream: new Writable({
      write(c, _e, cb) {
        text += c;
        cb();
      },
    }),
    text: () => text,
  };
}

test('no digest when every certificate is fine', () => {
  assert.equal(formatDigest([results[0]], opts), null);
});

test('digest lists problems worst first, with counts in the title', () => {
  const msg = formatDigest(results, opts);
  assert.equal(msg.kind, 'digest');
  assert.equal(msg.title, 'SSL certificates: 2 critical, 1 error, 1 warning (of 5 domains)');
  const blocks = msg.text.split('\n\n');
  assert.match(blocks[0], /^ERROR  gone\.example\n  - DNS lookup failed/);
  assert.match(blocks[1], /^CRITICAL  urgent\.example\n  - Expires in 2 days \(2026-12-18\)\n  Issuer: Let's Encrypt, expires 2026-12-18$/);
  assert.match(blocks[2], /^CRITICAL  <b>tricky<\/b>\.example\n  - Host name mismatch: cert is for other\.example/);
  assert.match(blocks[3], /^WARNING  soon\.example\n  - Expires in 12 days/);
  assert.equal(blocks[4], 'Thresholds: warning at 21 days, critical at 7 days. 1 of 5 OK. Checked 2026-12-16.');
  assert.ok(!msg.text.includes('fine.example'));
  assert.equal(msg.data.problems.length, 4);
  assert.deepEqual(msg.data.summary, { total: 5, ok: 1, warning: 1, critical: 2, error: 1 });
});

test('digest uses names when given', () => {
  const msg = formatDigest([cert('a.example', 3, { target: { name: 'Client A' } })], opts);
  assert.match(msg.text, /^CRITICAL  Client A \(a\.example\)/);
  assert.equal(msg.title, 'SSL certificates: 1 critical (of 1 domain)');
});

test('payloads: telegram HTML is escaped, slack escaped, discord bounded, webhook structured', () => {
  const msg = formatDigest(results, opts);
  const tg = telegramPayload({ chatId: '-100' }, msg);
  assert.equal(tg.parse_mode, 'HTML');
  assert.equal(tg.chat_id, '-100');
  assert.ok(tg.text.includes('&lt;b&gt;tricky&lt;/b&gt;'));
  assert.ok(!tg.text.includes('<b>tricky'));
  assert.ok(tg.text.startsWith('<b>SSL certificates: '));

  assert.ok(slackPayload({}, msg).text.includes('&lt;b&gt;tricky'));

  const big = { ...msg, text: msg.text.repeat(50) };
  const dc = discordPayload({}, big);
  assert.ok(dc.content.length <= LIMITS.discord);
  assert.deepEqual(dc.allowed_mentions, { parse: [] });

  const wh = webhookPayload({}, msg, NOW);
  assert.equal(wh.source, 'ssl-expiry-checker');
  assert.equal(wh.kind, 'digest');
  assert.equal(wh.data.problems[0].target, 'gone.example');
});

let server;
before(async () => {
  server = await startPlainServer((req, res) => {
    if (req.url.startsWith('/bad/')) {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error_code: 400, description: 'Bad Request: chat not found' }));
    } else if (req.url === '/discord-down') {
      res.writeHead(503);
      res.end('unavailable');
    } else {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    }
  });
});
after(() => server.close());

test('delivers to every notifier over HTTP', async () => {
  const cfg = validateConfig({
    notifiers: [
      { type: 'telegram', botToken: TOKEN, chatId: '7', apiBase: server.url },
      { type: 'slack', webhookUrl: `${server.url}/slack` },
      { type: 'discord', webhookUrl: `${server.url}/discord` },
      { type: 'webhook', url: `${server.url}/hook`, headers: { Authorization: 'Bearer abcdef' } },
    ],
  });
  const outcome = await notifyAll(cfg.notifiers.map((n) => createNotifier(n)), formatDigest(results, opts), {});
  assert.deepEqual(outcome.sent, ['telegram', 'slack', 'discord', 'webhook']);
  const paths = server.requests.map((r) => r.url);
  assert.ok(paths.includes(`/bot${TOKEN}/sendMessage`));
  const hook = server.requests.find((r) => r.url === '/hook');
  assert.equal(hook.headers.authorization, 'Bearer abcdef');
  assert.equal(JSON.parse(hook.body).kind, 'digest');
});

test('failed deliveries are logged without tokens or webhook URLs', async () => {
  const discordUrl = `${server.url}/discord-down`;
  const cfg = validateConfig({
    notifiers: [
      { type: 'telegram', botToken: TOKEN, chatId: '7', apiBase: `${server.url}/bad` },
      { type: 'discord', webhookUrl: discordUrl },
    ],
  });
  const log = sink();
  const logger = createLogger({ secrets: collectSecrets(cfg.notifiers), stream: log.stream });
  const outcome = await notifyAll(cfg.notifiers.map((n) => createNotifier(n)), formatDigest(results, opts), { logger, retryDelayMs: 0 });
  assert.equal(outcome.failed.length, 2);
  const text = log.text();
  assert.match(text, /telegram notification failed: HTTP 400: Bad Request: chat not found/);
  assert.match(text, /discord notification failed: HTTP 503/);
  assert.ok(!text.includes(TOKEN));
  assert.ok(!text.includes(discordUrl));
});

test('console notifier and redaction patterns', async () => {
  const out = sink();
  await createNotifier({ type: 'console' }, { stream: out.stream }).send({ title: 'T', text: 'body' });
  assert.equal(out.text(), '[T]\nbody\n\n');
  assert.ok(!redact(`https://api.telegram.org/bot${TOKEN}/sendMessage`).includes(TOKEN));
});
