import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateConfig, loadConfig, ConfigError, collectSecrets } from '../src/config.js';

const TOKEN = '123456789:AAH-test_token_value_abcdefghijklmnop';

function errorsOf(fn) {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof ConfigError, `expected ConfigError, got ${err}`);
    return err.errors.join('\n');
  }
  assert.fail('expected a ConfigError');
}

test('empty config gets defaults', () => {
  const cfg = validateConfig({});
  assert.deepEqual(cfg.options, {
    warnDays: 21,
    criticalDays: 7,
    port: 443,
    timeoutMs: 10000,
    concurrency: 10,
    timezone: 'UTC',
    ignoreChainErrors: false,
  });
  assert.deepEqual(cfg.domains, []);
  assert.deepEqual(cfg.notifiers, []);
  assert.equal(cfg.ca, null);
});

test('reports every problem at once', () => {
  const all = errorsOf(() =>
    validateConfig({
      warnDays: 5,
      criticalDays: 10,
      timeoutMs: 5,
      timezone: 'Nowhere/City',
      domains: ['ok.example', 'bad host', { port: 1 }],
      notifiers: [{ type: 'sms' }, { type: 'discord' }, { type: 'telegram', botToken: 'nope', chatId: 1 }],
      warnDay: 3,
    }),
  );
  assert.match(all, /criticalDays \(10\) must not be greater than warnDays \(5\)/);
  assert.match(all, /timeoutMs: must be an integer 100-120000/);
  assert.match(all, /timezone: unknown IANA time zone/);
  assert.match(all, /domains\[1\]: invalid host name "bad host"/);
  assert.match(all, /domains\[2\]: target object needs a "host"/);
  assert.match(all, /notifiers\[0\]\.type: must be one of/);
  assert.match(all, /notifiers\[1\] \(discord\)\.webhookUrl: is required/);
  assert.match(all, /does not look like a bot token/);
  assert.match(all, /warnDay: unknown option/);
});

test('${VAR} expansion and missing variables', () => {
  const cfg = validateConfig(
    { notifiers: [{ type: 'telegram', botToken: '${TG}', chatId: '${CHAT}' }] },
    { env: { TG: TOKEN, CHAT: '-100' } },
  );
  assert.equal(cfg.notifiers[0].botToken, TOKEN);
  assert.equal(cfg.notifiers[0].apiBase, 'https://api.telegram.org');
  assert.match(errorsOf(() => validateConfig({ notifiers: [{ type: 'slack', webhookUrl: '${NOPE}' }] }, { env: {} })), /environment variable NOPE is not set/);
});

test('loadConfig resolves the CA path against the config directory', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'sec-config-'));
  try {
    const file = path.join(dir, 'ssl-check.json');
    await writeFile(file, JSON.stringify({ ca: 'certs/internal-ca.pem', domains: ['a.example'] }));
    const cfg = await loadConfig(file);
    assert.equal(cfg.ca, path.join(dir, 'certs', 'internal-ca.pem'));
    await writeFile(file, '{ nope');
    await assert.rejects(loadConfig(file), /config is not valid JSON/);
    await assert.rejects(loadConfig(path.join(dir, 'missing.json')), /config file not found/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('collectSecrets', () => {
  const secrets = collectSecrets([
    { type: 'telegram', botToken: TOKEN },
    { type: 'slack', webhookUrl: 'https://hooks.slack.com/services/T/B/X' },
    { type: 'webhook', url: 'https://hooks.example/x', headers: { Authorization: 'Bearer abcdef' } },
  ]);
  assert.deepEqual(secrets.sort(), [TOKEN, 'Bearer abcdef', 'https://hooks.example/x', 'https://hooks.slack.com/services/T/B/X'].sort());
});

test('the shipped ssl-check.example.json is valid', async () => {
  const file = fileURLToPath(new URL('../ssl-check.example.json', import.meta.url));
  const cfg = await loadConfig(file, {
    env: {
      TELEGRAM_BOT_TOKEN: TOKEN,
      TELEGRAM_CHAT_ID: '-1001234567890',
      SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/T000/B000/XXXX',
      DISCORD_WEBHOOK_URL: 'https://discord.com/api/webhooks/1/abc',
      HOOK_API_KEY: 'key-abcdef',
    },
  });
  assert.ok(cfg.domains.length >= 3);
  assert.deepEqual(cfg.notifiers.map((n) => n.type), ['console', 'telegram', 'slack', 'discord', 'webhook']);
});
