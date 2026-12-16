import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Writable } from 'node:stream';
import { main } from '../src/cli.js';
import { DAY_MS } from '../src/evaluate.js';
import { startTlsServer, startPlainServer, freePort, VALID_TO } from './helpers.js';

const BIN = fileURLToPath(new URL('../bin/ssl-expiry-checker.js', import.meta.url));
const CA = fileURLToPath(new URL('./fixtures/localhost-cert.pem', import.meta.url));
const HOUR = 3_600_000;

let tlsServer;
let hook;
let dir;

before(async () => {
  tlsServer = await startTlsServer();
  hook = await startPlainServer((req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  dir = await mkdtemp(path.join(tmpdir(), 'sec-cli-'));
});

after(async () => {
  await tlsServer.close();
  await hook.close();
  await rm(dir, { recursive: true, force: true });
});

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

/** Runs main() in-process; `now` lets tests move the clock relative to the fixture's expiry. */
async function run(args, { now, env = {} } = {}) {
  const out = sink();
  const err = sink();
  const code = await main(args, { stdout: out.stream, stderr: err.stream, env, now });
  return { code, stdout: out.text(), stderr: err.text() };
}

/** Runs the real executable (asynchronously, the TLS server lives in this process). */
function bin(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [BIN, ...args], { cwd: dir }, (error, stdout, stderr) => {
      resolve({ code: error ? error.code : 0, stdout, stderr });
    });
  });
}

const local = () => `127.0.0.1:${tlsServer.port}`;
const trusted = () => [local(), '--servername', 'localhost', '--ca', CA];

test('--help, --version', async () => {
  const help = await run(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /Exit codes:/);
  assert.equal((await run(['-v'])).stdout, '1.0.1\n');
});

test('usage errors exit with 3', async () => {
  const cases = [
    [[], /no domains given/],
    [['a.example', '--json', '--csv'], /cannot be combined/],
    [['a.example', '--warn', 'soon'], /--warn needs a whole number/],
    [['a.example', '--warn', '5', '--critical', '9'], /criticalDays \(9\) must not be greater than warnDays \(5\)/],
    [['not a host'], /invalid host name/],
    [['--file', path.join('nope', 'domains.txt')], /domains file not found/],
    [['a.example', '--ca', 'missing.pem'], /cannot read CA file missing\.pem: not found/],
    [['--bogus'], /Unknown option '--bogus'/],
  ];
  for (const [args, re] of cases) {
    const r = await run(args);
    assert.equal(r.code, 3, `args ${args.join(' ')}: ${r.stderr}`);
    assert.match(r.stderr, re);
  }
});

test('healthy certificate: table output and exit 0', async () => {
  const r = await run(trusted());
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const lines = r.stdout.split('\n');
  assert.match(lines[0], /^STATUS\s+DAYS\s+EXPIRES\s+TARGET\s+ISSUER\s+DETAILS$/);
  assert.match(lines[1], new RegExp(`^OK\\s+\\d{5}\\s+2126-\\d\\d-\\d\\d\\s+127\\.0\\.0\\.1:${tlsServer.port} \\(sni: localhost\\)\\s+ssl-expiry-checker test fixture$`));
  assert.match(r.stdout, /1 checked: 1 ok, 0 warning, 0 critical, 0 error/);
});

test('thresholds drive the exit code (mocked clock)', async () => {
  const warn = await run(trusted(), { now: VALID_TO - 10 * DAY_MS - HOUR });
  assert.equal(warn.code, 1);
  assert.match(warn.stdout, /^WARNING\s+10\s/m);

  const crit = await run(trusted(), { now: VALID_TO - 3 * DAY_MS - HOUR });
  assert.equal(crit.code, 2);
  assert.match(crit.stdout, /^CRITICAL\s+3\s.*Expires in 3 days/m);

  const custom = await run([...trusted(), '--warn', '30', '--critical', '14'], { now: VALID_TO - 20 * DAY_MS - HOUR });
  assert.equal(custom.code, 1);

  const expired = await run(trusted(), { now: VALID_TO + 2 * DAY_MS });
  assert.equal(expired.code, 2);
  assert.match(expired.stdout, /Expired 2 days ago/);
});

test('self-signed chain is critical unless trusted or ignored', async () => {
  const r = await run([local(), '--servername', 'localhost']);
  assert.equal(r.code, 2);
  assert.match(r.stdout, /Untrusted chain: DEPTH_ZERO_SELF_SIGNED_CERT/);
  assert.equal((await run([local(), '--servername', 'localhost', '--ignore-chain'])).code, 0);
});

test('hostname mismatch is critical', async () => {
  const r = await run([local(), '--servername', 'shop.example.com', '--ca', CA]);
  assert.equal(r.code, 2);
  assert.match(r.stdout, /Host name mismatch: .*shop\.example\.com/);
});

test('connection refused and timeout are errors (exit 2)', async () => {
  const port = await freePort();
  const r = await run([`127.0.0.1:${port}`, '--timeout', '2000']);
  assert.equal(r.code, 2);
  assert.match(r.stdout, /^ERROR\s+-\s+-\s+127\.0\.0\.1:\d+\s+-\s+Connection refused \(ECONNREFUSED\)$/m);
});

test('--json output', async () => {
  const port = await freePort();
  const r = await run([...trusted(), `127.0.0.1:${port}`, '--json']);
  assert.equal(r.code, 2);
  const report = JSON.parse(r.stdout);
  assert.deepEqual(report.summary, { total: 2, ok: 1, warning: 0, critical: 0, error: 1 });
  assert.deepEqual(report.thresholds, { warnDays: 21, criticalDays: 7 });
  const [err, ok] = report.results;
  assert.equal(err.status, 'error');
  assert.equal(err.errorCode, 'ECONNREFUSED');
  assert.equal(ok.status, 'ok');
  assert.equal(ok.servername, 'localhost');
  assert.equal(ok.hostnameMatch, true);
  assert.equal(ok.authorized, true);
  assert.deepEqual(ok.san, ['localhost', '127.0.0.1']);
  assert.equal(ok.issuer, 'ssl-expiry-checker test fixture');
});

test('--csv output', async () => {
  const r = await run([...trusted(), '--csv']);
  const lines = r.stdout.trimEnd().split('\r\n');
  assert.equal(lines.length, 2);
  assert.ok(lines[0].startsWith('target,host,port,servername,status,days_left'));
  assert.match(lines[1], new RegExp(`^127\\.0\\.0\\.1:${tlsServer.port} \\(sni: localhost\\),127\\.0\\.0\\.1,${tlsServer.port},localhost,ok,\\d+,`));
});

test('domains from a file, deduplicated; --only-problems', async () => {
  const port = await freePort();
  const file = path.join(dir, 'domains.txt');
  await writeFile(file, `# test list\n${local()} localhost\n${local()} localhost\n127.0.0.1:${port}\n`);
  const r = await run(['--file', file, '--ca', CA, '--only-problems', '--timeout', '2000']);
  assert.equal(r.code, 2);
  assert.ok(!r.stdout.includes('sni: localhost'), 'healthy row should be hidden');
  assert.match(r.stdout, /2 checked: 1 ok, 0 warning, 0 critical, 1 error/);
});

test('config file: domains, thresholds, and a digest only when something is wrong', async () => {
  const config = path.join(dir, 'ssl-check.json');
  await writeFile(
    config,
    JSON.stringify({
      warnDays: 30,
      criticalDays: 10,
      ca: CA,
      domains: [{ host: '127.0.0.1', port: tlsServer.port, servername: 'localhost', name: 'Fixture' }],
      notifiers: [{ type: 'webhook', url: `${hook.url}/ssl`, headers: { 'X-Api-Key': '${HOOK_KEY}' } }],
    }),
  );
  const env = { HOOK_KEY: 'secret-key-123' };

  hook.requests.length = 0;
  const fine = await run(['--config', config], { env });
  assert.equal(fine.code, 0);
  assert.equal(hook.requests.length, 0, 'no notification when everything is OK');

  const soon = await run(['--config', config], { env, now: VALID_TO - 20 * DAY_MS - HOUR });
  assert.equal(soon.code, 1);
  assert.equal(hook.requests.length, 1);
  const payload = JSON.parse(hook.requests[0].body);
  assert.equal(hook.requests[0].headers['x-api-key'], 'secret-key-123');
  assert.equal(payload.kind, 'digest');
  assert.equal(payload.title, 'SSL certificates: 1 warning (of 1 domain)');
  assert.match(payload.text, /^WARNING  Fixture \(127\.0\.0\.1:\d+ \(sni: localhost\)\)\n  - Expires in 20 days/);
  assert.deepEqual(payload.data.thresholds, { warnDays: 30, criticalDays: 10 });

  await run(['--config', config, '--no-notify'], { env, now: VALID_TO - DAY_MS });
  assert.equal(hook.requests.length, 1, '--no-notify suppresses the digest');

  const cliOverride = await run(['--config', config, '--warn', '10', '--critical', '5'], { env, now: VALID_TO - 20 * DAY_MS - HOUR });
  assert.equal(cliOverride.code, 0, 'command-line thresholds override the config');

  const test = await run(['--config', config, '--test-notify'], { env });
  assert.equal(test.code, 0);
  assert.match(test.stderr, /sent: webhook/);
  assert.equal(JSON.parse(hook.requests.at(-1).body).kind, 'test');
});

test('real executable: exit codes 0 and 2', async () => {
  const ok = await bin(trusted());
  assert.equal(ok.code, 0, ok.stderr);
  assert.match(ok.stdout, /1 checked: 1 ok/);

  const bad = await bin([local(), '--servername', 'wrong.example', '--ca', CA, '--json']);
  assert.equal(bad.code, 2);
  assert.equal(JSON.parse(bad.stdout).results[0].hostnameMatch, false);

  const usage = await bin([]);
  assert.equal(usage.code, 3);
});
