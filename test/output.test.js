import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatTable, formatCsv, formatJson, buildReport, csvField, CSV_COLUMNS, summaryLine } from '../src/output.js';
import { evaluate, DAY_MS } from '../src/evaluate.js';

const NOW = Date.parse('2026-12-16T12:00:00Z');
const inDays = (d) => new Date(NOW + d * DAY_MS).toISOString();

function ok(label, days, extra = {}) {
  return evaluate(
    {
      target: { host: label, port: 443, label, ...extra.target },
      error: null,
      certificate: {
        subject: label,
        issuer: extra.issuer ?? "Let's Encrypt",
        san: [label, `www.${label}`],
        validFrom: '2026-10-01T00:00:00.000Z',
        validTo: inDays(days),
        serialNumber: '0A',
        fingerprint256: 'AA:BB',
      },
      chain: [],
      protocol: 'TLSv1.3',
      authorized: true,
      authorizationError: null,
      hostnameMatch: true,
      hostnameError: null,
      verifiedName: label,
      checkedAt: new Date(NOW).toISOString(),
      durationMs: 42,
    },
    { warnDays: 21, criticalDays: 7, now: NOW },
  );
}

const results = [
  ok('shop.example', 3),
  ok('blog.example', 15),
  ok('www.example', 80, { target: { name: 'Main site' } }),
  evaluate({ target: { host: 'old.example', port: 8443, label: 'old.example:8443' }, error: 'Connection refused (ECONNREFUSED)', errorCode: 'ECONNREFUSED' }),
];

test('table output', () => {
  const out = formatTable(results);
  const lines = out.split('\n');
  assert.match(lines[0], /^STATUS\s+DAYS\s+EXPIRES\s+TARGET\s+ISSUER\s+DETAILS$/);
  assert.match(lines[1], /^CRITICAL\s+3\s+2026-12-19\s+shop\.example\s+Let's Encrypt\s+Expires in 3 days \(2026-12-19\)$/);
  assert.match(lines[2], /^WARNING\s+15\s+2026-12-31\s+blog\.example/);
  assert.match(lines[3], /^OK\s+80\s+2027-03-06\s+Main site \(www\.example\)\s+Let's Encrypt$/);
  assert.match(lines[4], /^ERROR\s+-\s+-\s+old\.example:8443\s+-\s+Connection refused/);
  assert.equal(lines.at(-2), '4 checked: 1 ok, 1 warning, 1 critical, 1 error');
  // columns line up: "DAYS" is right-aligned
  assert.equal(lines[1].indexOf('3 '), lines[0].indexOf('DAYS') + 3);
});

test('table can hide healthy rows', () => {
  const out = formatTable(results, { onlyProblems: true });
  assert.ok(!out.includes('www.example'));
  assert.match(formatTable([results[2]], { onlyProblems: true }), /^No problems found\.\n\n1 checked: 1 ok/);
});

test('JSON report', () => {
  const report = JSON.parse(formatJson(buildReport(results, { warnDays: 21, criticalDays: 7, now: NOW })));
  assert.equal(report.checkedAt, '2026-12-16T12:00:00.000Z');
  assert.deepEqual(report.thresholds, { warnDays: 21, criticalDays: 7 });
  assert.deepEqual(report.summary, { total: 4, ok: 1, warning: 1, critical: 1, error: 1 });
  const shop = report.results[0];
  assert.equal(shop.target, 'shop.example');
  assert.equal(shop.status, 'critical');
  assert.equal(shop.daysLeft, 3);
  assert.equal(shop.issuer, "Let's Encrypt");
  assert.deepEqual(shop.san, ['shop.example', 'www.shop.example']);
  assert.equal(shop.hostnameMatch, true);
  assert.equal(shop.protocol, 'TLSv1.3');
  assert.equal(report.results[2].name, 'Main site');
  const old = report.results[3];
  assert.equal(old.status, 'error');
  assert.equal(old.port, 8443);
  assert.equal(old.hostnameMatch, null);
  assert.equal(old.errorCode, 'ECONNREFUSED');
});

test('CSV output', () => {
  const csv = formatCsv(results);
  const lines = csv.trimEnd().split('\r\n');
  assert.equal(lines.length, 5);
  assert.equal(lines[0], CSV_COLUMNS.join(','));
  assert.equal(
    lines[1],
    "shop.example,shop.example,443,,critical,3,2026-10-01T00:00:00.000Z,2026-12-19T12:00:00.000Z,Let's Encrypt,shop.example,shop.example www.shop.example,true,true,,Expires in 3 days (2026-12-19),",
  );
  assert.ok(lines[4].startsWith('old.example:8443,old.example,8443,,error,,'));
  assert.ok(lines[4].endsWith(',Connection refused (ECONNREFUSED),Connection refused (ECONNREFUSED)'));
});

test('CSV escaping and formula neutralisation', () => {
  assert.equal(csvField('plain'), 'plain');
  assert.equal(csvField('a,b'), '"a,b"');
  assert.equal(csvField('say "hi"'), '"say ""hi"""');
  assert.equal(csvField('=HYPERLINK("x")'), '"\'=HYPERLINK(""x"")"');
  assert.equal(csvField('@cmd'), "'@cmd");
  assert.equal(csvField(-3), '-3');
  assert.equal(csvField(null), '');
  assert.equal(csvField(false), 'false');
});

test('summary line', () => {
  assert.equal(summaryLine({ total: 2, ok: 2, warning: 0, critical: 0, error: 0 }), '2 checked: 2 ok, 0 warning, 0 critical, 0 error');
});
