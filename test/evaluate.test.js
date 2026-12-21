import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, daysUntil, compareResults, countByStatus, exitCodeFor, DAY_MS } from '../src/evaluate.js';
import { checkCertificate } from '../src/check.js';
import { parseTarget } from '../src/targets.js';
import { startTlsServer, CERT, VALID_TO, VALID_FROM } from './helpers.js';

const HOUR = 3_600_000;
const thresholds = { warnDays: 21, criticalDays: 7 };

/** A synthetic healthy result expiring at `validTo`. */
function result({ validTo, validFrom = '2026-01-01T00:00:00.000Z', label = 'a.example', ...rest } = {}) {
  return {
    target: { host: label, port: 443, label },
    error: null,
    certificate: { subject: label, issuer: 'Test CA', san: [label], validFrom, validTo },
    authorized: true,
    authorizationError: null,
    hostnameMatch: true,
    hostnameError: null,
    verifiedName: label,
    ...rest,
  };
}

const NOW = Date.parse('2026-12-16T12:00:00Z');
const inDays = (d) => new Date(NOW + d * DAY_MS).toISOString();

test('daysUntil uses whole days and goes negative after expiry', () => {
  assert.equal(daysUntil(inDays(30), NOW), 30);
  assert.equal(daysUntil(new Date(NOW + 7 * DAY_MS - HOUR).toISOString(), NOW), 6);
  assert.equal(daysUntil(inDays(-2), NOW), -2);
});

test('threshold boundaries', () => {
  const at = (d) => evaluate(result({ validTo: inDays(d) }), { ...thresholds, now: NOW });
  assert.equal(at(60).status, 'ok');
  assert.deepEqual(at(60).problems, []);
  assert.equal(at(22).status, 'ok');
  assert.equal(at(21).status, 'warning');
  assert.deepEqual(at(21).problems, ['Expires in 21 days (2027-01-06)']);
  assert.equal(at(8).status, 'warning');
  assert.equal(at(7).status, 'critical');
  assert.equal(at(1).problems[0], 'Expires in 1 day (2026-12-17)');
  assert.equal(at(0.5).status, 'critical');
  assert.equal(at(0.5).daysLeft, 0);
  assert.equal(at(0.5).problems[0], 'Expires within 24 hours (2026-12-17)');
});

test('custom thresholds', () => {
  const r = result({ validTo: inDays(25) });
  assert.equal(evaluate(r, { warnDays: 30, criticalDays: 14, now: NOW }).status, 'warning');
  assert.equal(evaluate(r, { warnDays: 30, criticalDays: 25, now: NOW }).status, 'critical');
  assert.equal(evaluate(r, { warnDays: 10, criticalDays: 5, now: NOW }).status, 'ok');
});

test('expired and not-yet-valid certificates are critical', () => {
  const expired = evaluate(result({ validTo: inDays(-3) }), { now: NOW });
  assert.equal(expired.status, 'critical');
  assert.equal(expired.daysLeft, -3);
  assert.deepEqual(expired.problems, ['Expired 3 days ago (2026-12-13)']);

  const today = evaluate(result({ validTo: new Date(NOW - HOUR).toISOString() }), { now: NOW });
  assert.match(today.problems[0], /^Expired today/);

  const future = evaluate(result({ validTo: inDays(400), validFrom: inDays(2) }), { now: NOW });
  assert.equal(future.status, 'critical');
  assert.deepEqual(future.problems, ['Not valid until 2026-12-18']);
});

test('hostname mismatch is critical even with plenty of days left', () => {
  const r = evaluate(
    result({ validTo: inDays(200), hostnameMatch: false, hostnameError: "Host: shop.example.com. is not in the cert's altnames: DNS:other.example" }),
    { now: NOW },
  );
  assert.equal(r.status, 'critical');
  assert.match(r.problems[0], /^Host name mismatch: Host: shop\.example\.com/);
});

test('a host name mismatch is reported once, not again as an untrusted chain', () => {
  const mismatch = result({
    validTo: inDays(200),
    hostnameMatch: false,
    hostnameError: "Host: shop.example.com. is not in the cert's altnames: DNS:other.example",
    authorized: false,
    authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID',
  });
  const r = evaluate(mismatch, { now: NOW });
  assert.equal(r.status, 'critical');
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /^Host name mismatch/);
});

test('untrusted chain is critical unless ignored; expiry errors are not reported twice', () => {
  const selfSigned = result({ validTo: inDays(200), authorized: false, authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
  const r = evaluate(selfSigned, { now: NOW });
  assert.equal(r.status, 'critical');
  assert.match(r.problems[0], /Untrusted chain: DEPTH_ZERO_SELF_SIGNED_CERT \(self-signed certificate/);
  assert.equal(evaluate(selfSigned, { now: NOW, ignoreChainErrors: true }).status, 'ok');

  const expired = result({ validTo: inDays(-1), authorized: false, authorizationError: 'CERT_HAS_EXPIRED' });
  assert.equal(evaluate(expired, { now: NOW }).problems.length, 1);
});

test('an expired or future intermediate is critical although the certificate itself is fine', () => {
  const chain = [
    { subject: 'a.example', validTo: inDays(80) },
    { subject: 'Old Intermediate', validTo: inDays(-5) },
    { subject: 'Root', validTo: inDays(3000) },
  ];
  const bad = result({ validTo: inDays(80), authorized: false, authorizationError: 'CERT_HAS_EXPIRED', chain });
  const r = evaluate(bad, { now: NOW });
  assert.equal(r.status, 'critical');
  assert.deepEqual(r.problems, ['Untrusted chain: CERT_HAS_EXPIRED (an intermediate or root certificate has expired: "Old Intermediate" on 2026-12-11)']);
  assert.equal(evaluate(bad, { now: NOW, ignoreChainErrors: true }).status, 'ok');

  const future = evaluate(result({ validTo: inDays(80), authorized: false, authorizationError: 'CERT_NOT_YET_VALID', chain: [] }), { now: NOW });
  assert.equal(future.status, 'critical');
  assert.equal(future.problems.length, 1);
});

test('connection errors become status "error"', () => {
  const r = evaluate({ target: { label: 'x' }, error: 'Connection refused (ECONNREFUSED)', errorCode: 'ECONNREFUSED' });
  assert.equal(r.status, 'error');
  assert.equal(r.daysLeft, null);
  assert.deepEqual(r.problems, ['Connection refused (ECONNREFUSED)']);
});

test('sorting, counting and exit codes', () => {
  const list = [
    evaluate(result({ label: 'ok.example', validTo: inDays(90) }), { now: NOW }),
    evaluate(result({ label: 'warn.example', validTo: inDays(15) }), { now: NOW }),
    evaluate({ target: { label: 'down.example' }, error: 'Timed out' }),
    evaluate(result({ label: 'crit.example', validTo: inDays(2) }), { now: NOW }),
    evaluate(result({ label: 'ok2.example', validTo: inDays(30) }), { now: NOW }),
  ];
  assert.deepEqual(
    [...list].sort(compareResults).map((r) => r.target.label),
    ['down.example', 'crit.example', 'warn.example', 'ok2.example', 'ok.example'],
  );
  assert.deepEqual(countByStatus(list), { total: 5, ok: 2, warning: 1, critical: 1, error: 1 });
  assert.equal(exitCodeFor(list), 2);
  assert.equal(exitCodeFor(list.filter((r) => r.status !== 'critical' && r.status !== 'error')), 1);
  assert.equal(exitCodeFor(list.filter((r) => r.status === 'ok')), 0);
  assert.equal(exitCodeFor([]), 0);
});

// The same rules applied to a real certificate fetched from a local TLS server,
// with "now" moved around its actual validity period.
let server;
before(async () => {
  server = await startTlsServer();
});
after(() => server.close());

test('real certificate evaluated against mocked dates', async () => {
  const raw = await checkCertificate(parseTarget({ host: '127.0.0.1', port: server.port, servername: 'localhost' }), { ca: CERT });
  assert.equal(raw.authorized, true);

  const today = evaluate(raw, thresholds);
  assert.equal(today.status, 'ok');
  assert.ok(today.daysLeft > 30000, `fixture should be valid for decades, got ${today.daysLeft}`);

  assert.equal(evaluate(raw, { ...thresholds, now: VALID_TO - 30 * DAY_MS }).status, 'ok');
  const warn = evaluate(raw, { ...thresholds, now: VALID_TO - 10 * DAY_MS - HOUR });
  assert.equal(warn.status, 'warning');
  assert.equal(warn.daysLeft, 10);
  assert.equal(evaluate(raw, { ...thresholds, now: VALID_TO - 3 * DAY_MS }).status, 'critical');
  const expired = evaluate(raw, { ...thresholds, now: VALID_TO + 5 * DAY_MS });
  assert.equal(expired.status, 'critical');
  assert.match(expired.problems[0], /^Expired 5 days ago/);
  assert.match(evaluate(raw, { ...thresholds, now: VALID_FROM - DAY_MS }).problems.join(), /Not valid until/);
});
