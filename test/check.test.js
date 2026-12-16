import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { checkCertificate, parseSubjectAltName } from '../src/check.js';
import { parseTarget } from '../src/targets.js';
import { startTlsServer, startSilentServer, startPlainServer, freePort, CERT, CERT_INFO } from './helpers.js';

let tlsServer;
before(async () => {
  tlsServer = await startTlsServer();
});
after(() => tlsServer.close());

const local = (extra = {}) => parseTarget({ host: '127.0.0.1', port: tlsServer.port, ...extra });

test('reads certificate details from a live TLS server', async () => {
  const r = await checkCertificate(local({ servername: 'localhost' }));
  assert.equal(r.error, null);
  assert.equal(r.certificate.subject, 'localhost');
  assert.equal(r.certificate.issuer, 'ssl-expiry-checker test fixture');
  assert.deepEqual(r.certificate.san, ['localhost', '127.0.0.1']);
  assert.equal(r.certificate.validTo, new Date(CERT_INFO.validTo).toISOString());
  assert.equal(r.certificate.validFrom, new Date(CERT_INFO.validFrom).toISOString());
  assert.equal(r.certificate.fingerprint256, CERT_INFO.fingerprint256);
  assert.equal(r.certificate.selfSigned, true);
  assert.match(r.protocol, /^TLSv1\.[23]$/);
  assert.equal(r.chain.length, 1);
  assert.ok(r.durationMs >= 0);
});

test('sends SNI for host names but not for IP addresses', async () => {
  tlsServer.sniNames.length = 0;
  await checkCertificate(local({ servername: 'localhost' }));
  await checkCertificate(local());
  assert.deepEqual(tlsServer.sniNames, ['localhost']);
});

test('hostname match is checked with tls.checkServerIdentity', async () => {
  const byIp = await checkCertificate(local());
  assert.equal(byIp.hostnameMatch, true, 'IP SAN 127.0.0.1 should match');

  const wrong = await checkCertificate(local({ servername: 'shop.example.com' }));
  assert.equal(wrong.hostnameMatch, false);
  assert.equal(wrong.verifiedName, 'shop.example.com');
  assert.match(wrong.hostnameError, /shop\.example\.com/);
});

test('self-signed chain is reported, and trusted when its CA is supplied', async () => {
  const untrusted = await checkCertificate(local({ servername: 'localhost' }));
  assert.equal(untrusted.authorized, false);
  assert.equal(untrusted.authorizationError, 'DEPTH_ZERO_SELF_SIGNED_CERT');

  const trusted = await checkCertificate(local({ servername: 'localhost' }), { ca: CERT });
  assert.equal(trusted.authorized, true);
  assert.equal(trusted.authorizationError, null);
});

test('connection refused', async () => {
  const port = await freePort();
  const r = await checkCertificate(parseTarget(`127.0.0.1:${port}`));
  assert.equal(r.errorCode, 'ECONNREFUSED');
  assert.equal(r.error, 'Connection refused (ECONNREFUSED)');
  assert.equal(r.certificate, undefined);
});

test('timeout when the server never completes the handshake', async () => {
  const silent = await startSilentServer();
  try {
    const started = Date.now();
    const r = await checkCertificate(parseTarget(`127.0.0.1:${silent.port}`), { timeoutMs: 300 });
    assert.equal(r.errorCode, 'TIMEOUT');
    assert.equal(r.error, 'Timed out after 300 ms');
    assert.ok(Date.now() - started < 2000);
  } finally {
    await silent.close();
  }
});

test('a plain HTTP port is an error, not a crash', async () => {
  const plain = await startPlainServer();
  try {
    const r = await checkCertificate(parseTarget(`127.0.0.1:${plain.port}`), { timeoutMs: 3000 });
    assert.match(r.error, /Not a TLS service|TLS protocol error|Connection reset/);
    assert.equal(r.certificate, undefined);
  } finally {
    await plain.close();
  }
});

test('parseSubjectAltName', () => {
  assert.deepEqual(parseSubjectAltName('DNS:a.example, DNS:*.b.example, IP Address:10.0.0.1'), ['a.example', '*.b.example', '10.0.0.1']);
  assert.deepEqual(parseSubjectAltName(undefined), []);
});
