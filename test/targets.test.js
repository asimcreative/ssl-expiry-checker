import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseTarget, parseTargetsText, parseTargetsJson, loadTargetsFile, dedupeTargets } from '../src/targets.js';

const pick = (t) => ({ host: t.host, port: t.port, servername: t.servername, label: t.label });

test('plain host, host:port and URLs', () => {
  assert.deepEqual(pick(parseTarget('Example.com')), { host: 'example.com', port: 443, servername: undefined, label: 'example.com' });
  assert.deepEqual(pick(parseTarget('example.com:8443')), { host: 'example.com', port: 8443, servername: undefined, label: 'example.com:8443' });
  assert.deepEqual(pick(parseTarget('https://shop.example.com:9443/cart?x=1')), {
    host: 'shop.example.com',
    port: 9443,
    servername: undefined,
    label: 'shop.example.com:9443',
  });
  assert.equal(parseTarget('https://shop.example.com/').port, 443);
  assert.equal(parseTarget('example.com/path').host, 'example.com');
  assert.equal(parseTarget('example.com.').host, 'example.com');
});

test('default port and SNI can be supplied', () => {
  const t = parseTarget('203.0.113.10', { port: 8443, servername: 'Client.Example.com' });
  assert.deepEqual(pick(t), { host: '203.0.113.10', port: 8443, servername: 'client.example.com', label: '203.0.113.10:8443 (sni: client.example.com)' });
});

test('IPv6 forms', () => {
  assert.deepEqual(pick(parseTarget('[2001:db8::1]:8443')), { host: '2001:db8::1', port: 8443, servername: undefined, label: '[2001:db8::1]:8443' });
  assert.equal(parseTarget('2001:db8::1').port, 443);
  assert.equal(parseTarget('https://[::1]:4443/').host, '::1');
});

test('object targets', () => {
  const t = parseTarget({ host: '198.51.100.7', port: '8443', servername: 'app.example.com', name: 'Client app' });
  assert.equal(t.port, 8443);
  assert.equal(t.servername, 'app.example.com');
  assert.equal(t.name, 'Client app');
});

test('internationalised names are converted to the form used in certificates', () => {
  const ascii = 'xn--mnchen-3ya.example';
  assert.equal(parseTarget('münchen.example').host, ascii);
  assert.equal(parseTarget('MÜNCHEN.example:8443').label, `${ascii}:8443`);
  assert.equal(parseTarget('https://münchen.example/').host, ascii);
  assert.equal(parseTarget('203.0.113.10', { servername: 'münchen.example' }).servername, ascii);
  assert.equal(parseTargetsText('203.0.113.10 münchen.example')[0].servername, ascii);
  assert.equal(parseTarget({ host: 'پاکستان.example' }).host, 'xn--mgbai9azgqp6j.example');
  assert.throws(() => parseTarget('mün chen.example'), /invalid host name "mün chen\.example"/);
});

test('rejects invalid input with clear messages', () => {
  assert.throws(() => parseTarget('example.com:99999'), /invalid port/);
  assert.throws(() => parseTarget('exa mple.com'), /invalid host name/);
  assert.throws(() => parseTarget('-bad-.com'), /invalid host name/);
  assert.throws(() => parseTarget(''), /empty target/);
  assert.throws(() => parseTarget('example.com', { servername: '10.0.0.1' }), /not an IP/);
  assert.throws(() => parseTarget({ port: 443 }), /needs a "host"/);
});

test('text list: comments, blank lines, SNI column, line numbers in errors', () => {
  const text = [
    '# client sites',
    'example.com',
    '',
    'shop.example.com:8443   # staging',
    '203.0.113.10 client.example.com',
  ].join('\r\n');
  const targets = parseTargetsText(text, {}, 'domains.txt');
  assert.deepEqual(targets.map((t) => t.label), ['example.com', 'shop.example.com:8443', '203.0.113.10 (sni: client.example.com)']);

  assert.throws(() => parseTargetsText('ok.example\nbad host here x\nexample.com:0', {}, 'domains.txt'), (err) => {
    assert.match(err.message, /domains\.txt:2: unexpected text "here x"/);
    assert.match(err.message, /domains\.txt:3: invalid port/);
    return true;
  });
});

test('JSON list and files', async () => {
  const targets = parseTargetsJson(['a.example', { host: 'b.example', port: 8443 }]);
  assert.deepEqual(targets.map((t) => t.label), ['a.example', 'b.example:8443']);
  assert.throws(() => parseTargetsJson({ host: 'x' }), /expected a JSON array/);

  const dir = await mkdtemp(path.join(tmpdir(), 'sec-targets-'));
  try {
    await writeFile(path.join(dir, 'd.txt'), '﻿a.example\nb.example\n');
    await writeFile(path.join(dir, 'd.json'), JSON.stringify(['c.example']));
    assert.equal((await loadTargetsFile(path.join(dir, 'd.txt'))).length, 2);
    assert.equal((await loadTargetsFile(path.join(dir, 'd.json')))[0].host, 'c.example');
    await assert.rejects(loadTargetsFile(path.join(dir, 'missing.txt')), /domains file not found/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('dedupe keeps the first of identical targets', () => {
  const list = ['a.example', 'A.example:443', 'a.example:8443', 'https://a.example/'].map((s) => parseTarget(s));
  assert.deepEqual(dedupeTargets(list).map((t) => t.label), ['a.example', 'a.example:8443']);
});

test('the shipped domains.example.txt parses', async () => {
  const file = fileURLToPath(new URL('../domains.example.txt', import.meta.url));
  const targets = await loadTargetsFile(file);
  assert.equal(targets.length, 7);
  assert.equal(targets.at(-1).label, '203.0.113.10 (sni: client-one.example)');
});
