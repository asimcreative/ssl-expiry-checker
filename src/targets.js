import { readFile } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { domainToASCII } from 'node:url';

export const DEFAULT_PORT = 443;

export class TargetError extends Error {}

const HOSTNAME_RE = /^(?=.{1,253}$)(?:\*\.)?(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$/;

/**
 * Converts an internationalised name (münchen.example) to the ASCII form used
 * in DNS, SNI and certificates. Names that cannot be converted are returned
 * unchanged, so the normal validation reports them as typed.
 */
function toAsciiName(name) {
  return /[^\x00-\x7f]/.test(name) ? domainToASCII(name) || name : name;
}

function validHost(host) {
  return net.isIP(host) !== 0 || HOSTNAME_RE.test(host);
}

function checkPort(port, input) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new TargetError(`invalid port in "${input}"`);
  return n;
}

/**
 * Parses one target. Accepted forms:
 *   example.com
 *   example.com:8443
 *   https://example.com:8443/any/path
 *   203.0.113.10            (IPv4)  /  [2001:db8::1]:443  (IPv6)
 *
 * @param {string|object} input   string, or { host, port, servername, name }
 * @param {object} [defaults]     { port, servername }
 */
export function parseTarget(input, { port = DEFAULT_PORT, servername } = {}) {
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    if (typeof input.host !== 'string' || !input.host.trim()) throw new TargetError('target object needs a "host"');
    const base = parseTarget(input.host.trim(), { port });
    const t = {
      ...base,
      port: input.port !== undefined ? checkPort(input.port, input.host) : base.port,
      servername: input.servername ?? servername ?? base.servername,
    };
    if (input.name !== undefined) t.name = String(input.name);
    return finalize(t);
  }

  if (typeof input !== 'string') throw new TargetError(`invalid target ${JSON.stringify(input)}`);
  let text = input.trim();
  if (!text) throw new TargetError('empty target');

  let host;
  let p = port;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let url;
    try {
      url = new URL(text);
    } catch {
      throw new TargetError(`invalid URL "${input}"`);
    }
    host = url.hostname.replace(/^\[|\]$/g, '');
    if (url.port) p = checkPort(url.port, input);
  } else {
    text = text.replace(/\/.*$/, '');
    const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(text);
    if (bracketed) {
      host = bracketed[1];
      if (bracketed[2]) p = checkPort(bracketed[2], input);
    } else if (net.isIPv6(text)) {
      host = text;
    } else {
      const m = /^([^:]+)(?::([^:]*))?$/.exec(text);
      if (!m) throw new TargetError(`cannot parse target "${input}"`);
      host = m[1];
      if (m[2] !== undefined) p = checkPort(m[2], input);
    }
  }

  return finalize({ host: host.toLowerCase().replace(/\.$/, ''), port: p, servername });
}

function finalize(t) {
  t.host = toAsciiName(t.host);
  if (!validHost(t.host)) throw new TargetError(`invalid host name "${t.host}"`);
  if (t.servername !== undefined && t.servername !== null) {
    if (typeof t.servername === 'string') t.servername = toAsciiName(t.servername);
    if (typeof t.servername !== 'string' || !HOSTNAME_RE.test(t.servername) || net.isIP(t.servername)) {
      throw new TargetError(`invalid SNI server name "${t.servername}" (must be a host name, not an IP)`);
    }
    t.servername = t.servername.toLowerCase();
  } else {
    delete t.servername;
  }
  t.label = targetLabel(t);
  return t;
}

/** "example.com", "example.com:8443", "203.0.113.10 (sni: example.com)" */
export function targetLabel(t) {
  const host = net.isIPv6(t.host) ? `[${t.host}]` : t.host;
  let label = t.port === DEFAULT_PORT ? host : `${host}:${t.port}`;
  if (t.servername && t.servername !== t.host) label += ` (sni: ${t.servername})`;
  return label;
}

/**
 * Parses a domains file. Text files have one target per line, with an
 * optional SNI name as a second column; "#" starts a comment.
 *
 *   example.com
 *   shop.example.com:8443
 *   203.0.113.10  client.example.com     # check an IP, sending this SNI
 *
 * JSON files contain an array of strings or { host, port, servername, name }.
 */
export function parseTargetsText(text, defaults = {}, source = 'input') {
  const targets = [];
  const errors = [];
  text
    .replace(/^﻿/, '')
    .split(/\r?\n/)
    .forEach((raw, i) => {
      const line = raw.replace(/#.*$/, '').trim();
      if (!line) return;
      const [target, sni, ...rest] = line.split(/[\s,]+/);
      try {
        if (rest.length) throw new TargetError(`unexpected text "${rest.join(' ')}"`);
        targets.push(parseTarget(target, { ...defaults, servername: sni ?? defaults.servername }));
      } catch (err) {
        errors.push(`${source}:${i + 1}: ${err.message}`);
      }
    });
  if (errors.length) throw new TargetError(errors.join('\n'));
  return targets;
}

export function parseTargetsJson(data, defaults = {}, source = 'input') {
  if (!Array.isArray(data)) throw new TargetError(`${source}: expected a JSON array of domains`);
  const errors = [];
  const targets = [];
  data.forEach((entry, i) => {
    try {
      targets.push(parseTarget(entry, defaults));
    } catch (err) {
      errors.push(`${source}[${i}]: ${err.message}`);
    }
  });
  if (errors.length) throw new TargetError(errors.join('\n'));
  return targets;
}

export async function loadTargetsFile(file, defaults = {}) {
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (err) {
    throw new TargetError(err.code === 'ENOENT' ? `domains file not found: ${file}` : `cannot read ${file}: ${err.message}`);
  }
  const name = path.basename(file);
  if (file.toLowerCase().endsWith('.json')) {
    let data;
    try {
      data = JSON.parse(text.replace(/^﻿/, ''));
    } catch (err) {
      throw new TargetError(`${name}: invalid JSON: ${err.message}`);
    }
    return parseTargetsJson(data, defaults, name);
  }
  return parseTargetsText(text, defaults, name);
}

/** Removes duplicates (same host, port and SNI name), keeping the first. */
export function dedupeTargets(targets) {
  const seen = new Set();
  return targets.filter((t) => {
    const key = `${t.host}|${t.port}|${t.servername ?? ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
