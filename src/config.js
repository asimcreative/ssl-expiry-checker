import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { parseTargetsJson, TargetError, DEFAULT_PORT } from './targets.js';
import { DEFAULT_THRESHOLDS } from './evaluate.js';

export const VERSION = '1.0.2';
export const DEFAULT_USER_AGENT = `ssl-expiry-checker/${VERSION} (+https://github.com/asimcreative/ssl-expiry-checker)`;

export const DEFAULTS = Object.freeze({
  ...DEFAULT_THRESHOLDS,
  port: DEFAULT_PORT,
  timeoutMs: 10000,
  concurrency: 10,
  timezone: 'UTC',
  ignoreChainErrors: false,
});

export const NOTIFIER_TYPES = ['console', 'telegram', 'slack', 'discord', 'webhook'];

export class ConfigError extends Error {
  constructor(errors, file) {
    super(`Invalid configuration${file ? ` in ${file}` : ''}:\n  - ${errors.join('\n  - ')}`);
    this.name = 'ConfigError';
    this.errors = errors;
  }
}

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Replaces ${VAR} in every string with the environment value. */
export function expandEnv(value, env, errors, where = 'config') {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (m, name) => {
      if (env[name] === undefined || env[name] === '') {
        errors.push(`${where}: environment variable ${name} is not set`);
        return '';
      }
      return env[name];
    });
  }
  if (Array.isArray(value)) return value.map((v, i) => expandEnv(v, env, errors, `${where}[${i}]`));
  if (isPlainObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, expandEnv(v, env, errors, `${where}.${k}`)]));
  }
  return value;
}

function isHttpUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

function checkInt(errors, where, value, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    errors.push(`${where}: must be an integer ${min}-${max} (got ${JSON.stringify(value)})`);
  }
}

export function isValidTimeZone(tz) {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/** Validates options shared by the config file and the command line. */
export function validateOptions(opts, errors) {
  checkInt(errors, 'warnDays', opts.warnDays, 0, 3650);
  checkInt(errors, 'criticalDays', opts.criticalDays, 0, 3650);
  if (Number.isInteger(opts.warnDays) && Number.isInteger(opts.criticalDays) && opts.criticalDays > opts.warnDays) {
    errors.push(`criticalDays (${opts.criticalDays}) must not be greater than warnDays (${opts.warnDays})`);
  }
  checkInt(errors, 'port', opts.port, 1, 65535);
  checkInt(errors, 'timeoutMs', opts.timeoutMs, 100, 120000);
  checkInt(errors, 'concurrency', opts.concurrency, 1, 100);
  if (typeof opts.timezone !== 'string' || !isValidTimeZone(opts.timezone)) {
    errors.push(`timezone: unknown IANA time zone ${JSON.stringify(opts.timezone)} (e.g. "UTC", "Asia/Karachi")`);
  }
  if (typeof opts.ignoreChainErrors !== 'boolean') errors.push('ignoreChainErrors: must be true or false');
}

function normalizeNotifier(raw, index, errors) {
  const where = `notifiers[${index}]`;
  if (!isPlainObject(raw)) {
    errors.push(`${where}: must be an object with a "type"`);
    return null;
  }
  if (!NOTIFIER_TYPES.includes(raw.type)) {
    errors.push(`${where}.type: must be one of ${NOTIFIER_TYPES.join(', ')} (got ${JSON.stringify(raw.type)})`);
    return null;
  }
  const n = { ...raw };
  const required = (key) => {
    if (typeof n[key] !== 'string' || !n[key].trim()) {
      errors.push(`${where} (${n.type}).${key}: is required`);
      return false;
    }
    return true;
  };

  if (n.type === 'telegram') {
    if (required('botToken') && !/^\d+:[A-Za-z0-9_-]+$/.test(n.botToken)) {
      errors.push(`${where} (telegram).botToken: does not look like a bot token (expected "123456:ABC...")`);
    }
    if (typeof n.chatId === 'number') n.chatId = String(n.chatId);
    required('chatId');
    if (n.apiBase !== undefined && !isHttpUrl(n.apiBase)) errors.push(`${where} (telegram).apiBase: must be an http(s) URL`);
    n.apiBase = (n.apiBase || 'https://api.telegram.org').replace(/\/+$/, '');
  } else if (n.type === 'slack' || n.type === 'discord') {
    if (required('webhookUrl') && !isHttpUrl(n.webhookUrl)) errors.push(`${where} (${n.type}).webhookUrl: must be an http(s) URL`);
  } else if (n.type === 'webhook') {
    if (required('url') && !isHttpUrl(n.url)) errors.push(`${where} (webhook).url: must be an http(s) URL`);
    if (n.headers !== undefined && (!isPlainObject(n.headers) || Object.values(n.headers).some((v) => typeof v !== 'string'))) {
      errors.push(`${where} (webhook).headers: must be an object of string values`);
    }
    n.headers = isPlainObject(n.headers) ? n.headers : {};
  }

  n.timeoutMs ??= 10000;
  checkInt(errors, `${where} (${n.type}).timeoutMs`, n.timeoutMs, 100, 120000);
  return n;
}

/**
 * Validates a parsed config file. Returns
 * { options, domains (raw entries), notifiers, ca (resolved path or null) }.
 */
export function validateConfig(raw, { baseDir = process.cwd(), env = process.env, file } = {}) {
  if (!isPlainObject(raw)) throw new ConfigError(['top level must be a JSON object'], file);
  const errors = [];
  const input = expandEnv(raw, env, errors);

  const known = new Set(['domains', 'notifiers', 'ca', ...Object.keys(DEFAULTS)]);
  for (const key of Object.keys(input)) {
    if (!known.has(key) && !key.startsWith('$') && !key.startsWith('_')) errors.push(`${key}: unknown option`);
  }

  const options = {};
  for (const key of Object.keys(DEFAULTS)) options[key] = input[key] ?? DEFAULTS[key];
  validateOptions(options, errors);

  let domains = [];
  if (input.domains !== undefined) {
    if (!Array.isArray(input.domains)) {
      errors.push('domains: must be an array of host names or { host, port, servername, name } objects');
    } else {
      try {
        parseTargetsJson(input.domains, { port: Number.isInteger(options.port) ? options.port : DEFAULT_PORT }, 'domains');
        domains = input.domains;
      } catch (err) {
        if (!(err instanceof TargetError)) throw err;
        errors.push(...err.message.split('\n'));
      }
    }
  }

  const notifiers = [];
  if (input.notifiers !== undefined) {
    if (!Array.isArray(input.notifiers)) errors.push('notifiers: must be an array');
    else input.notifiers.forEach((n, i) => {
      const v = normalizeNotifier(n, i, errors);
      if (v) notifiers.push(v);
    });
  }

  let ca = null;
  if (input.ca !== undefined) {
    if (typeof input.ca !== 'string' || !input.ca) errors.push('ca: must be a path to a PEM file');
    else ca = path.resolve(baseDir, input.ca);
  }

  if (errors.length) throw new ConfigError(errors, file);
  return { options, domains, notifiers, ca };
}

export async function loadConfig(file, { env = process.env } = {}) {
  const abs = path.resolve(file);
  let text;
  try {
    text = await readFile(abs, 'utf8');
  } catch (err) {
    throw new ConfigError([err.code === 'ENOENT' ? `config file not found: ${abs}` : `cannot read ${abs}: ${err.message}`]);
  }
  let raw;
  try {
    raw = JSON.parse(text.replace(/^﻿/, ''));
  } catch (err) {
    throw new ConfigError([`config is not valid JSON: ${err.message}`], abs);
  }
  return validateConfig(raw, { baseDir: path.dirname(abs), env, file: abs });
}

/** Values that must never appear in logs. */
export function collectSecrets(notifiers = []) {
  const secrets = new Set();
  for (const n of notifiers) {
    for (const v of [n.botToken, n.webhookUrl, n.url, ...Object.values(n.headers || {})]) {
      if (typeof v === 'string' && v.length >= 6) secrets.add(v);
    }
  }
  return [...secrets];
}
