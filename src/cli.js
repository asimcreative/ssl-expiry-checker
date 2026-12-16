import { parseArgs } from 'node:util';
import { readFile } from 'node:fs/promises';
import { loadConfig, validateOptions, collectSecrets, ConfigError, DEFAULTS, VERSION } from './config.js';
import { parseTarget, parseTargetsJson, loadTargetsFile, dedupeTargets, TargetError } from './targets.js';
import { checkAll } from './runner.js';
import { exitCodeFor } from './evaluate.js';
import { formatTable, formatCsv, formatJson, buildReport } from './output.js';
import { formatDigest, formatTestMessage } from './digest.js';
import { createLogger } from './logger.js';
import { createNotifier, notifyAll } from './notifiers.js';

export const EXIT = Object.freeze({ OK: 0, WARNING: 1, CRITICAL: 2, USAGE: 3 });

export const HELP = `ssl-expiry-checker ${VERSION}

Checks SSL/TLS certificates and warns before they expire.

Usage:
  ssl-expiry-checker [domain ...] [options]
  ssl-expiry-checker --file domains.txt [options]
  ssl-expiry-checker --config ssl-check.json [options]

Domains: example.com, example.com:8443, https://example.com/, 203.0.113.10, [2001:db8::1]:443

Options:
  -f, --file <path>         Read domains from a file (one per line, or a JSON array);
                            can be repeated
  -c, --config <path>       JSON config with domains, thresholds and notifiers
  -p, --port <port>         Default port (default: 443)
      --servername <name>   SNI name to send and verify (useful when checking an IP)
  -w, --warn <days>         Warning threshold in days (default: 21)
  -C, --critical <days>     Critical threshold in days (default: 7)
  -t, --timeout <ms>        Connection + handshake timeout (default: 10000)
      --concurrency <n>     Domains checked in parallel (default: 10)
      --ca <file>           Trust this PEM CA bundle instead of the built-in roots
      --ignore-chain        Do not treat untrusted chains as critical
      --json                JSON output
      --csv                 CSV output
      --only-problems       Table output: hide certificates that are OK
      --no-notify           Do not send notifications, even if configured
      --test-notify         Send a test message to every notifier and exit
  -h, --help                Show this help
  -v, --version             Show the version

Exit codes:
  0  all certificates OK
  1  at least one certificate within the warning threshold
  2  at least one critical (expiring soon, expired, wrong host name,
     untrusted chain) or a connection error
  3  invalid usage or configuration

Docs: https://github.com/asimcreative/ssl-expiry-checker
`;

const OPTIONS = {
  file: { type: 'string', short: 'f', multiple: true },
  config: { type: 'string', short: 'c' },
  port: { type: 'string', short: 'p' },
  servername: { type: 'string' },
  warn: { type: 'string', short: 'w' },
  critical: { type: 'string', short: 'C' },
  timeout: { type: 'string', short: 't' },
  concurrency: { type: 'string' },
  ca: { type: 'string' },
  'ignore-chain': { type: 'boolean' },
  json: { type: 'boolean', default: false },
  csv: { type: 'boolean', default: false },
  'only-problems': { type: 'boolean', default: false },
  'no-notify': { type: 'boolean', default: false },
  'test-notify': { type: 'boolean', default: false },
  help: { type: 'boolean', short: 'h', default: false },
  version: { type: 'boolean', short: 'v', default: false },
};

class UsageError extends Error {}

function toInt(value, flag) {
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) throw new UsageError(`${flag} needs a whole number (got "${value}")`);
  return Number(value);
}

/** Merges defaults < config file < command line, then validates. */
function resolveOptions(values, config) {
  const fromCli = {
    warnDays: toInt(values.warn, '--warn'),
    criticalDays: toInt(values.critical, '--critical'),
    port: toInt(values.port, '--port'),
    timeoutMs: toInt(values.timeout, '--timeout'),
    concurrency: toInt(values.concurrency, '--concurrency'),
    ignoreChainErrors: values['ignore-chain'],
  };
  const merged = { ...DEFAULTS, ...(config?.options ?? {}) };
  for (const [k, v] of Object.entries(fromCli)) if (v !== undefined) merged[k] = v;
  const errors = [];
  validateOptions(merged, errors);
  if (errors.length) throw new UsageError(errors.join('\n'));
  return merged;
}

async function collectTargets(values, positionals, config, options) {
  const defaults = { port: options.port, servername: values.servername };
  const targets = [];
  for (const p of positionals) targets.push(parseTarget(p, defaults));
  for (const file of values.file ?? []) targets.push(...(await loadTargetsFile(file, defaults)));
  if (targets.length === 0 && config?.domains?.length) {
    targets.push(...parseTargetsJson(config.domains, defaults, 'domains'));
  }
  return dedupeTargets(targets);
}

/** CLI entry point; returns the exit code instead of exiting so it can be tested. */
export async function main(argv, io = {}) {
  const { stdout = process.stdout, stderr = process.stderr, env = process.env, now } = io;

  let values;
  let positionals;
  try {
    ({ values, positionals } = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }));
    if (values.json && values.csv) throw new UsageError('--json and --csv cannot be combined');
  } catch (err) {
    stderr.write(`error: ${err.message}\nRun with --help for usage.\n`);
    return EXIT.USAGE;
  }

  if (values.help) {
    stdout.write(HELP);
    return EXIT.OK;
  }
  if (values.version) {
    stdout.write(`${VERSION}\n`);
    return EXIT.OK;
  }

  let config = null;
  let options;
  let targets;
  let ca;
  try {
    if (values.config) config = await loadConfig(values.config, { env });
    options = resolveOptions(values, config);
    targets = await collectTargets(values, positionals, config, options);
    const caFile = values.ca ?? config?.ca;
    if (caFile) {
      try {
        ca = await readFile(caFile);
      } catch (err) {
        throw new UsageError(`cannot read CA file ${caFile}: ${err.code === 'ENOENT' ? 'not found' : err.message}`);
      }
    }
  } catch (err) {
    if (err instanceof UsageError || err instanceof ConfigError || err instanceof TargetError) {
      stderr.write(`error: ${err.message}\n`);
      return EXIT.USAGE;
    }
    throw err;
  }

  const notifierConfigs = config?.notifiers ?? [];
  const logger = createLogger({ secrets: collectSecrets(notifierConfigs), stream: stderr });
  const machineOutput = values.json || values.csv;
  const notifiers = notifierConfigs.map((n) => createNotifier(n, { stream: machineOutput ? stderr : stdout }));

  if (values['test-notify']) {
    if (notifiers.length === 0) {
      stderr.write('error: no notifiers configured (add "notifiers" to the --config file)\n');
      return EXIT.USAGE;
    }
    const outcome = await notifyAll(notifiers, formatTestMessage({ domainCount: targets.length }), { logger });
    for (const name of outcome.sent) stderr.write(`sent: ${name}\n`);
    return outcome.failed.length ? EXIT.CRITICAL : EXIT.OK;
  }

  if (targets.length === 0) {
    stderr.write('error: no domains given. Pass domains as arguments, use --file, or list "domains" in --config.\nRun with --help for usage.\n');
    return EXIT.USAGE;
  }

  const checkedAt = now ?? Date.now();
  const results = await checkAll(targets, { ...options, ca, now: checkedAt });

  if (values.json) stdout.write(formatJson(buildReport(results, { ...options, now: checkedAt })));
  else if (values.csv) stdout.write(formatCsv(results));
  else stdout.write(formatTable(results, { onlyProblems: values['only-problems'] }));

  if (notifiers.length && !values['no-notify']) {
    const digest = formatDigest(results, { ...options, timeZone: options.timezone, now: checkedAt });
    if (digest) await notifyAll(notifiers, digest, { logger });
  }

  return exitCodeFor(results);
}
