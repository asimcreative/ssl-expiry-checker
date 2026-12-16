// Programmatic API, for embedding the checker in your own scripts.
export { checkCertificate } from './check.js';
export { evaluate, exitCodeFor, countByStatus, compareResults, DEFAULT_THRESHOLDS } from './evaluate.js';
export { checkAll, mapLimit } from './runner.js';
export { parseTarget, parseTargetsText, parseTargetsJson, loadTargetsFile } from './targets.js';
export { formatTable, formatCsv, formatJson, buildReport } from './output.js';
export { formatDigest } from './digest.js';
export { createNotifier, notifyAll } from './notifiers.js';
export { loadConfig, validateConfig, ConfigError, VERSION } from './config.js';
export { main } from './cli.js';
