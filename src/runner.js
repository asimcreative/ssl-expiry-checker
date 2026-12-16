import { checkCertificate } from './check.js';
import { evaluate, compareResults } from './evaluate.js';

/** Runs `fn` over `items` with at most `limit` calls in flight, preserving order. */
export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/**
 * Checks and evaluates every target. Results are sorted worst first.
 *
 * @param {Array} targets   parsed targets
 * @param {object} opts     { warnDays, criticalDays, timeoutMs, concurrency, ca, ignoreChainErrors, now }
 */
export async function checkAll(targets, opts) {
  const { concurrency = 10, timeoutMs = 10000, ca, now } = opts;
  const raw = await mapLimit(targets, concurrency, (t) => checkCertificate(t, { timeoutMs, ca }));
  const at = now ?? Date.now();
  return raw
    .map((r) =>
      evaluate(r, {
        warnDays: opts.warnDays,
        criticalDays: opts.criticalDays,
        ignoreChainErrors: opts.ignoreChainErrors,
        now: at,
      }),
    )
    .sort(compareResults);
}
