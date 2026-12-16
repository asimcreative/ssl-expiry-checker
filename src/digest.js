import { compareResults, countByStatus } from './evaluate.js';
import { toRecord } from './output.js';

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function formatDate(now, timeZone) {
  return new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(now);
}

/**
 * One digest message listing every certificate at warning, critical or error.
 * Returns null when everything is fine, so nothing is sent.
 */
export function formatDigest(results, { warnDays, criticalDays, timeZone = 'UTC', now = Date.now() } = {}) {
  const problems = results.filter((r) => r.status !== 'ok').sort(compareResults);
  if (problems.length === 0) return null;

  const c = countByStatus(results);
  const parts = [];
  if (c.critical) parts.push(`${c.critical} critical`);
  if (c.error) parts.push(plural(c.error, 'error'));
  if (c.warning) parts.push(plural(c.warning, 'warning'));

  const blocks = problems.map((r) => {
    const name = r.target.name ? `${r.target.name} (${r.target.label})` : r.target.label;
    const lines = [`${r.status.toUpperCase()}  ${name}`];
    for (const p of r.problems) lines.push(`  - ${p}`);
    if (r.certificate) {
      lines.push(`  Issuer: ${r.certificate.issuer ?? 'unknown'}, expires ${r.certificate.validTo?.slice(0, 10) ?? 'unknown'}`);
    }
    return lines.join('\n');
  });

  const footer = `Thresholds: warning at ${plural(warnDays, 'day')}, critical at ${plural(criticalDays, 'day')}. ${c.ok} of ${c.total} OK. Checked ${formatDate(now, timeZone)}.`;

  return {
    kind: 'digest',
    title: `SSL certificates: ${parts.join(', ')} (of ${plural(c.total, 'domain')})`,
    text: `${blocks.join('\n\n')}\n\n${footer}`,
    data: {
      thresholds: { warnDays, criticalDays },
      summary: c,
      problems: problems.map(toRecord),
    },
  };
}

export function formatTestMessage({ domainCount = 0 } = {}) {
  return {
    kind: 'test',
    title: 'ssl-expiry-checker test notification',
    text: `If you can read this, certificate warnings will reach you here.\nConfigured domains: ${domainCount}.`,
    data: { domainCount },
  };
}
