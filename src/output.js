import { countByStatus } from './evaluate.js';

/** Pads columns so plain-text tables line up in terminals and code blocks. */
export function table(rows, { align = [] } = {}) {
  if (rows.length === 0) return '';
  const widths = rows[0].map((_, i) => Math.max(...rows.map((r) => String(r[i] ?? '').length)));
  return rows
    .map((r) =>
      r
        .map((cell, i) => {
          const text = String(cell ?? '');
          if (align[i] === 'right') return text.padStart(widths[i]);
          return i === r.length - 1 ? text : text.padEnd(widths[i]);
        })
        .join('  ')
        .trimEnd(),
    )
    .join('\n');
}

const date = (iso) => (iso ? iso.slice(0, 10) : '-');

/** Flat, JSON-friendly record for one evaluated result. */
export function toRecord(r) {
  const c = r.certificate ?? {};
  return {
    target: r.target.label,
    name: r.target.name ?? null,
    host: r.target.host,
    port: r.target.port,
    servername: r.target.servername ?? null,
    status: r.status,
    daysLeft: r.daysLeft,
    validFrom: c.validFrom ?? null,
    validTo: c.validTo ?? null,
    issuer: c.issuer ?? null,
    subject: c.subject ?? null,
    san: c.san ?? [],
    hostnameMatch: r.error ? null : r.hostnameMatch,
    hostnameError: r.hostnameError ?? null,
    authorized: r.error ? null : r.authorized,
    authorizationError: r.authorizationError ?? null,
    protocol: r.protocol ?? null,
    serialNumber: c.serialNumber ?? null,
    fingerprint256: c.fingerprint256 ?? null,
    chain: r.chain ?? [],
    problems: r.problems,
    error: r.error,
    errorCode: r.errorCode ?? null,
    checkedAt: r.checkedAt ?? null,
    durationMs: r.durationMs ?? null,
  };
}

export function buildReport(results, { warnDays, criticalDays, now = Date.now() }) {
  return {
    checkedAt: new Date(now).toISOString(),
    thresholds: { warnDays, criticalDays },
    summary: countByStatus(results),
    results: results.map(toRecord),
  };
}

export function formatJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}

export function summaryLine(counts) {
  const parts = [`${counts.ok} ok`, `${counts.warning} warning`, `${counts.critical} critical`, `${counts.error} error`];
  return `${counts.total} checked: ${parts.join(', ')}`;
}

export function formatTable(results, { onlyProblems = false } = {}) {
  const shown = onlyProblems ? results.filter((r) => r.status !== 'ok') : results;
  const rows = shown.map((r) => [
    r.status.toUpperCase(),
    r.daysLeft ?? '-',
    date(r.certificate?.validTo),
    r.target.name ? `${r.target.name} (${r.target.label})` : r.target.label,
    r.certificate?.issuer ?? '-',
    r.problems.join('; '),
  ]);
  const header = ['STATUS', 'DAYS', 'EXPIRES', 'TARGET', 'ISSUER', 'DETAILS'];
  const body = rows.length ? table([header, ...rows], { align: [null, 'right'] }) : 'No problems found.';
  return `${body}\n\n${summaryLine(countByStatus(results))}\n`;
}

export const CSV_COLUMNS = [
  'target',
  'host',
  'port',
  'servername',
  'status',
  'days_left',
  'valid_from',
  'valid_to',
  'issuer',
  'subject',
  'san',
  'hostname_match',
  'authorized',
  'authorization_error',
  'problems',
  'error',
];

/**
 * Quotes a CSV field per RFC 4180 and neutralises values that spreadsheet
 * apps would run as formulas (leading =, +, -, @).
 */
export function csvField(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function formatCsv(results) {
  const lines = [CSV_COLUMNS.join(',')];
  for (const r of results) {
    const rec = toRecord(r);
    lines.push(
      [
        rec.target,
        rec.host,
        rec.port,
        rec.servername,
        rec.status,
        rec.daysLeft,
        rec.validFrom,
        rec.validTo,
        rec.issuer,
        rec.subject,
        rec.san.join(' '),
        rec.hostnameMatch,
        rec.authorized,
        rec.authorizationError,
        rec.problems.join('; '),
        rec.error,
      ]
        .map(csvField)
        .join(','),
    );
  }
  return lines.join('\r\n') + '\r\n';
}
