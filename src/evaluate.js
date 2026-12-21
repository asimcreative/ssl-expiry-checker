/**
 * Turns a raw check result into a status:
 *
 *   ok        certificate valid for more than `warnDays`
 *   warning   expires within `warnDays`
 *   critical  expires within `criticalDays`, already expired, not yet valid,
 *             host name mismatch, or untrusted chain
 *   error     could not connect / handshake failed / timed out
 */

export const DAY_MS = 86_400_000;
export const SEVERITY = Object.freeze({ ok: 0, warning: 1, critical: 2, error: 3 });

export const DEFAULT_THRESHOLDS = Object.freeze({ warnDays: 21, criticalDays: 7 });

/** Whole days left until `validTo` (negative once expired). */
export function daysUntil(validTo, now) {
  return Math.floor((Date.parse(validTo) - now) / DAY_MS);
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const day = (iso) => iso.slice(0, 10);

/**
 * True when a verification error is already reported on its own. The two date
 * errors can also come from an intermediate or root certificate, so they only
 * count as reported when the server's own certificate has that problem.
 */
function reportedElsewhere(code, { expired, notYetValid, hostnameMatch }) {
  if (code === 'CERT_HAS_EXPIRED') return expired;
  if (code === 'CERT_NOT_YET_VALID') return notYetValid;
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return !hostnameMatch;
  return false;
}

const CHAIN_HINTS = {
  DEPTH_ZERO_SELF_SIGNED_CERT: 'self-signed certificate (AutoSSL/Let\'s Encrypt may have failed)',
  SELF_SIGNED_CERT_IN_CHAIN: 'self-signed certificate in chain',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'incomplete chain (missing intermediate certificate)',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'incomplete chain or unknown issuer (missing intermediate certificate)',
  UNABLE_TO_GET_ISSUER_CERT: 'issuer certificate not found',
  CERT_HAS_EXPIRED: 'an intermediate or root certificate has expired',
  CERT_NOT_YET_VALID: 'an intermediate or root certificate is not valid yet',
  CERT_REVOKED: 'certificate revoked',
  CERT_UNTRUSTED: 'certificate not trusted',
};

/**
 * @param {object} result   output of checkCertificate()
 * @param {object} [opts]
 * @param {number} [opts.warnDays]
 * @param {number} [opts.criticalDays]
 * @param {number} [opts.now]               epoch ms, injectable for tests
 * @param {boolean} [opts.ignoreChainErrors]
 */
export function evaluate(result, { warnDays = DEFAULT_THRESHOLDS.warnDays, criticalDays = DEFAULT_THRESHOLDS.criticalDays, now = Date.now(), ignoreChainErrors = false } = {}) {
  if (result.error) {
    return { ...result, status: 'error', daysLeft: null, problems: [result.error] };
  }

  const cert = result.certificate;
  const problems = [];
  let status = 'ok';
  const raise = (level, message) => {
    problems.push(message);
    if (SEVERITY[level] > SEVERITY[status]) status = level;
  };

  if (!cert.validTo) {
    return { ...result, status: 'error', daysLeft: null, problems: ['Certificate has no readable expiry date'] };
  }

  const daysLeft = daysUntil(cert.validTo, now);
  const expiresMs = Date.parse(cert.validTo);

  const expired = expiresMs <= now;
  const notYetValid = Boolean(cert.validFrom) && Date.parse(cert.validFrom) > now;

  if (expired) {
    const ago = Math.max(0, Math.floor((now - expiresMs) / DAY_MS));
    raise('critical', ago === 0 ? `Expired today (${day(cert.validTo)})` : `Expired ${plural(ago, 'day')} ago (${day(cert.validTo)})`);
  } else if (daysLeft <= criticalDays || daysLeft <= warnDays) {
    const when = daysLeft === 0 ? 'within 24 hours' : `in ${plural(daysLeft, 'day')}`;
    raise(daysLeft <= criticalDays ? 'critical' : 'warning', `Expires ${when} (${day(cert.validTo)})`);
  }

  if (notYetValid) {
    raise('critical', `Not valid until ${day(cert.validFrom)}`);
  }

  if (!result.hostnameMatch) {
    raise('critical', `Host name mismatch: ${result.hostnameError ?? `certificate is not valid for ${result.verifiedName}`}`);
  }

  const code = result.authorizationError;
  if (!result.authorized && code && !ignoreChainErrors && !reportedElsewhere(code, { expired, notYetValid, hostnameMatch: result.hostnameMatch })) {
    let hint = CHAIN_HINTS[code];
    if (code === 'CERT_HAS_EXPIRED') {
      // chain[0] is the server's own certificate.
      const old = result.chain?.slice(1).find((c) => c.validTo && Date.parse(c.validTo) <= now);
      if (old) hint += `: "${old.subject}" on ${day(old.validTo)}`;
    }
    raise('critical', `Untrusted chain: ${code}${hint ? ` (${hint})` : ''}`);
  }

  return { ...result, status, daysLeft, problems };
}

/** Worst status first, then fewest days left, then by label. */
export function compareResults(a, b) {
  return (
    SEVERITY[b.status] - SEVERITY[a.status] ||
    (a.daysLeft ?? -Infinity) - (b.daysLeft ?? -Infinity) ||
    a.target.label.localeCompare(b.target.label)
  );
}

export function countByStatus(results) {
  const counts = { total: results.length, ok: 0, warning: 0, critical: 0, error: 0 };
  for (const r of results) counts[r.status] += 1;
  return counts;
}

/** 0 = all ok, 1 = at least one warning, 2 = at least one critical or error. */
export function exitCodeFor(results) {
  const c = countByStatus(results);
  if (c.critical || c.error) return 2;
  if (c.warning) return 1;
  return 0;
}
