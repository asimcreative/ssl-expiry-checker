import tls from 'node:tls';
import net from 'node:net';

const ERROR_HINTS = {
  ECONNREFUSED: 'Connection refused',
  ECONNRESET: 'Connection reset during TLS handshake',
  ENOTFOUND: 'DNS lookup failed (host not found)',
  EAI_AGAIN: 'DNS lookup failed (temporary failure)',
  EHOSTUNREACH: 'Host unreachable',
  ENETUNREACH: 'Network unreachable',
  ETIMEDOUT: 'Connection timed out',
  EPROTO: 'TLS protocol error (is this port serving TLS?)',
  ERR_SSL_WRONG_VERSION_NUMBER: 'Not a TLS service (wrong version number)',
};

export function describeError(err) {
  const code = err?.code;
  if (code && ERROR_HINTS[code]) return `${ERROR_HINTS[code]} (${code})`;
  if (code) return `${code}: ${err.message}`;
  return err?.message || String(err);
}

const first = (v) => (Array.isArray(v) ? v[0] : v) ?? null;

/** Parses "DNS:a.com, DNS:b.com, IP Address:1.2.3.4" into ["a.com", "b.com", "1.2.3.4"]. */
export function parseSubjectAltName(san) {
  if (!san) return [];
  return san
    .split(/,\s*/)
    .map((part) => part.replace(/^(DNS|IP Address):/, '').trim())
    .filter(Boolean);
}

function toIso(value) {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

/** Converts the object returned by getPeerCertificate() into plain JSON-friendly data. */
export function summarizeCertificate(cert) {
  return {
    subject: first(cert.subject?.CN) ?? first(cert.subject?.O),
    subjectOrg: first(cert.subject?.O),
    issuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN),
    issuerCN: first(cert.issuer?.CN),
    san: parseSubjectAltName(cert.subjectaltname),
    validFrom: toIso(cert.valid_from),
    validTo: toIso(cert.valid_to),
    serialNumber: cert.serialNumber ?? null,
    fingerprint256: cert.fingerprint256 ?? null,
    selfSigned: cert.issuerCertificate === cert || cert.fingerprint256 === cert.issuerCertificate?.fingerprint256,
  };
}

/** Walks the issuer links of a detailed peer certificate. */
export function summarizeChain(cert) {
  const chain = [];
  const seen = new Set();
  let current = cert;
  while (current && Object.keys(current).length && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    chain.push({ subject: first(current.subject?.CN) ?? first(current.subject?.O), validTo: toIso(current.valid_to) });
    current = current.issuerCertificate;
  }
  return chain;
}

/**
 * Connects with TLS and reads the server certificate.
 * Never throws: connection problems are returned in `error`.
 *
 * Certificate verification is not enforced during the handshake
 * (rejectUnauthorized: false) so that broken certificates can still be
 * inspected; the verification result is reported in `authorized` and
 * `authorizationError`, and the host name is checked separately with
 * tls.checkServerIdentity().
 *
 * @param {{host:string, port:number, servername?:string}} target
 * @param {{timeoutMs?:number, ca?:string|Buffer|Array}} [opts]
 */
export function checkCertificate(target, { timeoutMs = 10000, ca } = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    // SNI must be a host name; never send an IP address as servername.
    const servername = target.servername ?? (net.isIP(target.host) ? undefined : target.host);
    const verifyName = target.servername ?? target.host;
    let settled = false;
    let socket;

    const finish = (data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      resolve({
        target,
        checkedAt: new Date().toISOString(),
        durationMs: Math.round(performance.now() - started),
        error: null,
        errorCode: null,
        ...data,
      });
    };

    const timer = setTimeout(() => finish({ error: `Timed out after ${timeoutMs} ms`, errorCode: 'TIMEOUT' }), timeoutMs);

    try {
      socket = tls.connect({
        host: target.host,
        port: target.port,
        servername,
        rejectUnauthorized: false,
        ca,
      });
    } catch (err) {
      finish({ error: describeError(err), errorCode: err.code ?? 'ERROR' });
      return;
    }

    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate(true);
      if (!peer || Object.keys(peer).length === 0) {
        finish({ error: 'Server did not present a certificate', errorCode: 'NO_CERTIFICATE' });
        return;
      }
      const identityError = tls.checkServerIdentity(verifyName, peer);
      const authError = socket.authorizationError;
      finish({
        certificate: summarizeCertificate(peer),
        chain: summarizeChain(peer),
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        authorizationError: authError ? String(authError.code ?? authError) : null,
        hostnameMatch: !identityError,
        hostnameError: identityError ? identityError.reason ?? identityError.message : null,
        verifiedName: verifyName,
      });
    });

    // `on`, not `once`: a socket can emit more than one error, and an
    // unhandled second one would crash the whole run.
    socket.on('error', (err) => finish({ error: describeError(err), errorCode: err.code ?? 'ERROR' }));
  });
}
