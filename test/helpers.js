// Shared test utilities: local TLS servers built from the fixture certificate.
//
// The fixture is a self-signed EC certificate for "localhost" / 127.0.0.1,
// valid for 100 years, made with:
//
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
//     -keyout localhost-key.pem -out localhost-cert.pem -days 36500 \
//     -subj "/CN=localhost/O=ssl-expiry-checker test fixture" \
//     -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
//
// Node 22 can parse X.509 certificates but cannot create them, so the pair is
// committed. The key protects nothing and is only used by these tests.
// Expiry scenarios are tested by evaluating results against a mocked "now".
import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url));

export const CERT = fixture('localhost-cert.pem');
export const KEY = fixture('localhost-key.pem');
export const CERT_INFO = new X509Certificate(CERT);
export const VALID_TO = Date.parse(CERT_INFO.validTo);
export const VALID_FROM = Date.parse(CERT_INFO.validFrom);

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server.address().port;
}

/**
 * TLS server presenting the fixture certificate. Records every SNI name it
 * receives (SNICallback only runs when the client sends one).
 */
export async function startTlsServer() {
  const sniNames = [];
  const context = tls.createSecureContext({ key: KEY, cert: CERT });
  const server = tls.createServer(
    {
      key: KEY,
      cert: CERT,
      SNICallback: (name, cb) => {
        sniNames.push(name);
        cb(null, context);
      },
    },
    (socket) => socket.end(),
  );
  server.on('tlsClientError', () => {});
  const port = await listen(server);
  return { port, sniNames, close: () => new Promise((r) => server.close(r)) };
}

/** Accepts TCP connections and never answers, to trigger handshake timeouts. */
export async function startSilentServer() {
  const sockets = new Set();
  const server = net.createServer((s) => {
    sockets.add(s);
    s.on('error', () => {});
  });
  const port = await listen(server);
  return {
    port,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise((r) => server.close(r));
    },
  };
}

/** Plain HTTP server, to check what happens when TLS is spoken to a non-TLS port. */
export async function startPlainServer(handler = (req, res) => res.end('plain')) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      requests.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      handler(req, res);
    });
  });
  const port = await listen(server);
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => {
      server.closeAllConnections();
      return new Promise((r) => server.close(r));
    },
  };
}

export async function freePort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((r) => server.close(r));
  return port;
}
