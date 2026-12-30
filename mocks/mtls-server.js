import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';

const CLIENT_AUTH_OID = '1.3.6.1.5.5.7.3.2';

const ca = fs.readFileSync('fixtures/certs/root.crt');
const cert = fs.readFileSync('fixtures/certs/server-chain.pem');
const key = fs.readFileSync('fixtures/certs/server.key');

const server = https.createServer(
  {
    key,
    cert,
    ca,
    requestCert: true,
    rejectUnauthorized: false,
  },
  (req, res) => {
    const clientCert = req.socket.getPeerCertificate(true);

    if (!req.client.authorized || !clientCert?.raw) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Client certificate required or untrusted' }));
      return;
    }

    if (req.url === '/v1/identity/session' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', subject: clientCert.subject }));
      return;
    }

    




    if (req.url === '/v1/certs/validate' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      const { serial } = JSON.parse(body || '{}');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1500); // hard-fail timeout < mock's 10s

      try {
        const ocspRes = await fetch('http://localhost:8899/', {
          method: 'POST',
          headers: { 'Content-Type': 'application/ocsp-request' },
          body: serial ?? '',
          signal: controller.signal,
        });
        clearTimeout(timer);

        const statusHeader = ocspRes.headers.get('x-test-ocsp-status');
        if (!ocspRes.ok || statusHeader === 'error') {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'error', reason: 'OCSP unavailable' }));
          return;
        }

        if (statusHeader === 'revoked' || serial === 'REVOKED_SERIAL') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'revoked' }));
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'good' }));
      } catch {
        clearTimeout(timer);
        // Hard-fail (no fail-open) on OCSP timeout/network error
        res.writeHead(504, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'error', reason: 'OCSP timeout' }));
      }
    });
    return;
  }


    res.writeHead(404).end();
  }
);

server.on('secureConnection', (tlsSocket) => {
  const peer = tlsSocket.getPeerCertificate(true);
  if (!peer?.raw) return;

  const x509 = new crypto.X509Certificate(peer.raw);
  // Node exposes keyUsage/EKU info via raw DER or socket auth; if EKU is present and lacks clientAuth, abort
  const eku = peer.ext_key_usage ?? [];
  if (eku.length > 0 && !eku.includes(CLIENT_AUTH_OID)) {
    tlsSocket.destroy(new Error('SSL alert: incompatible EKU'));
  }
});

server.on('tlsClientError', (err, socket) => {
  console.error('TLS client error:', err.message);
  socket.destroy();
});

server.listen(8443, () => {
  console.log('mTLS mock server running on https://localhost:8443');
});
