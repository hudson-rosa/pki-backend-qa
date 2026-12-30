import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';

const BASE_URL = process.env.API_URL ?? 'https://localhost:8443';
const ca = fs.readFileSync('fixtures/certs/root.crt');

function mtlsRequest(path, { certFile, keyFile, method = 'GET', body } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      `${BASE_URL}${path}`,
      {
        method,
        ca,
        cert: certFile ? fs.readFileSync(certFile) : undefined,
        key: keyFile ? fs.readFileSync(keyFile) : undefined,
        headers: body ? { 'Content-Type': 'application/json' } : {},
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      }
    );
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

test('API: accepts mTLS requests with valid certificate and clientAuth', async () => {
  const res = await mtlsRequest('/v1/identity/session', {
    certFile: 'fixtures/certs/client-valid-chain.pem',
    keyFile: 'fixtures/certs/client-valid.key',
  });
  assert.equal(res.status, 200);
});

test('API: rejects requests without client certificate', async () => {
  const res = await mtlsRequest('/v1/identity/session');
  assert.ok([401, 403].includes(res.status));
});

test('API: blocks certificate with incompatible EKU (serverAuth in clientAuth route)', async () => {
  await assert.rejects(
    () =>
      mtlsRequest('/v1/identity/session', {
        certFile: 'fixtures/certs/client-wrong-eku-chain.pem',
        keyFile: 'fixtures/certs/client-wrong-eku.key',
      }),
    /EPROTO|alert|certificate|SSL|ECONNRESET|EPIPE|socket hang up/i
  );
});
