import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';

const MOCK_ADMIN = 'http://localhost:8899/__admin/mode';
const API_BASE = process.env.API_URL ?? 'https://localhost:8443';
const API_VERIFY_URL = new URL(`${API_BASE}/v1/certs/validate`);

const ca = fs.readFileSync('fixtures/certs/root.crt');
const clientCert = fs.readFileSync('fixtures/certs/client-valid-chain.pem');
const clientKey = fs.readFileSync('fixtures/certs/client-valid.key');

const agent = new https.Agent({
  ca,
  cert: clientCert,
  key: clientKey,
  keepAlive: false,
});

async function setOcspMode(mode) {
  const res = await fetch(MOCK_ADMIN, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode }),
  });
  assert.equal(res.status, 200);
}

function verifyCert(payload) {
  const body = JSON.stringify(payload);
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: API_VERIFY_URL.protocol,
        hostname: API_VERIFY_URL.hostname,
        port: API_VERIFY_URL.port || 8443,
        path: API_VERIFY_URL.pathname,
        method: 'POST',
        servername: API_VERIFY_URL.hostname,
        agent,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      }
    );
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

test('INTEG: rejects revoked certificate via OCSP', async () => {
  await setOcspMode('revoked');
  const res = await verifyCert({ serial: 'REVOKED_SERIAL' });
  assert.equal(res.status, 403);
});

test('INTEG: applies hard-fail when OCSP responder suffers timeout (without fail-open)', async () => {
  await setOcspMode('timeout');
  const res = await verifyCert({ serial: 'VALID_SERIAL' });
  assert.ok([502, 503, 504, 403].includes(res.status));
});
