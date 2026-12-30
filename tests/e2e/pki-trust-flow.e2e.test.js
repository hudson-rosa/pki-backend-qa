import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
await sleep(2000); // Give the OCSP mock a moment to reset before the next test

const API_BASE = process.env.API_URL ?? 'https://localhost:8443';
const OCSP_ADMIN_URL = process.env.OCSP_ADMIN_URL ?? 'http://localhost:8899/__admin/mode';

const ca = fs.readFileSync('fixtures/certs/root.crt');

const certs = {
  valid: {
    cert: fs.readFileSync('fixtures/certs/client-valid-chain.pem'),
    key: fs.readFileSync('fixtures/certs/client-valid.key'),
  },
  wrongEku: {
    cert: fs.readFileSync('fixtures/certs/client-wrong-eku-chain.pem'),
    key: fs.readFileSync('fixtures/certs/client-wrong-eku.key'),
  },
};

function requestJson(path, { method = 'GET', body, clientCreds } = {}) {
  const url = new URL(`${API_BASE}${path}`);
  const payload = body === undefined ? undefined : JSON.stringify(body);

  const agent = new https.Agent({
    ca,
    cert: clientCreds?.cert,
    key: clientCreds?.key,
    keepAlive: false,
  });

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || 8443,
        path: `${url.pathname}${url.search}`,
        method,
        servername: url.hostname,
        agent,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
        },
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => {
          raw += chunk;
        });
        res.on('end', () => {
          let json = null;
          try {
            json = raw ? JSON.parse(raw) : null;
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, raw, json });
        });
      }
    );

    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function setOcspMode(mode) {
  const res = await fetch(OCSP_ADMIN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode }),
  });
  assert.equal(res.status, 200, `Failed to switch OCSP mock to mode "${mode}"`);
}

test('E2E: establishes mTLS session and validates certificate status across OCSP states', async (t) => {
  t.after(async () => {
    await setOcspMode('good');
  });
  
  // 1. Session establishment with valid clientAuth chain
  const sessionRes = await requestJson('/v1/identity/session', {
    clientCreds: certs.valid,
  });
  assert.equal(sessionRes.status, 200);
  assert.equal(sessionRes.json?.status, 'ok');
  
  // 2. OCSP good -> certificate allowed
  await setOcspMode('good');
  const goodRes = await requestJson('/v1/certs/validate', {
    method: 'POST',
    clientCreds: certs.valid,
    body: { serial: 'VALID_SERIAL' },
  });
  assert.equal(goodRes.status, 200);
  assert.equal(goodRes.json?.status, 'good');

  // 3. OCSP revoked -> certificate rejected with 403
  await setOcspMode('revoked');
  const revokedRes = await requestJson('/v1/certs/validate', {
    method: 'POST',
    clientCreds: certs.valid,
    body: { serial: 'REVOKED_SERIAL' },
  });
  assert.equal(revokedRes.status, 403);
  assert.equal(revokedRes.json?.status, 'revoked');

  // 4. OCSP timeout -> hard-fail (no fail-open)
  await setOcspMode('timeout');
  const timeoutRes = await requestJson('/v1/certs/validate', {
    method: 'POST',
    clientCreds: certs.valid,
    body: { serial: 'VALID_SERIAL' },
  });
  assert.ok([403, 502, 503, 504].includes(timeoutRes.status));
});

test('E2E: denies unauthenticated and incompatible-EKU clients before session access', async () => {
  const missingCertRes = await requestJson('/v1/identity/session');
  assert.ok([401, 403].includes(missingCertRes.status));

  await assert.rejects(
    () =>
      requestJson('/v1/identity/session', {
        clientCreds: certs.wrongEku,
      }),
    /EPROTO|alert|certificate|SSL|ECONNRESET|EPIPE|socket hang up/i
  );
});
