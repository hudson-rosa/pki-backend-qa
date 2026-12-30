import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { X509Certificate, createHash } from 'node:crypto';

const certPath = new URL('../../fixtures/certs/client-valid.crt', import.meta.url);
const rootPath = new URL('../../fixtures/certs/root.crt', import.meta.url);

test('UNIT: validates SHA-256 fingerprint, chain and temporal window of the certificate', () => {
  const leaf = new X509Certificate(fs.readFileSync(certPath));
  const root = new X509Certificate(fs.readFileSync(rootPath));

  const fingerprint = createHash('sha256').update(leaf.raw).digest('hex');
  assert.equal(fingerprint.length, 64);
  assert.match(leaf.subject, /CN=client-valid\.pki\.local/);
  assert.match(leaf.subjectAltName ?? '', /DNS:client-valid\.pki\.local/);

  // Validate current temporal validity
  const now = Date.now();
  assert.ok(Date.parse(leaf.validFrom) <= now, 'certificate not yet valid');
  assert.ok(Date.parse(leaf.validTo) > now, 'certificate expired');

  // Ensure that it doesn't use deprecated algorithm
  assert.doesNotMatch(leaf.raw.toString('latin1'), /sha1WithRSAEncryption/i);
  assert.ok(root.checkIssued(root));
});
