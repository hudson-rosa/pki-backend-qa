# Core PKI Concepts

- Digital Certificate (typically X.509): A "digital ID" that binds an identity (domain, person, service, device) to its public key, signed by the CA.
- Repositories / Directories (LDAP, CDP, OCSP responders): Where clients retrieve certificate chains and revocation status.
- Revocation Lists and Services (CRL and OCSP): Mechanisms to communicate that a certificate is no longer valid before its expiration date (e.g., compromised key, offboarded employee).

# Essential Backend Test Cases

- Chain and trust: valid certificate, missing intermediate, cross-signed CA, outdated trust store, and hostname/SAN mismatch.
- Revocation: certificate revoked via OCSP or CRL, OCSP responder offline (ensuring no improper fail-open), and stale cache after revocation.
- Time and rotation: notBefore in the future, expiration at the exact second boundary, and Issuing CA rotation with an overlap window without dropping active sessions.
- Authorization and binding: valid mTLS but unauthorized subject/thumbprint for the resource; JWT/DPoP token or signature misaligned with the certificate key.
- Negative payloads: malformed CSR, invalid OID, deprecated algorithm, and nonce replay or expired timestamp.

# Test Pyramid Layers

1. Unit & Crypto Logic (base): ASN.1/PEM/DER parser validation, policy rules, notBefore/notAfter calculation, trust store selection.
2. API Contract & Integration (core): REST APIs with mTLS, CSR, issuance, renewal, authentication headers, and signature payloads (JWS/CMS/XAdES/PAdES).
3. Protocol & Network (real/simulated PKI): OCSP responses (good, revoked, unknown, stapling), CRL distribution, pinning, intermediate CA rotation.
4. End-to-End (E2E) Trust Journeys (top of core): full lifecycle flows across real or realistic components—session establishment, EKU/chain enforcement, issuance-to-revocation transitions, hard-fail OCSP behavior, and signature/verification workflows (eIDAS/qualified auth).
5. Resilience, Security & Performance: clock skew, replay, TLS downgrade, spike/soak tests on OCSP validation, and HSM/responder failover.

# Project Dependencies
- Node.js (LTS): 20.x ou 22.x (via `nvm` / `fnm` / `volta` - to use the same version to everyone).
- OpenSSL: 3.x (to generate CA, CSR, CRL and check the chains in `generate-pki.sh`).
- k6: Latest stable version (for `tests/resilience/ocsp-load.k6.js` — k6 does not use `node_modules`).
- Shell Bash: Git Bash or WSL2 on Windows.
- faketime (optional): it's needed only for the `start_shift` block within `generate-pki.sh`; if it's not installed on runner/Windows, remove or add a comment to this block.

## Project File Structure
```text
    pki-backend-qa/
    ├── fixtures/
    │   ├── generate-pki.sh
    │   └── certs/
    │       ├── root.crt
    │       ├── root.key
    │       ├── sub.crt
    │       ├── sub.key
    │       ├── server.crt
    │       ├── server.key
    │       ├── server-chain.pem
    │       ├── client-valid.crt
    │       ├── client-valid.key
    │       ├── client-valid-chain.pem
    │       ├── client-revoked.crt
    │       ├── client-revoked.key
    │       ├── client-revoked-chain.pem
    │       ├── client-wrong-eku.crt
    │       ├── client-wrong-eku.key
    │       ├── client-wrong-eku-chain.pem
    │       ├── client-expired.crt
    │       └── sub.crl
    ├── mocks/
    │   ├── mtls-server.js
    │   └── ocsp-responder.js
    ├── tests/
    │   ├── unit/
    │   │   └── x509-parser.test.js
    │   ├── integration/
    │   │   └── revocation.test.js
    │   ├── api/
    │   │   └── mtls-rest.test.js
    │   ├── e2e/
    │   │   └── pki-trust-flow.e2e.test.js
    │   └── resilience/
    │       └── ocsp.load.k6.js
    ├── package.json
    └── README.md
```

# Test Data
Service Mocks should be run before the tests:
- MTLS (Mutual Transport Layer Security):
It's a cryptographic authentication protocol in which both the client and the server verify each other's X.509 digital certificates during the TLS handshake before exchanging application data.

Standard TLS: Only the client verifies the server's identity.
mTLS: The server also requires and validates a client certificate (typically checking trust chains, expiration, revocation, and Extended Key Usage such as clientAuth), ensuring zero-trust machine-to-machine or high-assurance identity verification.

- OCSP Responder (Online Certificate Status Protocol Responder):
It's a network service that checks and returns the real-time revocation status of a digital certificate (typically good, revoked, or unknown) in response to an OCSP request.
Certificate Revocation Lists (CRLs) can be large and stale; OCSP enables lightweight, near-real-time status checks during authentication or transaction validation.
Hard-fail vs. fail-open: High-assurance PKI/eIDAS systems enforce hard-fail (rejecting or returning 503/504/403 when the responder times out or errors) rather than silently allowing unverified certificates through.


# Sanity Check before running tests

```bash
    node -v && openssl version && k6 version
```

# Before Running the Tests

Ensure the PKI provisioning script built with OpenSSL is executed (`fixtures/generate-pki.sh`). It will generate a self-contained, hierarchical Public Key Infrastructure on disk specifically for the existing automated tests.

So, what this fixture does?

- Root & Intermediate Hierarchy: Creates a self-signed Root CA (root.crt / root.key) and an Issuing/Intermediate CA (sub.crt / sub.key) signed by the Root, mirroring real-world eIDAS/enterprise PKI architecture.
- Server Credentials & Chain: Issues the mock server certificate (server.crt / server.key) with proper Subject Alternative Names (e.g., DNS:localhost) and bundles it with the intermediate CA into server-chain.pem.
- Positive & Negative Client Fixtures: Generates purpose-built client identities to exercise every policy path:
    - Valid client (client-valid-*): Proper clientAuth EKU and valid dates.
    - Revoked client (client-revoked-*): Marked as revoked (and reflected in sub.crl / OCSP fixtures).
    - Wrong EKU client (client-wrong-eku-*): Valid signature and chain, but incompatible Extended Key Usage to verify TLS-layer rejection.
    - Expired client (client-expired.crt): Validates boundary and expiration enforcement.
- Revocation Artifacts: Generates the Certificate Revocation List (sub.crl) and supporting serial data used by mock OCSP/CRL responders.

## Running Tests

### 1. Start the Mock Services (Required for API, Integration, E2E & Load Tests)

Open two separate terminals and start both mocks before running network-dependent suites:

**Terminal 1 — OCSP Responder Mock (port `8899`):**
```bash
    npm run mock:ocsp
```

**Terminal 2 — mTLS Gateway Mock (port `8443`):**
```bash
    npm run mock:mtls
```

# Automated Test Suites

| Script | Layer / Purpose | Command |
| :--- | :--- | :--- |
| `test:unit` | X.509/crypto parsing and pure unit logic (no mocks required) | `npm run test:unit` |
| `test:integration` | Protocol & revocation-policy integration (OCSP `revoked`, `timeout`/hard-fail) | `npm run test:integration` |
| `test:api` | REST API contracts, mTLS handshake enforcement, and EKU checks | `npm run test:api` |
| `test:e2e` | Full end-to-end trust journey (session, EKU, and OCSP state transitions) | `npm run test:e2e` |
| `test:all` | Runs `unit`, `api`, `integration`, and `e2e` suites together | `npm run test:all` |
| `test:load:smoke` | Runs `resilience` suite for the Performance Testing | `npm run test:load:smoke` |


# To Resolve Certificate Conflicts

## 1. Remove eventuais flags de imutabilidade no macOS
```bash
    sudo chflags -R nouchg fixtures/certs
```

## 2. Devolve a posse dos arquivos para o seu usuário
```bash
    sudo chown -R "$(id -un):$(id -gn)" fixtures/certs
```

## 3. Libera escrita e remove os arquivos antigos
```bash
    chmod -R u+w fixtures/certs
    rm -rf fixtures/certs/*
```

