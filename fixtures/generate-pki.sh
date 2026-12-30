#!/usr/bin/env bash

# This file generates a PKI hierarchy for testing purposes. 
# It creates a root CA, an issuing CA, and several leaf certificates with different properties (valid, revoked, wrong EKU, expired). 
# It also generates an initial empty CRL.

set -euo pipefail
DIR="$(cd "$(dirname "$0")/certs" && pwd)"
rm -rf "$DIR" && mkdir -p "$DIR"

# 1. Root CA
openssl req -x509 -newkey rsa:4096 -days 3650 -nodes \
  -keyout "$DIR/root.key" -out "$DIR/root.crt" \
  -subj "/CN=Test Root CA/O=PKI-QA"

# 2. Issuing CA signed by Root CA
openssl req -newkey rsa:4096 -nodes -keyout "$DIR/sub.key" -out "$DIR/sub.csr" \
  -subj "/CN=Test Issuing CA/O=PKI-QA"
cat > "$DIR/sub.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl x509 -req -in "$DIR/sub.csr" -CA "$DIR/root.crt" -CAkey "$DIR/root.key" \
  -CAcreateserial -out "$DIR/sub.crt" -days 1825 -extfile "$DIR/sub.ext"

gen_leaf() {
  local name="$1" days="$2" eku="$3" start_shift="${4:-}"
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/${name}.key" -out "$DIR/${name}.csr" \
    -subj "/CN=${name}.pki.local/O=PKI-QA"
  cat > "$DIR/${name}.ext" <<EOF
subjectAltName=DNS:${name}.pki.local
extendedKeyUsage=${eku}
keyUsage=digitalSignature,keyEncipherment
EOF
  if [[ -n "$start_shift" ]]; then
    # Ex.: certificate not valid yet in the future
    faketime "$start_shift" openssl x509 -req -in "$DIR/${name}.csr" \
      -CA "$DIR/sub.crt" -CAkey "$DIR/sub.key" -CAcreateserial \
      -out "$DIR/${name}.crt" -days "$days" -extfile "$DIR/${name}.ext"
  else
    openssl x509 -req -in "$DIR/${name}.csr" -CA "$DIR/sub.crt" -CAkey "$DIR/sub.key" \
      -CAcreateserial -out "$DIR/${name}.crt" -days "$days" -extfile "$DIR/${name}.ext"
  fi
  cat "$DIR/${name}.crt" "$DIR/sub.crt" > "$DIR/${name}-chain.pem"
}

gen_leaf "client-valid" 30 "clientAuth"
gen_leaf "client-revoked" 30 "clientAuth"
gen_leaf "client-wrong-eku" 30 "serverAuth"

# Expired certificate (valid in the past, already expired)
openssl x509 -req -in "$DIR/client-valid.csr" \
  -CA "$DIR/sub.crt" -CAkey "$DIR/sub.key" -CAcreateserial \
  -out "$DIR/client-expired.crt" \
  -not_before "$(date -u -v-30d '+%Y%m%d%H%M%SZ' 2>/dev/null || date -u -d '30 days ago' '+%Y%m%d%H%M%SZ')" \
  -not_after "$(date -u -v-1d '+%Y%m%d%H%M%SZ' 2>/dev/null || date -u -d '1 day ago' '+%Y%m%d%H%M%SZ')" \
  -extfile "$DIR/client-valid.ext"

# Server certificate (serverAuth + localhost SAN for mocks/mtls-server.js)
cat > "$DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes -keyout "$DIR/server.key" -out "$DIR/server.csr" \
  -subj "/CN=localhost/O=PKI-QA"
openssl x509 -req -in "$DIR/server.csr" \
  -CA "$DIR/sub.crt" -CAkey "$DIR/sub.key" -CAcreateserial \
  -out "$DIR/server.crt" -days 365 -sha256 \
  -extfile "$DIR/server.ext"
cat "$DIR/server.crt" "$DIR/sub.crt" > "$DIR/server-chain.pem"


# Initial CRL (empty)
touch "$DIR/index.txt" && echo 1000 > "$DIR/crlnumber"
openssl ca -gencrl -keyfile "$DIR/sub.key" -cert "$DIR/sub.crt" \
  -out "$DIR/sub.crl" -config <(cat <<EOF
[ca]
default_ca = CA_default
[CA_default]
database = $DIR/index.txt
crlnumber = $DIR/crlnumber
default_crl_days = 30
default_md = sha256
EOF
)
