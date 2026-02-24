#!/usr/bin/env bash
set -euo pipefail

# Generate a root CA and a server certificate signed by it for local/dev HTTPS.
# Outputs to deployment/certs (override via CERTS_DIR).

CERTS_DIR="${CERTS_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/certs}"
HOSTNAMES="${HOSTNAMES:-localhost,127.0.0.1}"
CA_CN="${CA_CN:-SecureShare Dev CA}"
SERVER_CN="${SERVER_CN:-localhost}"
DAYS_CA="${DAYS_CA:-3650}"
DAYS_SERVER="${DAYS_SERVER:-825}"

mkdir -p "${CERTS_DIR}"
echo "Writing CA and server certs to ${CERTS_DIR}"

# 1) Root CA
cat > "${CERTS_DIR}/ca.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = ${CA_CN}
EOF

openssl genrsa -out "${CERTS_DIR}/ca.key" 4096
openssl req -x509 -new -nodes -key "${CERTS_DIR}/ca.key" -sha256 -days "${DAYS_CA}" \
  -out "${CERTS_DIR}/ca.crt" -config "${CERTS_DIR}/ca.cnf"

# 2) Server key + CSR with SANs
cat > "${CERTS_DIR}/server.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = ${SERVER_CN}
[v3_req]
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
EOF

IFS=',' read -ra HOSTS <<< "${HOSTNAMES}"
idx_dns=1
idx_ip=1
for h in "${HOSTS[@]}"; do
  if [[ "${h}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "IP.${idx_ip} = ${h}" >> "${CERTS_DIR}/server.cnf"
    idx_ip=$((idx_ip+1))
  else
    echo "DNS.${idx_dns} = ${h}" >> "${CERTS_DIR}/server.cnf"
    idx_dns=$((idx_dns+1))
  fi
done

openssl genrsa -out "${CERTS_DIR}/server.key" 4096
openssl req -new -key "${CERTS_DIR}/server.key" -out "${CERTS_DIR}/server.csr" \
  -config "${CERTS_DIR}/server.cnf"

# 3) Sign server CSR with CA
openssl x509 -req -in "${CERTS_DIR}/server.csr" \
  -CA "${CERTS_DIR}/ca.crt" -CAkey "${CERTS_DIR}/ca.key" -CAcreateserial \
  -out "${CERTS_DIR}/server.crt" -days "${DAYS_SERVER}" -sha256 \
  -extfile "${CERTS_DIR}/server.cnf" -extensions v3_req

echo "Generated files:"
echo "  CA cert:     ${CERTS_DIR}/ca.crt"
echo "  CA key:      ${CERTS_DIR}/ca.key"
echo "  Server cert: ${CERTS_DIR}/server.crt"
echo "  Server key:  ${CERTS_DIR}/server.key"
echo "Done. Point servers at server.crt/server.key and clients at ca.crt."
