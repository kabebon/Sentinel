#!/usr/bin/env bash
# Generates the PKI for the Sentinel etcd cluster: one CA, a server certificate per node, and a client certificate for the agents
# Usage:
#   NODES="ru3=10.10.0.3 ru4=10.10.0.4 ru5=10.10.0.5" ./gen-etcd-certs.sh
# The output lands in ./pki. Copy each node's directory to the matching server and never ship the CA key anywhere.
set -euo pipefail

DAYS="${DAYS:-825}"
OUT="${OUT:-pki}"

if [ -z "${NODES:-}" ]; then
    echo "Usage: NODES=\"ru3=10.10.0.3 ru4=10.10.0.4 ru5=10.10.0.5\" $0" >&2
    exit 1
fi

mkdir -p "$OUT"
chmod 700 "$OUT"

# 1. CA
if [ ! -f "$OUT/ca.pem" ]; then
    openssl genrsa -out "$OUT/ca-key.pem" 4096
    openssl req -x509 -new -nodes -key "$OUT/ca-key.pem" -sha256 -days "$DAYS" \
        -subj "/CN=sentinel-etcd-ca" -out "$OUT/ca.pem"
    echo "CA generated"
fi

sign_cert() {
    # sign_cert <name> <subject> <san-list> <server|client>
    local name="$1" subject="$2" san="$3" usage="$4"
    openssl genrsa -out "$OUT/$name-key.pem" 2048
    local ext
    if [ "$usage" = "server" ]; then
        ext="keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth"
    else
        ext="keyUsage=digitalSignature\nextendedKeyUsage=clientAuth"
    fi
    openssl req -new -key "$OUT/$name-key.pem" -subj "$subject" -out "$OUT/$name.csr"
    printf "%b" "$ext" > "$OUT/$name.ext"
    openssl x509 -req -in "$OUT/$name.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca-key.pem" \
        -CAcreateserial -days "$DAYS" -sha256 -extfile "$OUT/$name.ext" -out "$OUT/$name.pem"
    rm -f "$OUT/$name.csr" "$OUT/$name.ext"
}

# 2. One server certificate per node, the SANs carry the node name and its address
for entry in $NODES; do
    name="${entry%%=*}"
    addr="${entry##*=}"
    node_dir="$OUT/$name"
    mkdir -p "$node_dir"
    if [ -f "$node_dir/server.pem" ]; then
        echo "$name: certificate already exists, skipping"
        continue
    fi
    sign_cert "$name-server" "/CN=$name" "subjectAltName=DNS:$name,DNS:localhost,IP:$addr,IP:127.0.0.1" server
    cp "$OUT/ca.pem" "$node_dir/ca.pem"
    cp "$OUT/$name-server.pem" "$node_dir/server.pem"
    cp "$OUT/$name-server-key.pem" "$node_dir/server-key.pem"
    echo "$name: server certificate generated (SAN: $name, $addr)"
done

# 3. A shared client certificate for the sentinel agents and etcdctl
if [ ! -f "$OUT/client.pem" ]; then
    sign_cert "client" "/CN=sentinel-client" "" client
    echo "client certificate generated"
fi

echo
echo "Done. Layout:"
find "$OUT" -type f | sort
echo
echo "Distribute: each node needs its own directory (server.pem/server-key.pem/ca.pem) plus client.pem and client-key.pem for the agent."
echo "Keep ca-key.pem on this machine only, it signs future certificates."
