#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
umask 077

if [ -e certs ]; then
    echo "certs already exists" >&2
    exit 1
fi

workdir=$(mktemp -d .certs.XXXXXX)
trap 'rm -rf "$workdir"' EXIT

openssl ecparam -name prime256v1 -genkey -noout \
    -out "$workdir/ca.key"

openssl req -new -x509 -sha256 -days 365 \
    -key "$workdir/ca.key" \
    -subj '/CN=PQTLS Lab Test CA' \
    -config scripts/certificates.cnf \
    -extensions ca_ext \
    -out "$workdir/ca.crt"

openssl ecparam -name prime256v1 -genkey -noout \
    -out "$workdir/server.key"

openssl req -new \
    -key "$workdir/server.key" \
    -subj '/CN=localhost' \
    -out "$workdir/server.csr"

openssl x509 -req -sha256 -days 30 \
    -in "$workdir/server.csr" \
    -CA "$workdir/ca.crt" \
    -CAkey "$workdir/ca.key" \
    -CAcreateserial \
    -extfile scripts/certificates.cnf \
    -extensions server_ext \
    -out "$workdir/server.crt"

openssl verify -CAfile "$workdir/ca.crt" "$workdir/server.crt"

rm "$workdir/ca.key" "$workdir/server.csr"
mv "$workdir" certs

echo "local certificates generated"