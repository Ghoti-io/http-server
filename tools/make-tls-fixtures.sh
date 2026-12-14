#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Make the certificates and keys the TLS tests and the example serve, in
# tests/data/tls/, with OpenSSL 3.4 or later (for -not_before/-not_after).
# Every certificate is valid 2020-01-01 to 2049-12-31, so the files may be
# made again at any date and nothing else changes. The tests read no byte of
# them as a constant.
#
#   root.der                  a self-signed CA, "http-server test root"
#   toy.der, toy.pkcs8        a P-256 server leaf naming toy.test,
#                             *.toy.test, 127.0.0.1 and ::1
#   rsa.der, rsa.pkcs8        an RSA server leaf naming rsa.test
#   other.der, other.pkcs8    a P-256 server leaf naming other.test
#   client.der, client.pkcs8  a P-256 client leaf (clientAuth)
#   *.pem                     the same certificates and keys as PEM, for the
#                             example program and the interop peers
#
# Usage (from the library root): tools/make-tls-fixtures.sh

set -eu
out=tests/data/tls
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
nb=20200101000000Z
na=20491231235959Z

openssl ecparam -name prime256v1 -genkey -noout -out "$work/root.key"
openssl req -x509 -new -key "$work/root.key" -sha256 \
  -subj "/CN=http-server test root" \
  -set_serial 1 -not_before $nb -not_after $na \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$work/root.pem"

ec_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
rsa_key() { openssl genrsa -out "$1" 2048 2>/dev/null; }

leaf() { # keymaker name serial ext...
  make_key=$1 name=$2 serial=$3
  shift 3
  "$make_key" "$work/$name.key"
  openssl req -new -key "$work/$name.key" -subj "/CN=$name test" \
    -out "$work/$name.csr"
  : > "$work/$name.cnf"
  for e in "$@"; do printf '%s\n' "$e" >> "$work/$name.cnf"; done
  openssl x509 -req -in "$work/$name.csr" -CA "$work/root.pem" \
    -CAkey "$work/root.key" -sha256 -set_serial "$serial" \
    -not_before $nb -not_after $na \
    -extfile "$work/$name.cnf" -out "$work/$name.pem"
  openssl x509 -in "$work/$name.pem" -outform der -out "$out/$name.der"
  openssl pkcs8 -topk8 -nocrypt -in "$work/$name.key" -outform der \
    -out "$out/$name.pkcs8"
  cp "$work/$name.pem" "$out/$name.pem"
  openssl pkcs8 -topk8 -nocrypt -in "$work/$name.key" -out "$out/$name.key.pem"
}

server_ext='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'
leaf ec_key toy 16 "$server_ext" \
  'subjectAltName=DNS:toy.test,DNS:*.toy.test,IP:127.0.0.1,IP:::1'
leaf rsa_key rsa 17 "$server_ext" 'subjectAltName=DNS:rsa.test'
leaf ec_key other 18 "$server_ext" 'subjectAltName=DNS:other.test'
leaf ec_key client 19 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth'

openssl x509 -in "$work/root.pem" -outform der -out "$out/root.der"
cp "$work/root.pem" "$out/root.pem"
openssl version > "$out/OPENSSL"
