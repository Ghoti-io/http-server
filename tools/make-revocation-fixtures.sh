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
# Make the client certificates the revocation tests use, in
# tests/data/revocation/, from the revocation fixture generator of the
# Ghoti.io certificate library (its tools/make-revocation-fixtures.sh), whose
# path is the argument. The leaves carry the URLs below, so a server that
# checks them goes to `ocsp.test` and `crl.test` (the tests answer those
# names themselves); every certificate and the list are valid for a century.
#
#   ca.der                    the CA the server trusts
#   ca.crl                    its list, with `revoked` on it
#   good.der, good.pkcs8      a client leaf (clientAuth) the list does not name
#   revoked.der, revoked.pkcs8  a client leaf the list names
#   selfsigned.der, selfsigned.pkcs8  a self-signed certificate that names the
#                             same list, which no server trusts
#
# Usage (from the library root): tools/make-revocation-fixtures.sh GENERATOR

set -eu
gen=${1:?usage: make-revocation-fixtures.sh GENERATOR}
out=tests/data/revocation
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
"$gen" --ocsp-url http://ocsp.test:8080/ocsp \
  --crl-url http://crl.test:8080/rev-ca.crl --client-auth --keep-keys "$work" \
  >/dev/null
cp "$work/rev-ca.der" "$out/ca.der"
cp "$work/rev-ca.crl" "$out/ca.crl"
for n in good revoked; do
  cp "$work/rev-$n.der" "$out/$n.der"
  openssl pkcs8 -topk8 -nocrypt -in "$work/rev-$n.key.pem" -outform der \
    -out "$out/$n.pkcs8"
done

openssl ecparam -name prime256v1 -genkey -noout -out "$work/self.key"
openssl req -x509 -new -key "$work/self.key" -sha256 -subj "/CN=self-signed client" \
  -set_serial 7 -days 36500 \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "extendedKeyUsage=clientAuth" \
  -addext "crlDistributionPoints=URI:http://crl.test:8080/rev-ca.crl" \
  -out "$work/self.pem"
openssl x509 -in "$work/self.pem" -outform der -out "$out/selfsigned.der"
openssl pkcs8 -topk8 -nocrypt -in "$work/self.key" -outform der \
  -out "$out/selfsigned.pkcs8"
