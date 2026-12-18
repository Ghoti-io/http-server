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
# Print the OCSP (authority information access) and CRL distribution point
# URLs of certificates, one per line, sorted and without repeats: the part of
# tests/data/urls/cert-urls.txt that comes from certificates. Each argument
# is a PEM bundle or a DER certificate. Needs openssl.
#
# Usage: tools/extract-cert-urls.sh FILE... | sort -u

set -eu
[ $# -ge 1 ] || { echo "usage: extract-cert-urls.sh FILE..." >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for f in "$@"; do
  if grep -q 'BEGIN CERTIFICATE' "$f" 2>/dev/null; then
    # Split a bundle into one file a certificate.
    awk -v d="$work" '/BEGIN CERTIFICATE/{n++} {print > (d "/c" n ".pem")}' "$f"
    for c in "$work"/c*.pem; do
      openssl x509 -noout -text -in "$c" 2>/dev/null
    done
    rm -f "$work"/c*.pem
  else
    openssl x509 -inform der -noout -text -in "$f" 2>/dev/null || true
  fi
done | grep -o 'URI:[^ ]*' | sed 's/^URI://' | grep '://' | sort -u
