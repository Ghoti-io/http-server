#!/bin/sh
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
# for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# Put the texts documentation/design.md cites into .specs/: every file
# tools/specs/SHA256SUMS names, fetched from the URL tools/specs/SOURCES gives
# for it and checked against the SHA-256 pinned there. The design is read
# against these bytes, not against whatever the URL serves later.
#
# .specs/ is excluded by .gitignore: only the pins are committed. A file
# already there that hashes as pinned is kept, so this needs no network once
# it has run. A fetched file that does not hash as pinned is removed and the
# script fails, naming it and the hash it got; so does a file in .specs/ that
# the manifest does not list.
#
# Usage:  tools/specs/fetch.sh
#
# GHSRV_SPECS_FROM=<dir> copies from a directory with the same layout instead
# of fetching (a mirror made by an earlier run); the hashes are checked the
# same way.

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
dest="$root/.specs"
sums="$root/tools/specs/SHA256SUMS"
sources="$root/tools/specs/SOURCES"

hash_of() {
  sha256sum "$1" | cut -d' ' -f1
}

pins() {
  grep -v '^#' "$sums" | grep -v '^$'
}

urls() {
  grep -v '^#' "$sources" | grep -v '^$'
}

# The two lists name the same files, or the manifest is broken.
if [ "$(pins | awk '{print $2}' | LC_ALL=C sort)" != \
     "$(urls | cut -f1 | LC_ALL=C sort)" ]; then
  echo "fetch.sh: SHA256SUMS and SOURCES do not name the same files" >&2
  exit 1
fi

failed=0
tmp=$(mktemp)
list=$(mktemp)
trap 'rm -f "$tmp" "$list"' EXIT

pins > "$list"
while read -r want path; do
  file="$dest/$path"
  if [ -f "$file" ] && [ "$(hash_of "$file")" = "$want" ]; then
    printf 'have    %s\n' "$path"
    continue
  fi
  mkdir -p "$(dirname "$file")"
  if [ -n "${GHSRV_SPECS_FROM:-}" ]; then
    if ! cp "$GHSRV_SPECS_FROM/$path" "$tmp" 2>/dev/null; then
      printf 'fetch.sh: %s is not in %s\n' "$path" "$GHSRV_SPECS_FROM" >&2
      failed=1
      continue
    fi
  else
    url=$(urls | awk -F'\t' -v p="$path" '$1 == p { print $2 }')
    if ! curl -fsSL --retry 2 -o "$tmp" "$url"; then
      printf 'fetch.sh: %s: fetching %s failed\n' "$path" "$url" >&2
      failed=1
      continue
    fi
  fi
  got=$(hash_of "$tmp")
  if [ "$got" != "$want" ]; then
    rm -f "$file"
    printf 'fetch.sh: %s has sha256 %s, the pin says %s\n' "$path" "$got" "$want" >&2
    failed=1
    continue
  fi
  cp "$tmp" "$file"
  printf 'got     %s\n' "$path"
done < "$list"

# Anything else in .specs/ is a text the design does not pin.
for file in $(cd "$dest" && find . -type f | sed 's#^\./##' | LC_ALL=C sort); do
  if ! pins | awk '{print $2}' | grep -qxF "$file"; then
    printf 'fetch.sh: .specs/%s is not in tools/specs/SHA256SUMS\n' "$file" >&2
    failed=1
  fi
done

exit $failed
