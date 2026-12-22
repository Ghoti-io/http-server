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
# the manifest does not list, and so does a manifest that lists nothing.
#
# Usage:  tools/specs/fetch.sh            fetch into .specs/
#         tools/specs/fetch.sh --check DIR
#
# GHSRV_SPECS_FROM=<dir> copies from a directory with the same layout instead
# of fetching (a mirror made by an earlier run); the hashes are checked the
# same way.
#
# --check DIR changes nothing: it fails unless DIR holds exactly the pinned
# files, each with its pinned hash. `make check-specs` runs it against
# .specs, or $GHSRV_SPECS_FROM, and once more against a copy with one byte
# changed, which must fail.

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
sums="$root/tools/specs/SHA256SUMS"
sources="$root/tools/specs/SOURCES"

hash_of() {
  sha256sum "$1" | cut -d' ' -f1
}

pins() {
  grep -v '^#' "$sums" | grep -v '^$' || true
}

urls() {
  grep -v '^#' "$sources" | grep -v '^$' || true
}

# A manifest that lists nothing would report every check as passed.
if [ -z "$(pins)" ]; then
  echo "fetch.sh: tools/specs/SHA256SUMS pins nothing; this would check nothing" >&2
  exit 1
fi

# The two lists name the same files, or the manifest is broken.
if [ "$(pins | awk '{print $2}' | LC_ALL=C sort)" != \
     "$(urls | cut -f1 | LC_ALL=C sort)" ]; then
  echo "fetch.sh: SHA256SUMS and SOURCES do not name the same files" >&2
  exit 1
fi

failed=0
tmp=$(mktemp)
list=$(mktemp)
found=$(mktemp)
trap 'rm -f "$tmp" "$list" "$found"' EXIT
pins > "$list"

# Every regular file under $1 that the manifest does not list, one per line;
# read line by line, so a name with a space in it is one name.
extras() {
  if [ -d "$1" ]; then
    (cd "$1" && find . -type f) | sed 's#^\./##' | LC_ALL=C sort > "$found"
  else
    : > "$found"
  fi
  while IFS= read -r file; do
    if ! awk '{print $2}' "$list" | grep -qxF -- "$file"; then
      printf '%s\n' "$file"
    fi
  done < "$found"
}

if [ "${1:-}" = "--check" ]; then
  dir=${2:-}
  if [ -z "$dir" ] || [ ! -d "$dir" ]; then
    printf 'fetch.sh: --check needs a directory, and %s is not one\n' "${dir:-(none)}" >&2
    exit 2
  fi
  while read -r want path; do
    if [ ! -f "$dir/$path" ]; then
      printf 'fetch.sh: %s is missing from %s\n' "$path" "$dir" >&2
      failed=1
    elif [ "$(hash_of "$dir/$path")" != "$want" ]; then
      printf 'fetch.sh: %s/%s does not hash as pinned\n' "$dir" "$path" >&2
      failed=1
    fi
  done < "$list"
  extra=$(extras "$dir")
  if [ -n "$extra" ]; then
    printf '%s\n' "$extra" | while IFS= read -r file; do
      printf 'fetch.sh: %s/%s is not in tools/specs/SHA256SUMS\n' "$dir" "$file" >&2
    done
    failed=1
  fi
  if [ $failed -eq 0 ]; then
    printf 'fetch.sh: %s files in %s hash as pinned\n' "$(wc -l < "$list" | tr -d ' ')" "$dir"
  fi
  exit $failed
fi

dest="$root/.specs"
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
extra=$(extras "$dest")
if [ -n "$extra" ]; then
  printf '%s\n' "$extra" | while IFS= read -r file; do
    printf 'fetch.sh: .specs/%s is not in tools/specs/SHA256SUMS\n' "$file" >&2
  done
  failed=1
fi

exit $failed
