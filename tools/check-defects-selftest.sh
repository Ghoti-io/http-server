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
# check-defects-selftest: show that check-defects.sh can fail.
#
# check-defects.sh is a gate, and a gate that has never been seen to fail is
# not known to be one. It once printed its verdict before the last block of
# plants ran, so a failing plant in that block was reported on the screen and
# could not turn `make test` red. This drives the real script, with a `make`
# that is a stand-in (no build, so it takes a second), through the ways a plant
# can go wrong, and requires the exit status each time:
#
#   caught       the stand-in fails, naming every check tag: exit 0
#   passed       the stand-in passes with the defect planted: exit 1
#   stale        a plant of the last block, its anchor edited: exit 1
#   after        a plant written after the verdict: exit 1
#   miscount     a plant that never runs: exit 1
#
# The plant used is the last one in the file, so that the position of the last
# block is the thing under test. Usage (from the library root):
#   tools/check-defects-selftest.sh

set -u

ROOT=$(pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/check-defects-selftest.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/lib"
for d in src include tests tools pkgconfig documentation examples; do
  [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$WORK/lib/"
done
cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$WORK/lib/"
rm -rf "$WORK/lib/tools/oracle"

# The stand-in for make. FAKE_MODE=pass succeeds at everything; FAKE_MODE=fail
# fails the plant's run, naming every `[check: tag]` in the tests, as a
# program that failed that assertion would, or for a fuzz replay every
# invariant the harnesses name.
cat > "$WORK/fakemake" <<'FAKE'
#!/bin/sh
case "$*" in
  *fuzz-replay*)
    # The control copy, which nothing is planted in, passes.
    if [ "${FAKE_MODE:-pass}" = fail ] && [ "${PWD##*/}" != control ]; then
      sed -n 's/.*Broken("\([a-z0-9-]*\)").*/invariant: \1/p' tests/fuzz/*.cpp
      exit 1
    fi
    ;;
  *TEST_EXECUTABLES*)
    if [ "${FAKE_MODE:-pass}" = fail ]; then
      grep -oh '\[check: [A-Za-z0-9_.-]*\]' tests/*.h tests/unit/*.cpp
      echo '[  FAILED  ] Stand.In'
      exit 1
    fi
    ;;
esac
exit 0
FAKE
chmod +x "$WORK/fakemake"

last=$(grep '^plant ' "$ROOT/tools/check-defects.sh" | tail -1 | cut -d' ' -f2)
[ -n "$last" ] || { echo "selftest: no plant found" >&2; exit 2; }

status=0
# run <label> <script> <mode> <expected exit> <expected text> [only]
run() {
  label=$1 script=$2 mode=$3 want=$4 text=$5 only=${6:-$last}
  ( cd "$WORK/lib" && FAKE_MODE=$mode GHOTI_PLANT_ONLY="$only" \
      sh "$script" "$WORK/fakemake" build/linux/release "" ) > "$WORK/$label.out" 2>&1
  got=$?
  if [ "$got" -ne "$want" ] || ! grep -q -- "$text" "$WORK/$label.out"; then
    printf 'check-defects-selftest: %s: exit %s (wanted %s), text "%s" %s\n' \
      "$label" "$got" "$want" "$text" \
      "$(grep -q -- "$text" "$WORK/$label.out" && echo present || echo ABSENT)" >&2
    tail -15 "$WORK/$label.out" >&2
    status=1
  else
    printf 'check-defects-selftest: %s ok (exit %s)\n' "$label" "$got"
  fi
}

S=tools/check-defects.sh

run caught "$S" fail 0 "$last: caught by"
run passed "$S" pass 1 "PASSED with the defect planted"

# The last plant with its anchor edited so that it matches nothing.
python3 - "$WORK/lib/$S" "$WORK/lib/tools/stale.sh" "$last" <<'PY'
import sys
src, dst, name = sys.argv[1:4]
t = open(src).read()
i = t.index("\nplant %s " % name)
j = t.index("\n    '", i) + len("\n    '")
open(dst, "w").write(t[:j] + "~stale~" + t[j:])
PY
run stale tools/stale.sh fail 1 "THE PATCH DID NOT APPLY"

# A plant after the verdict: never run, and counted.
cp "$WORK/lib/$S" "$WORK/lib/tools/after.sh"
cat >> "$WORK/lib/tools/after.sh" <<AFTER
plant selftest-after-verdict src/http-server.c testVersion 'Stand.In @ none' 'x' 'y'
AFTER
run after tools/after.sh fail 1 "plant below the verdict"

# A plant the gate ran but did not count as caught: the counts must add up.
python3 - "$WORK/lib/$S" "$WORK/lib/tools/miscount.sh" <<'PY'
import sys
t = open(sys.argv[1]).read()
old = "    caught=$((caught + 1))\n"
assert t.count(old) == 1
open(sys.argv[2], "w").write(t.replace(old, ""))
PY
run miscount tools/miscount.sh fail 1 "the counts do not add up"

exit $status
