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
# and through the ways running them side by side can go wrong:
#
#   parallel       several plants on four workers, all caught: exit 0, one
#                  result line each, in the order listed
#   parallel-pass  one of them passes with its defect planted: exit 1
#   flaky-control  the unpatched copy fails under load: exit 1
#   lost-worker    a worker is killed holding a plant: exit 1
#   all-lost       every worker is killed: exit 1, and the gate still ends
#   lost-result    a plant's result never arrives: exit 1
#   dead-worker    every result arrives and a worker still ends badly: exit 1
#   unrun          a plant queued after the queue was run: exit 1
#   twins          two plants of one name, which would share a tree: exit 1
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

# The stand-in for make. FAKE_PASS names a plant whose run passes all the
# same, and FAKE_CONTROL=fail fails the unpatched copy's runs under load.
# FAKE_MODE=pass succeeds at everything; FAKE_MODE=fail
# fails the plant's run, naming every `[check: tag]` in the tests, as a
# program that failed that assertion would, or for a fuzz replay every
# invariant the harnesses name.
cat > "$WORK/fakemake" <<'FAKE'
#!/bin/sh
# Whether this run fails: the control passes, a copy with a plant in it fails
# in FAKE_MODE=fail.
red=0
case ${PWD##*/} in
  control) ;;
  control-load-*) [ "${FAKE_CONTROL:-pass}" = fail ] && red=1 ;;
  "${FAKE_PASS:-}") ;;
  *) [ "${FAKE_MODE:-pass}" = fail ] && red=1 ;;
esac
case "$*" in
  *fuzz-replay*)
    if [ $red -eq 1 ]; then
      sed -n 's/.*Broken("\([a-z0-9-]*\)").*/invariant: \1/p' tests/fuzz/*.cpp
      exit 1
    fi
    ;;
  *TEST_EXECUTABLES*)
    if [ $red -eq 1 ]; then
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
# run <label> <script> <mode> <expected exit> <expected text> [only [workers]]
# FAKE_PASS and FAKE_CONTROL are read from the environment.
run() {
  label=$1 script=$2 mode=$3 want=$4 text=$5 only=${6:-$last} workers=${7:-1}
  ( cd "$WORK/lib" && FAKE_MODE=$mode GHOTI_PLANT_ONLY="$only" \
      GHOTI_PLANT_WORKERS=$workers \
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
run unmatched "$S" fail 1 "no-such-plant matches no plant" "$last no-such-plant"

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
open(sys.argv[2], "w").write(t.replace(old, "    :\n"))
PY
run miscount tools/miscount.sh fail 1 "the counts do not add up"

# Several plants side by side: the last six that name a tag, which the stand-in
# can satisfy.
names=$(awk '/^plant / { n = $2 } / @ [A-Za-z0-9_.-]+\047/ && n != "" { print n; n = "" }' \
    "$ROOT/tools/check-defects.sh" | tail -6)
many=$(echo $names)
first=${names%%"
"*}

run parallel "$S" fail 0 "6 caught by their named test" "$many" 4
got=$(sed -n 's/^check-defects: \([a-z0-9-]*\): caught by .*/\1/p' "$WORK/parallel.out")
if [ "$got" != "$names" ]; then
  printf 'check-defects-selftest: parallel: the result lines are not one per plant in the order listed:\n%s\n' \
    "$got" >&2
  status=1
fi

FAKE_PASS=$first run parallel-pass "$S" fail 1 "$first: .* PASSED with the defect planted" "$many" 4
FAKE_CONTROL=fail run flaky-control "$S" fail 1 "fails with no defect planted" "$many" 4

# mutate <new script> <line of check-defects.sh> <what replaces it>
mutate() {
  python3 - "$WORK/lib/$S" "$WORK/lib/$1" "$2" "$3" <<'PY'
import sys
src, dst, old, new = sys.argv[1:5]
t = open(src).read()
assert t.count(old + "\n") == 1, old
open(dst, "w").write(t.replace(old + "\n", new + "\n"))
PY
}

claim='    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue'
publish='    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"'
victim="case \$(sed -n 1p \"\$QUEUE/\$item/meta\") in"

mutate tools/lost-worker.sh "$claim" "$claim
    $victim $first) sh -c 'kill -9 \$PPID' ;; esac"
run lost-worker tools/lost-worker.sh fail 1 "$first: DID NOT RUN" "$many" 4

mutate tools/all-lost.sh "$claim" "$claim
    sh -c 'kill -9 \$PPID'"
run all-lost tools/all-lost.sh fail 1 "0 caught, 6 failed" "$many" 4

mutate tools/lost-result.sh "$publish" "$publish
    $victim $first) rm \"\$QUEUE/\$item/status\" ;; esac"
run lost-result tools/lost-result.sh fail 1 "$first: DID NOT RUN" "$many" 4

spawn='    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &'
mutate tools/dead-worker.sh "$spawn" \
  '    ( ( worker; exit 3 ); echo $? > "$QUEUE/exit.$w" ) &'
run dead-worker tools/dead-worker.sh fail 1 "was lost (exit status 3)" "$many" 4

mutate tools/unrun.sh run_queued "run_queued
plant selftest-unrun src/http-server.c testVersion 'Stand.In' 'x' 'y'"
run unrun tools/unrun.sh fail 1 "the counts do not add up" "$many selftest-unrun" 4

mutate tools/twins.sh run_queued "plant $first src/http-server.c testVersion 'Stand.In' 'x' 'y'
run_queued"
run twins tools/twins.sh fail 1 "$first: two plants have this name" "$many" 4

exit $status
