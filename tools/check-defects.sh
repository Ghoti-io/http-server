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
# check-defects: show that the tests turn red for each planted defect.
#
# A gate that has never been seen to fail is not known to be a gate. This
# copies the tree, plants one defect in the copy by an exact textual edit,
# builds it and runs the one test program (or the fuzz replay) written to
# catch it, and requires that the run FAIL and that the failure name the test
# (or the fuzz invariant) written for that defect. It first runs the unpatched
# copy, which must pass: if the control fails, every "caught" below would only
# be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy that
# passes - reported as a surviving defect, which looks like a gap in the tests
# and is a stale patch - so an anchor that does not match exactly once is its
# own error, named as such.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# Each plant's copy is deleted as soon as its result is read (its log is
# kept until the gate ends), so the gate holds the control and one plant on
# disk at a time, never one build tree per plant.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> <exe-extension> [make arguments...]
# The make arguments (PREFIX=..., BUILD=...) are passed to every nested make.
#
# Environment:
#   GHOTI_CHECK_JOBS      the nested makes' -j; `make check-defects` passes
#                         the outer make's own -j, so that nesting never runs
#                         more jobs than the caller asked for. Capped at 4.
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
EXE="${3?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
shift 3
JOBS=${GHOTI_CHECK_JOBS:-1}
case $JOBS in
  ''|*[!0-9]*) JOBS=1 ;;
esac
[ "$JOBS" -gt 4 ] && JOBS=4
[ "$JOBS" -lt 1 ] && JOBS=1
# Kept in a variable: inside a function "$@" is the function's own arguments.
MARGS="-j$JOBS $*"
LIMIT=${GHOTI_PLANT_TIMEOUT:-900}

# Run a command with the time limit, where the platform has `timeout`; exit
# status 124 means it was stopped at the limit.
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$LIMIT" "$@"
  else
    "$@"
  fi
}

# The parent make's flags (a jobserver whose descriptors this shell does not
# have, -j, variable overrides) would only confuse the nested makes; what they
# need is passed in MARGS.
unset MAKEFLAGS MFLAGS

ROOT=$(pwd)
SCRATCH="$ROOT/build/defects"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

# A copy of everything the build reads, and NOT of the build tree: this gate
# runs as a prerequisite of `make test`, so under -j the original tree can be
# half written while it is copied. The control builds from nothing in its own
# directory, and each defect copies the finished control.
copy_tree() {
  dest=$1
  mkdir -p "$dest"
  for d in src include tests tools pkgconfig documentation examples; do
    [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$dest/"
  done
  cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$dest/"
}

fail=0

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $MARGS \
    && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests (or\n' >&2
  printf 'passed the %ss limit), so no\n' "$LIMIT" >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

# plant <name> <file> <program> <expected failure> <old> <new> [<old> <new>]...
#
# Each <old> must occur exactly once in <file> when its edit is applied; the
# edits are applied in order, so one plant can add a field and use it.
#
# <program> is a unit-test executable, whose <expected failure> is the name of
# the test that must fail, or `fuzz-replay`, whose <expected failure> is the
# invariant message the fuzz harness prints before it aborts. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  python3 - "$dir/$file" "$@" <<'PY'
import sys
path, edits = sys.argv[1], sys.argv[2:]
if not edits or len(edits) % 2:
    sys.stderr.write("edits come in <old> <new> pairs\n")
    sys.exit(3)
text = open(path).read()
for old, new in zip(edits[0::2], edits[1::2]):
    if text.count(old) != 1:
        sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
        sys.exit(3)
    text = text.replace(old, new)
open(path, "w").write(text)
PY
  rc=$?
  if [ $rc -ne 0 ]; then
    printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
    rm -rf "$dir"
    fail=1
    return
  fi
  if cmp -s "$ROOT/$file" "$dir/$file"; then
    printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
    rm -rf "$dir"
    fail=1
    return
  fi
  # A fresh timestamp, so that make rebuilds the object whatever the clock.
  touch "$dir/$file"
  # The control's programs came along in the copy. One whose path did not
  # match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$dir/$BUILD_DIR"/apps/test* "$dir/$BUILD_DIR"/apps/*.a \
    "$dir/$BUILD_DIR"/apps/*.so* "$dir/$BUILD_DIR"/apps/fuzz
  if [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="invariant: $expect"
  else
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe$EXE" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="FAILED.*$expect"
  fi
  if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$exe" "$LIMIT" >&2
    fail=1
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
    fail=1
  elif grep -q "$pattern" "$dir.log"; then
    printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
    fail=1
  fi
  rm -rf "$dir"
}


# ---- The shared message layer --------------------------------------------------

# A 100 sent when the content is wanted although content has already arrived.
plant expect-100-after-content src/message/message.c testMessage \
  'MessageExpect.NoHundredAfterContentHasArrivedOrTheResponseStarted' \
  '          !state->content_received && !state->content_complete) {' \
  '          1) {'

# A 100 sent to an HTTP/1.0 request.
plant expect-100-to-http10 src/message/message.c testMessage \
  'MessageExpect.HttpOneZeroIgnoresEveryExpectation' \
  '  if (request->kind == GHSRV_ENGINE_HTTP1 && request->version_minor == 0) {' \
  '  if (0) {'

# A final response without a 100 does not close (E41).
plant expect-no-close-after src/message/message.c testMessage \
  'MessageExpect.AFinalResponseWithoutAHundredClosesHttp1' \
  '      a = GHSRV_EXPECT_CLOSE_AFTER;' \
  '      a = GHSRV_EXPECT_NONE;'

# A 204 framed as content, so Content-Length goes on it.
plant content-length-on-204 src/message/message.c testMessage \
  'MessageContent.HeadOneXxTwoOhFourAndThreeOhFourCarryNone' \
  '  if (s < 200 || s == 204 || s == 304 || method_is(response, "HEAD")) {' \
  '  if (s < 200 || s == 304 || method_is(response, "HEAD")) {'

# A 2xx to CONNECT framed as content, so it gets Transfer-Encoding.
plant te-on-connect-2xx src/message/message.c testMessage \
  'MessageContent.ATwoXxToConnectIsATunnelAndOnlyThat' \
  '  } else if (s < 300 && method_is(response, "CONNECT")) {' \
  '  } else if (0) {'

# A handler's Content-Length let through to the head.
plant handler-content-length-honored src/message/message.c testMessage \
  'MessageFields.TheFramingAndConnectionFieldsAreTheLibrarys' \
  '  static const char * const always[] = {"content-length",
      "transfer-encoding",' \
  '  static const char * const always[] = {
      "transfer-encoding",'

# Each limit's status mapped wrong (V6, E45).
plant status-414-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_TARGET:
    return 414;' \
  '  case GHSRV_REFUSE_TARGET:
    return 400;'
plant status-501-method-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_METHOD:
    return 501;' \
  '  case GHSRV_REFUSE_METHOD:
    return 400;'
plant status-431-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_FIELDS:
    return 431;' \
  '  case GHSRV_REFUSE_FIELDS:
    return 400;'
plant status-413-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_BODY:
    return 413;' \
  '  case GHSRV_REFUSE_BODY:
    return 400;'
plant status-505-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_VERSION:
    return 505;' \
  '  case GHSRV_REFUSE_VERSION:
    return 400;'
plant status-chunk-line-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_CHUNK_LINE:
    return 400;' \
  '  case GHSRV_REFUSE_CHUNK_LINE:
    return 413;'
plant status-trailers-wrong src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_TRAILERS:
    return 431;' \
  '  case GHSRV_REFUSE_TRAILERS:
    return 413;'
plant status-oom-not-503 src/message/message.c testMessage \
  'MessageRefusal.EachCauseHasItsStatusAndClosesHttp1' \
  '  case GHSRV_REFUSE_OUT_OF_MEMORY:
    return 503;' \
  '  case GHSRV_REFUSE_OUT_OF_MEMORY:
    return 500;'

if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED\033[0m\n' >&2
  exit 1
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
