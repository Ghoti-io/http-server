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
# The verdict is the last thing in this file, and tools/check-defects-selftest.sh
# (a prerequisite of `make test`) shows that a plant at the very end, and a
# plant that fails, turn it red.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# The plants run on parallel workers. Each plant gets a copy of the finished
# control, build directory included, so no two share a file, and the copy is
# deleted as soon as its run ends (its log is kept until the gate ends): the
# gate holds the control and one tree per worker on disk, never one per plant.
# The `plant` lines below only queue; the queue runs after the last of them.
# Results are printed whole, in the order the plants are listed. A plant with no
# result (its worker died, or its result was lost) did not run, and that is a
# failure. With more than one worker the unpatched copy is also run again for
# each test program, in among the plants and so under the same load: a test
# that fails there is one that could have "caught" a defect it cannot see.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> <exe-extension> [make arguments...]
# The make arguments (PREFIX=..., BUILD=...) are passed to every nested make.
#
# Environment:
#   GHOTI_PLANT_WORKERS   plants run at once. Default: half the CPUs this
#                         process may use, fewer if the memory available (the
#                         machine's, or a control group's limit) does not hold
#                         that many at GHOTI_PLANT_WORKER_MIB each with 1 GiB
#                         to spare; at least 1. Set 1 to run one at a time.
#                         A cap this script cannot read, such as one enforced
#                         by watching resident sizes, needs it set by hand.
#   GHOTI_PLANT_WORKER_MIB  memory one worker is allowed for, default 1024.
#   GHOTI_CHECK_JOBS      the nested makes' -j; `make check-defects` passes
#                         the outer make's own -j. Capped at 4; a plant's
#                         make is also held to the CPUs divided by the
#                         workers (never below 1).
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.
#   GHOTI_PLANT_ONLY      shell patterns, separated by spaces: only the plants
#                         whose names match one are run, and the gate says how many it skipped.
#                         For trying new plants; the gate is the full list.
#                         A pattern that matches no plant is an error.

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
EXTRA="$*"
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

# The CPUs this process may use: its affinity, cut to a control group's quota.
cpu_count() {
  n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    case $quota in
      ''|*[!0-9]*) ;;
      *) q=$((quota / period)); [ "$q" -lt "$n" ] && n=$q ;;
    esac
  fi
  [ "$n" -ge 1 ] || n=1
  echo "$n"
}

# MiB that can still be allocated: the machine's MemAvailable, or less if a
# control group above this process has less room (its limit, less what it
# holds that cannot be reclaimed). Prints 0 when neither can be read.
available_mib() {
  have=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)
  have=${have:-0}
  group=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  dir="/sys/fs/cgroup${group%/}"
  while :; do
    if [ -r "$dir/memory.max" ]; then
      limit=$(cat "$dir/memory.max")
      if [ "$limit" != max ]; then
        used=$(cat "$dir/memory.current")
        idle=$(awk '$1 == "inactive_file" { print $2 }' "$dir/memory.stat")
        room=$(( (limit - used + ${idle:-0}) / 1048576 ))
        [ "$room" -lt "$have" ] && have=$room
      fi
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
    case $dir in /sys/fs/cgroup*) ;; *) break ;; esac
  done
  echo "$have"
}

CPUS=$(cpu_count)
WORKERS=${GHOTI_PLANT_WORKERS:-}
if [ -z "$WORKERS" ]; then
  per=${GHOTI_PLANT_WORKER_MIB:-1024}
  case $per in
    ''|*[!0-9]*|0*)
      printf 'check-defects: GHOTI_PLANT_WORKER_MIB is not a positive number: %s\n' "$per" >&2
      exit 2 ;;
  esac
  WORKERS=$((CPUS / 2))
  fit=$(( ($(available_mib) - 1024) / per ))
  [ "$fit" -lt "$WORKERS" ] && WORKERS=$fit
  [ "$WORKERS" -ge 1 ] || WORKERS=1
fi
case $WORKERS in
  ''|*[!0-9]*|0*)
    printf 'check-defects: GHOTI_PLANT_WORKERS is not a positive number: %s\n' "$WORKERS" >&2
    exit 2 ;;
esac
# The control runs alone, so it is not held to a worker's share.
CARGS="-j$JOBS $EXTRA"
share=$((CPUS / WORKERS))
[ "$share" -ge 1 ] || share=1
[ "$JOBS" -gt "$share" ] && JOBS=$share
MARGS="-j$JOBS $EXTRA"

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
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $CARGS \
    && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $CARGS \
    && bounded "$MAKE_CMD" --no-print-directory check-counters $CARGS ) \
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
# invariant message the fuzz harness prints before it aborts, or
# `check-counters`, whose <expected failure> is what that gate says. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
#
# An <expected failure> of the form `Suite.Test @ tag` names one assertion:
# the defect is caught only if the run prints `[check: tag]`, which that
# assertion, and no other, carries in its failure message. A test can fail
# at a precondition, or together with others for a reason that has nothing
# to do with the defect; naming the assertion rules that out. It also holds
# when the defect then crashes the program, which prints no FAILED line
# (the tests' allocator poisons freed memory, so a read after free faults).
QUEUE="$SCRATCH/.queue"
mkdir "$QUEUE"
queued=0
controlled=''
skipped=0
total=0
caught=0
failed_plants=0
plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  total=$((total + 1))
  if [ -n "${GHOTI_PLANT_ONLY:-}" ]; then
    wanted=0
    n_only=0
    for only in $GHOTI_PLANT_ONLY; do
      n_only=$((n_only + 1))
      # shellcheck disable=SC2254
      case $name in
        $only) wanted=1; : > "$QUEUE/only.$n_only" ;;
      esac
    done
    if [ $wanted -eq 0 ]; then
      skipped=$((skipped + 1))
      return
    fi
  fi
  case $expect in
    *" @ "*)
      tag="[check: ${expect#* @ }]"
      uses=$(cat "$ROOT"/tests/*.h "$ROOT"/tests/unit/*.cpp | grep -F -c -- "$tag")
      if [ "$uses" -ne 1 ]; then
        printf 'check-defects: %s: %s is in the tests %s times, not once, so a match would not name one assertion\n' \
          "$name" "$tag" "$uses" >&2
        failed_plants=$((failed_plants + 1)); fail=1
        return
      fi
      ;;
  esac
  # A plant's tree and log carry its name, and two can be on the go at once.
  if [ -e "$QUEUE/name.$name" ]; then
    printf 'check-defects: %s: two plants have this name\n' "$name" >&2
    failed_plants=$((failed_plants + 1)); fail=1
    return
  fi
  : > "$QUEUE/name.$name"
  # With several workers, the unpatched copy also runs each test program
  # once, just ahead of the first plant that needs it.
  if [ "$WORKERS" -gt 1 ]; then
    case " $controlled " in
      *" $exe "*) ;;
      *)
        controlled="$controlled $exe"
        enqueue "control-load-$exe" "" "$exe" ""
        ;;
    esac
  fi
  enqueue "$name" "$file" "$exe" "$expect" "$@"
}

# enqueue <name> <file> <program> <expected failure> [<old> <new>]...
# Each edit goes to a file of its own, byte for byte.
enqueue() {
  queued=$((queued + 1))
  q="$QUEUE/$queued"
  mkdir "$q"
  printf '%s\n' "$1" "$2" "$3" "$4" > "$q/meta"
  shift 4
  edits=0
  for edit in "$@"; do
    edits=$((edits + 1))
    printf '%s' "$edit" > "$q/edit.$edits"
  done
  echo "$edits" >> "$q/meta"
}

# Run queued item $1 in a tree of its own. Status 0: the plant was caught (or
# the unpatched copy passed); 1: anything else, said on stderr.
run_one() {
  { IFS= read -r name; IFS= read -r file; IFS= read -r exe
    IFS= read -r expect; IFS= read -r edits; } < "$QUEUE/$1/meta"
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  if [ -n "$file" ]; then
    python3 - "$dir/$file" "$QUEUE/$1" "$edits" <<'PY'
import sys
path, queued, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
if not count or count % 2:
    sys.stderr.write("edits come in <old> <new> pairs\n")
    sys.exit(3)
edits = [open("%s/edit.%d" % (queued, n), newline="").read()
         for n in range(1, count + 1)]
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
      return 1
    fi
    if cmp -s "$ROOT/$file" "$dir/$file"; then
      printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    # A fresh timestamp, so that make rebuilds the object whatever the clock.
    touch "$dir/$file"
  fi
  if [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="invariant: $expect"
  elif [ "$exe" = check-counters ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory check-counters $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="check-counters: $expect"
  else
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe$EXE" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    case $expect in
      *" @ "*) pattern="\[check: ${expect#* @ }\]" ;;
      *) pattern="FAILED.*$expect" ;;
    esac
  fi
  ok=1
  if [ -z "$file" ]; then
    if [ $rc -eq 0 ]; then
      printf 'check-defects: control under load: %s passes\n' "$exe"
      ok=0
    else
      printf '\033[0;31mcheck-defects: control under load: %s fails with no defect planted (exit %s), so what it "catches" proves nothing\033[0m\n' \
        "$exe" "$rc" >&2
      tail -40 "$dir.log" >&2
    fi
  elif [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$exe" "$LIMIT" >&2
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
  elif grep -q -- "$pattern" "$dir.log"; then
    ok=0
    # What the plant made fail, so a plant caught only by a test's
    # precondition, or by a whole family of tests at once, shows here.
    if [ "$exe" = fuzz-replay ] || [ "$exe" = check-counters ]; then
      printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
    else
      failed=$(grep -o '^\[  FAILED  \] [A-Za-z0-9_/]*\.[A-Za-z0-9_/]*' "$dir.log" |
        sort -u | wc -l | tr -d ' ')
      first=$(grep -m1 -o '[A-Za-z0-9_./-]*:[0-9]*: Failure' "$dir.log" |
        sed 's/: Failure$//')
      printf 'check-defects: %s: caught by %s (%s tests failed; first failure at %s)\n' \
        "$name" "$expect" "$failed" "${first:-none, the program ended}"
    fi
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
  fi
  rm -rf "$dir"
  return $ok
}

# A worker takes queued items until none is left unclaimed; mkdir makes the
# claim, so that each item goes to one worker. Its output is kept whole, and
# the status file, renamed into place last, is what says the item ran.
worker() {
  exec < /dev/null
  item=0
  while [ "$item" -lt "$queued" ] && [ ! -e "$QUEUE/stop" ]; do
    item=$((item + 1))
    [ -d "$QUEUE/$item/claim" ] && continue
    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue
    run_one "$item" > "$QUEUE/$item/out" 2> "$QUEUE/$item/err"
    echo $? > "$QUEUE/$item/status.new"
    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"
  done
}

# Print item $1's output and count its result.
collect() {
  { IFS= read -r name; IFS= read -r file; } < "$QUEUE/$1/meta"
  verdict=lost
  if [ -f "$QUEUE/$1/status" ]; then
    cat "$QUEUE/$1/out"
    cat "$QUEUE/$1/err" >&2
    read -r verdict < "$QUEUE/$1/status"
  else
    printf '\033[0;31mcheck-defects: %s: DID NOT RUN: there is no result (its worker was lost, or never reached it)\033[0m\n' \
      "$name" >&2
  fi
  if [ -z "$file" ]; then
    [ "$verdict" = 0 ] || fail=1
  elif [ "$verdict" = 0 ]; then
    caught=$((caught + 1))
  else
    failed_plants=$((failed_plants + 1)); fail=1
  fi
}

run_queued() {
  [ "$queued" -gt 0 ] || return 0
  # The control's programs would come along in every copy. One whose path did
  # not match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$SCRATCH/control/$BUILD_DIR"/apps/test* "$SCRATCH/control/$BUILD_DIR"/apps/*.a \
    "$SCRATCH/control/$BUILD_DIR"/apps/*.so* "$SCRATCH/control/$BUILD_DIR"/apps/fuzz
  printf 'check-defects: %s plants on %s workers, make -j%s each\n' \
    "$((total - skipped))" "$WORKERS" "$JOBS"
  # An interrupted gate lets each worker finish the plant it is on.
  trap 'touch "$QUEUE/stop"; wait; exit 130' INT TERM HUP
  pids=''
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &
    pids="$pids $w:$!"
  done
  next=1
  while [ "$next" -le "$queued" ]; do
    if [ -f "$QUEUE/$next/status" ]; then
      collect "$next"
      next=$((next + 1))
      continue
    fi
    alive=0
    for p in $pids; do
      [ -f "$QUEUE/exit.${p%:*}" ] && continue
      kill -0 "${p#*:}" 2>/dev/null && alive=1
    done
    [ $alive -eq 1 ] || break
    sleep 1
  done
  wait
  # No worker is left: what has no result now did not run.
  while [ "$next" -le "$queued" ]; do
    collect "$next"
    next=$((next + 1))
  done
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    status=none
    [ -f "$QUEUE/exit.$w" ] && read -r status < "$QUEUE/exit.$w"
    if [ "$status" != 0 ]; then
      printf '\033[0;31mcheck-defects: worker %s was lost (exit status %s)\033[0m\n' "$w" "$status" >&2
      fail=1
    fi
  done
  trap - INT TERM HUP
}


# ---- The shared message layer --------------------------------------------------

# A 100 sent when the content is wanted although content has already arrived.
plant expect-100-after-content src/message/message.c testMessage \
  'MessageExpect.NoHundredAfterContentHasArrivedOrTheResponseStarted' \
    '          !state->content_received && !state->content_complete &&
          !state->no_content) {' \
    '          !state->no_content) {'

# A 100 sent to an HTTP/1.0 request.
plant expect-100-to-http10 src/message/message.c testMessage \
  'MessageExpect.HttpOneZeroIgnoresEveryExpectation' \
    '  if (request->kind == GHSRV_ENGINE_HTTP1 && request->version_minor == 0) {' \
    '  if (0) {'

# A final response without a 100 does not close.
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

# Each limit's status mapped wrong.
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

# ---- The HTTP/1.1 engine ---------------------------------------------------------

# A client engine given the server's table: the role decides the protocol.
plant role-h1-client-runs-server src/engine/engine.c testH1_client \
  'H1Client.IsBuiltAndWritesTheRequestExactly @ role-h1-client-runs-server' \
    '                                     : &ghsrv_h1_client_ops;' \
    '                                     : &ghsrv_h1_server_ops;'

# Reading goes on while a response is outstanding: a pipelined request is
# taken before the one ahead of it is answered.
plant pipelined-out-of-order src/engine/h1.c testH1_engine \
  'H1Pipelining.AnswersPipelinedRequestsInOrder' \
    '  h->x.st.content_complete = 1;
  h->rd = H1_READ_WAIT;' \
    '  h->x.st.content_complete = 1;
  h->rd = H1_READ_IDLE;'

# Content written in a response to HEAD.
plant body-to-head src/engine/h1.c testH1_engine \
  'H1Framing.NoContentToHead' \
    '      take = len;
    } else if (h->x.no_response_content) {' \
    '      take = len;
      out_put(h, data, len);
    } else if (h->x.no_response_content) {'

# Transfer-Encoding: chunked to an HTTP/1.0 client.
plant chunked-to-http10 src/engine/h1.c testH1_engine \
  'H1Framing.NoTransferEncodingToHttp10' \
    '    } else if (h->x.version_minor >= 1) {' \
    '    } else if (1) {'

# HTTP/1.0 kept alive.
plant http10-kept-alive src/engine/h1.c testH1_engine \
  'H1Persistence.ClosesAfterAnHttp10Request' \
    '  h->x.request_close = h->x.version_minor == 0 || close_token;' \
    '  h->x.request_close = close_token;'

# A request read after `Connection: close`.
plant request-after-close src/engine/h1.c testH1_engine \
  'H1Persistence.NoRequestIsReadAfterConnectionClose' \
    '  h->x.request_close = h->x.version_minor == 0 || close_token;' \
    '  h->x.request_close = h->x.version_minor == 0 || (close_token & 0);'

# After a parse error the bytes are skipped and parsing starts again: a
# resynchronized stream.
plant resynchronized-parse-error src/engine/h1.c testH1_engine \
  'H1Refusal.RefusedBytesAreNeverParsedAgain' \
    '      *out_consumed = used_total;
      refuse_codec(h, r);' \
    '      *out_consumed = cap;
      refuse_codec(h, r);' \
    '  case GHTTP_ERR_CORRUPT:
    refuse(h, GHSRV_REFUSE_MALFORMED);
    return;' \
    '  case GHTTP_ERR_CORRUPT: {
    GHTTP_Parser * fresh = NULL;
    if (ghttp_parser_create(GHTTP_PARSE_REQUEST, NULL, h->e->allocator,
            &fresh) == GHTTP_OK) {
      ghttp_parser_destroy(h->parser);
      h->parser = fresh;
      h->rd = H1_READ_IDLE;
      return;
    }
    refuse(h, GHSRV_REFUSE_MALFORMED);
    return;
  }'

# The rest of an unread body left in the stream on a kept connection.
plant unread-body-kept src/engine/h1.c testH1_engine \
  'H1Drain.DiscardsAnUnreadBodyWithinTheBoundAndKeepsTheConnection' \
    '    h->rd = H1_READ_DISCARD;
    // The discarding is timed from now' \
    '    h->rd = H1_READ_IDLE;
    // The discarding is timed from now'

# Any unread length is drained: the bound is not applied.
plant drain-bound-ignored src/engine/h1.c testH1_engine \
  'H1Drain.ClosesWhenTheUnreadBodyIsOverTheBound' \
    '  return remaining > (uint64_t)h->e->limits.h1_max_drain_bytes;' \
    '  return remaining > UINT64_MAX - 1;'

# The last chunk written after a mid-body failure.
plant last-chunk-after-failure src/engine/h1.c testH1_engine \
  'H1MidBody.ACutChunkedResponseHasNoLastChunk' \
    '  // The peer sees no response, or an incomplete one.
  cut_off_response(h);' \
    '  if (h->x.chunked) {
    out_str(h, "0\r\n\r\n");
  }
  cut_off_response(h);'

# A body shorter than its Content-Length sent as complete.
plant short-body-complete src/engine/h1.c testH1_engine \
  'H1MidBody.AShortDeclaredBodyIsCutOff' \
    '  if (ghsrv_message_length_end(&h->x.sent) != GHSRV_OK) {' \
    '  if (0) {'

# Content that ends with the connection, cut off by an orderly close: the
# peer would take it as complete.
plant close-delimited-not-reset src/engine/h1.c testH1_engine \
  'H1MidBody.ACloseDelimitedResponseIsReset' \
    '      delimited ? cut_close(h) : GHSRV_ENGINE_CLOSED;' \
    '      GHSRV_ENGINE_CLOSED;
  (void)delimited;'

# Content-Length on a 204.
plant length-on-204 src/engine/h1.c testH1_engine \
  'H1Framing.NoLengthOrCodingOn204' \
    '      (status == 204 || (status == 205 && head->content_length > 0))) {' \
    '      (status == 205 && head->content_length > 0)) {'

# The output bound not applied to content.
plant output-bound-ignored src/engine/h1.c testH1_engine \
  'H1Framing.ContentTakesWhatTheOutputBoundAllows' \
    '      size_t room = h->out_len < bound ? bound - h->out_len : 0;' \
    '      size_t room = SIZE_MAX + 0 * bound;'

# Reading never stops for an application that does not take the content.
plant unread-bound-ignored src/engine/h1.c testH1_engine \
  'H1Backpressure.StopsReadingAtTheUnreadBound' \
    '    if (cap > lim - h->x.unread) {' \
    '    if (0) {'

# `Date` missing from the engine's own 4xx and 5xx.
plant date-missing-on-4xx src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '  int ok = put_status_line(h, status) && put_date(h) &&
      put_sts' \
    '  int ok = put_status_line(h, status) &&
      put_sts'

# The codec refusals mapped wrong at the engine: a long target as fields,
# a transfer coding accepted, and the codec running out of memory as 500.
plant engine-414-wrong src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '    case GHTTP_LIMIT_PART_TARGET:
      refuse(h, GHSRV_REFUSE_TARGET);' \
    '    case GHTTP_LIMIT_PART_TARGET:
      refuse(h, GHSRV_REFUSE_FIELDS);'
plant engine-501-coding-accepted src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '      (codings.count != 1 || codings.other)) {' \
    '      (codings.count == 0)) {'
plant engine-oom-not-503 src/engine/h1.c testH1_engine \
  'H1Refusal.OutOfMemoryIs503' \
    '  if (!fields_from(h, ghttp_request_headers_const(req), &h->fields,
          &h->fields_cap, &n)) {
    refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);' \
    '  if (!fields_from(h, ghttp_request_headers_const(req), &h->fields,
          &h->fields_cap, &n)) {
    refuse(h, GHSRV_REFUSE_INTERNAL);' \
    '  case GHTTP_ERR_OOM:
    refuse(h, GHSRV_REFUSE_OUT_OF_MEMORY);' \
    '  case GHTTP_ERR_OOM:
    refuse(h, GHSRV_REFUSE_INTERNAL);'

# The HTTP/2 preface answered as a request.
plant h2-preface-answered src/engine/h1.c testH1_engine \
  'H1Refusal.TheHttp2PrefaceIsClosedSilently' \
    '        memcmp(h->prefix, kH2Preface, sizeof kH2Preface - 1) == 0) {' \
    '        memcmp(h->prefix, kH2Preface, sizeof kH2Preface - 1) == 99) {'

# A handler run for a request refused at its head (an expectation that
# cannot be met).
plant handler-run-for-417 src/engine/h1.c testH1_engine \
  'H1Continue.AnswersAnUnknownExpectationWith417' \
    '  if (expect == GHSRV_EXPECT_FAILED) {' \
    '  if (0) {'

# No 100 when the content is wanted.
plant no-100-when-wanted src/engine/h1.c testH1_engine \
  'H1Continue.SendsHundredWhenTheContentIsWanted' \
    '  if (expect == GHSRV_EXPECT_CONTINUE) {' \
    '  if (0) {'

# The authority of an absolute-form target taken from Host.
plant absolute-authority-from-host src/engine/h1.c testH1_engine \
  'H1Target.AbsoluteFormTakesTheAuthorityFromTheTarget' \
    '  case GHTTP_TARGET_ABSOLUTE:
    return absolute_target(h, t, tn);' \
    '  case GHTTP_TARGET_ABSOLUTE: {
    int r = absolute_target(h, t, tn);
    h->x.head.authority = host != NULL ? host : "";
    h->x.head.authority_len = host_len;
    return r;
  }'

# ---- The HTTP/1.1 timeouts -----------------------------------------------------------

# The head timeout restarted by each byte (slowloris).
plant head-timeout-per-byte src/engine/h1.c testH1_engine \
  'H1Timeout.TheHeadTimeoutRunsFromTheFirstByte' \
    '  case H1_READ_HEAD:
  case H1_READ_DISCARD:
    break;' \
    '  case H1_READ_HEAD:
    h->head_start = now_ms;
    break;
  case H1_READ_DISCARD:
    break;'

# No body stall timeout.
plant body-stall-missing src/engine/h1.c testH1_engine \
  'H1Timeout.ABodyStallTimesOutAt30Seconds' \
    '      (h->body.failed ||
          now >= ghsrv_rate_stall_at(&h->body, t->body_stall_ms))) {' \
    '      (h->body.failed)) {'

# The body rate floor never applied.
plant body-floor-missing src/engine/rate.c testH1_engine \
  'H1Timeout.TheBodyRateFloorApplies' \
    '      r->failed = 1;
      break;' \
    '      break;'

# The write window measured from the last write rather than its own start.
plant write-window-from-last-call src/engine/h1.c testH1_engine \
  'H1Timeout.WriteProgressIsMeasuredOverAWindow' \
    '  if (h->write_win_running) {
    ghsrv_rate_progress(&h->wr, now_ms, n);
  } else {
    h->wr.last = now_ms;
  }' \
    '  if (h->write_win_running) {
    ghsrv_rate_progress(&h->wr, now_ms, n);
    h->wr.win_start = now_ms;
    h->wr.win_bytes = n;
  } else {
    h->wr.last = now_ms;
  }'

# No write stall timeout.
plant write-stall-missing src/engine/h1.c testH1_engine \
  'H1Timeout.AWriteStallCancelsAndResets' \
    '      (h->wr.failed || now >= ghsrv_rate_stall_at(&h->wr, t->write_stall_ms))) {' \
    '      (h->wr.failed)) {'

# The idle timeout never closing.
plant idle-never-closes src/engine/h1.c testH1_engine \
  'H1Timeout.IdleStagesACloseWithoutAResponse' \
    '  if (h->rd == H1_READ_IDLE && h->out_len == 0 &&
      now >= add_sat(h->idle_start, t->h1_idle_ms)) {' \
    '  if (0) {'

# The lingering close past its 2 s and past its 64 KiB.
plant linger-past-2s src/engine/h1.c testH1_engine \
  'H1Timeout.TheLingeringCloseEndsAfterTwoSeconds' \
    '    if (h->linger_running && now >= add_sat(h->linger_start, t->linger_ms)) {' \
    '    if (h->linger_running &&
        now >= add_sat(h->linger_start, 2 * (uint64_t)t->linger_ms)) {'
plant linger-past-64k src/engine/h1.c testH1_engine \
  'H1Timeout.TheLingeringCloseEndsAfter64KiB' \
    '    if (h->linger_discarded >= bound) {' \
    '    if (h->linger_discarded > bound) {'

# The drain deadline not enforced.
plant drain-deadline-missing src/engine/h1.c testH1_engine \
  'H1Timeout.TheDrainDeadlineCancelsAndResets' \
    '  if (h->draining && now >= h->drain_deadline) {' \
    '  if (0) {'

# ---- The request object and the connection layer ------------------------------

# A call made away from the connection's thread run there and then, on the
# caller's thread, instead of being carried to the connection's loop.
plant cross-thread-call-run-inline src/request/request.c testSession \
  'Session.ACallFromAnotherThreadRunsOnTheConnectionsThread' \
    '  if (gcu_thread_get_current_id() == r->loop_thread &&
      gcu_fiber_current() == NULL) {' \
    '  if (r != NULL && gcu_fiber_current() == NULL) {'

# The library's letting go taking the application's references with it: the
# request is freed while the handler still holds it.
plant request-freed-while-held src/request/request.c testSession \
  'Session.ARequestHeldByTheHandlerIsNotFreedUnderIt' \
    '  request->session = NULL;
  clear_bits(request, GHSRV_REF_LIBRARY);' \
    '  request->session = NULL;
  clear_bits(request, SIZE_MAX);'

# A completion run inside the call that reports it, rather than posted.
plant completion-run-inline src/request/request.c testSession \
  'Session.ACompletionIsPostedNotRunInline' \
    '  if (call->done.fn == NULL) {
    call_free(call);' \
    '  if (call->done.fn == NULL ||
      (call->done.fn(call->request, result, call->done.user_data), 1)) {
    call_free(call);'

# A request the application let go of without a response left unanswered.
plant release-without-response-ignored src/session/session.c testSession \
  'Session.ReleasedWithoutAResponseIs500AndClose' \
    '  if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
    fail_exchange(s, r);' \
    '  if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
    let_go(s, r);'

# The first read not asking for the content: no 100 (Continue).
plant first-read-no-100 src/session/session.c testSession \
  'Session.TheFirstReadSendsHundred' \
    '    GHSRV_Result k = ghsrv_engine_consume(s->engine, now(s), r->exchange, 0);' \
    '    GHSRV_Result k = GHSRV_OK;'

# Content taken from the engine as it arrives rather than as it is read, so
# a reader that never reads no longer holds the peer back.
plant content-taken-on-arrival src/session/session.c testSession \
  'Session.ContentNotTakenStopsTheReading' \
    '  memcpy(r->body + r->body_len, ev->data, ev->len);
  r->body_len += ev->len;' \
    '  memcpy(r->body + r->body_len, ev->data, ev->len);
  r->body_len += ev->len;
  (void)ghsrv_engine_consume(s->engine, now(s), r->exchange, ev->len);' \
    '  if (r->slice_len > 0) {
    GHSRV_Result k =
        ghsrv_engine_consume(s->engine, now(s), r->exchange, r->slice_len);
    if (k != GHSRV_OK) {
      return k;
    }
    r->slice_len = 0;
  }' \
    '  r->slice_len = 0;'

# Handed-over content never given back.
plant handover-never-released src/request/request.c testSession \
  'Session.HandedOverContentIsReleasedOnce' \
    '    release((void *)call->data, call->release_user);' \
    '    (void)release;'

# The allocation-failure path that leaks: the request object kept when its
# head cannot be copied.
plant oom-leaks-the-request src/request/request.c testSession \
  'Session.EachAllocationRefusedLeaksNothing' \
    '  if (block == NULL) {
    gcu_allocator_free(allocator, r);' \
    '  if (block == NULL) {'


# ---- The HTTP/1.1 engine's invariants, through its fuzz harness -----------------

# A cancel reported twice for one exchange.
plant fuzz-cancel-twice src/engine/h1.c fuzz-replay \
  'a cancel delivered twice' \
    '      ev->refusal = why.refusal;
    }' \
    '      ev->refusal = why.refusal;
      if (h->pending_count < H1_PENDING_MAX) {
        h->pending[h->pending_count++] = *ev;
      }
    }'

# The exchange kept after a failure was answered with 500 and close, so the
# application can still write a response after the engine said it would
# write nothing more.
plant fuzz-write-after-close src/engine/h1.c fuzz-replay \
  'a write after close' \
    '  int written = put_simple_response(h, 500);
  exchange_forget(h);' \
    '  int written = put_simple_response(h, 500);'

# A request refused with 417 handed to the application as well.
plant fuzz-handler-for-refused src/engine/h1.c fuzz-replay \
  'a handler run for a refused request' \
    '    refuse(h, GHSRV_REFUSE_EXPECTATION);
    return;
  }' \
    '    refuse(h, GHSRV_REFUSE_EXPECTATION);
  }'

# Content reported past the unread bound.
plant fuzz-unread-bound src/engine/h1.c fuzz-replay \
  'limit exceeded' \
    '    if (cap > lim - h->x.unread) {' \
    '    if (0) {'

# The next request read before the one ahead of it is answered.
plant fuzz-responses-out-of-order src/engine/h1.c fuzz-replay \
  'responses out of order' \
    '  h->x.st.content_complete = 1;
  h->rd = H1_READ_WAIT;' \
    '  h->x.st.content_complete = 1;
  h->rd = H1_READ_IDLE;'

# The allocation-failure path that leaks: the parser kept when the output
# buffer cannot be reserved.
plant oom-leaks-the-parser src/engine/h1.c testH1_engine \
  'H1Refusal.EachAllocationRefusedLeaksNothing' \
    '  if (!out_reserve(h, 0)) {
    ghttp_parser_destroy(h->parser);' \
    '  if (!out_reserve(h, 0)) {'

# ---- Review follow-ups: time, timers, Expect ---------------------------------

# A call the protocol refuses keeps its time.
plant time-kept-on-refusal src/engine/engine.c testH1_engine \
  'H1Exchange.ARefusedCallKeepsNoTime' \
    '  if (r != GHSRV_OK) {
    engine->now_ms = before;' \
    '  if (0) {
    engine->now_ms = before;'

# The rest of an unread body discarded on the rate window begun before the
# response, possibly long past.
plant discard-window-stale src/engine/h1.c testH1_engine \
  'H1Timeout.DiscardingRestartsTheRateWindow' \
    '    if (h->body_on) {
      body_timers_restart(h, h->e->now_ms);' \
    '    if (h->body_on) {
      h->body.last = h->e->now_ms;'

# Output waiting in a closed connection is never bounded.
plant write-stall-closed src/engine/h1.c testH1_engine \
  'H1Timeout.AHalfClosedPeerThatNeverReadsIsAbortedAtTheStall' \
    '  // Write progress first, and in a closing state too: output the peer does' \
    '  if (cs == GHSRV_ENGINE_CLOSED) {
    return 0;
  }
  // Write progress first, and in a closing state too: output the peer does'

# A failed body window holds the deadline at now after the body is no longer
# timed.
plant failed-flag-spins src/engine/h1.c testH1_engine \
  'H1Timeout.AFailedBodyWindowDoesNotSpinAfterTheResponse' \
    '  if (h->pending_count > 0) {
    return e->now_ms;
  }
  GHSRV_EngineCloseState cs = e->close_state;' \
    '  if (h->pending_count > 0 || h->body.failed) {
    return e->now_ms;
  }
  GHSRV_EngineCloseState cs = e->close_state;'

# The body timers start at the head while the client waits for its 100.
plant body-timers-before-hundred src/engine/h1.c testH1_engine \
  'H1Continue.TheBodyTimersWaitForTheHundred' \
    '  if (framing != GHTTP_FRAMING_NONE && !continue_owed(h)) {' \
    '  if (framing != GHTTP_FRAMING_NONE) {'

# A body stall after the response head answers 408 into the response.
plant stall-after-head-408 src/message/message.c testH1_engine \
  'H1Timeout.ABodyStallAfterTheHeadClosesWithoutAStatus' \
    '  case GHSRV_TIMEOUT_BODY_PROGRESS:
    if (state->response_started) {' \
    '  case GHSRV_TIMEOUT_BODY_PROGRESS:
    if (0) {'

# Output taken does not push the write stall back.
plant write-stall-not-reset src/engine/h1.c testH1_engine \
  'H1Timeout.OutputTakenPushesTheWriteStallBack' \
    '  if (h->write_win_running) {
    ghsrv_rate_progress(&h->wr, now_ms, n);
  } else {
    h->wr.last = now_ms;
  }' \
    '  if (h->write_win_running && now_ms >= h->wr.win_start) {
    h->wr.win_bytes += n;
  }'

# The engine keeps the first calendar it was given.
plant date-frozen src/engine/engine.c testH1_engine \
  'H1Framing.DateFollowsANewWallClock' \
    '  engine->has_wall_clock = 1;
  engine->wall_clock_s = unix_seconds;' \
    '  if (!engine->has_wall_clock) {
    engine->wall_clock_s = unix_seconds;
  }
  engine->has_wall_clock = 1;'

# The session reads the calendar once.
plant date-frozen-session src/session/session.c testSession \
  'Session.DateFollowsTheCalendar' \
    '  if (s->config.unix_s != NULL) {' \
    '  if (s->config.unix_s != NULL && !s->engine->has_wall_clock) {'

# The body floor taken as 1000 bytes a second rather than 1024.
plant floor-1000 src/engine/rate.c testH1_engine \
  'H1Timeout.TheBodyFloorIsExactly10240BytesAWindow' \
    '(uint64_t)min_bytes_per_second * window_ms' \
    '(uint64_t)(1000 + 0 * min_bytes_per_second) * window_ms'

# Exactly the drain bound left unread closes.
plant drain-bound-ge src/engine/h1.c testH1_engine \
  'H1Drain.ExactlyTheBoundIsDrained' \
    '  return remaining > (uint64_t)h->e->limits.h1_max_drain_bytes;' \
    '  return remaining >= (uint64_t)h->e->limits.h1_max_drain_bytes;'

# The codec's 16 MiB chunk cap kept under a larger content cap.
plant chunk-cap-16mib src/engine/h1.c testH1_engine \
  'H1Limits.AChunkIsBoundedByTheContentCapOnly' \
    '  cl.max_chunk_size = e->limits.body_max_bytes;' \
    '  if (cl.max_chunk_size > cl.max_body_bytes) {
    cl.max_chunk_size = cl.max_body_bytes;
  }'

# An expectation on a request with no content closes after the response.
plant no-content-expect-closes src/message/message.c testH1_engine \
  'H1Continue.NoContentNeedsNoHundredAndNoClose' \
    '        !state->continue_sent && !state->content_complete &&
        !state->no_content) {' \
    '        !state->continue_sent && !state->content_complete) {'

# A 100 to a request with no content.
plant no-content-hundred src/message/message.c testSession \
  'Session.NoHundredForARequestWithNoContent' \
    '          !state->content_received && !state->content_complete &&
          !state->no_content) {' \
    '          !state->content_received && !state->content_complete) {'

# The 100 waits for a read the handler may never make.
plant hundred-only-at-read src/session/session.c testSession \
  'Session.AHandlerThatReturnsSendsHundred' \
    '  if (r != NULL && content_undecided(r)) {' \
    '  if (0) {'

# ---- Review follow-ups: errors, memory, framing, targets -------------------

# An error of the library's own while reading, not counted.
plant invalid-uncounted src/engine/h1.c testH1_engine \
  'H1Internal.AnErrorWhileReadingIs500AndClose' \
    '    // library called it wrong.
    h->e->internal_errors++;' \
    '    // library called it wrong.'

# An error of the library's own before the response head, closed without
# the 500.
plant internal-failure-unanswered src/engine/h1.c testH1_engine \
  'H1Internal.AnErrorInACallBeforeTheHeadIs500AndClose' \
    '  if (cs != GHSRV_ENGINE_OPEN || !put_simple_response(h, 500)) {' \
    '  if (1) {'

# The room for the engine's own responses not kept above the output.
plant reserve-dropped src/engine/h1.c testH1_engine \
  'H1Refusal.The503IsWrittenWhenTheOutputIsFull' \
    '    more += H1_OUTPUT_RESERVE;' \
    '    more += h->out_cap == 0 ? H1_OUTPUT_RESERVE : 0;'

# The connection layer's want of memory answered as a failed handler, 500.
plant session-oom-as-500 src/session/session.c testSession \
  'Session.ContentThatCannotBeKeptIs503AndTheReadIsTold' \
    '  if (s->engine->ops->out_of_memory(s->engine, now(s), exchange) != GHSRV_OK) {' \
    '  if (1) {'

# Content let into a 205.
plant content-in-205 src/engine/h1.c testH1_engine \
  'H1Framing.NoContentIn205' \
    '    } else if (h->x.no_response_content) {
      return GHSRV_ERR_INVALID;' \
    '    } else if (0) {
      return GHSRV_ERR_INVALID;'

# A line too long for its target answered 400.
plant long-line-target-400 src/engine/h1.c testH1_engine \
  'H1Refusal.ALineTooLongForItsTargetIs414' \
    '          h->line_target_len + kShortestLineAround > h->max_line) {' \
    '          h->line_target_len + kShortestLineAround == 0) {'

# Content-Type let into a trailer section.
plant trailer-content-type src/message/message.c testH1_engine \
  'H1Framing.TrailersRefuseFieldsTheHeadMustCarry' \
    '      "content-type", "content-encoding",' \
    '      "content-encoding",'

# Any scheme taken in an absolute-form target.
plant absolute-any-scheme src/engine/h1.c testH1_engine \
  'H1Target.AbsoluteFormTakesOnlyHttpSchemes' \
    '  if (name_is(t, i, "http")) {' \
    '  if (!name_is(t, i, "https")) {'

# The notice of a release that could not be posted, never made up for.
plant released-unseen-ignored src/session/session.c testSession \
  'Session.AReleaseWhoseNoticeCannotBePostedIsFoundLater' \
    '    if (!r->response_ended && ghsrv_request_released_unseen(r)) {' \
    '    if (0) {'

# ---- Review follow-ups: calls from other threads, refusals, the wire ---------

# Content written from another thread kept as the caller's pointer rather
# than copied at the call, so the caller's later change is what is sent.
plant write-not-copied src/request/request.c testSession \
  'Session.AWriteFromAnotherThreadIsCopiedAtTheCall' \
    'GHSRV_CALL_WRITE, done, copy ? len : 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (copy) {
    if (len > 0) {
      memcpy(call_extra(c), data, len);
    }
    c->data = (const uint8_t *)call_extra(c);' \
    'GHSRV_CALL_WRITE, done, copy ? len : 0, &c);
  if (r != GHSRV_OK) {
    return noted(request, r);
  }
  if (copy) {
    if (len > 0) {
    }
    c->data = (const uint8_t *)data;'

# Handed-over content whose call fails on the connection's thread, after
# the caller's thread was told it was accepted, never released.
plant handover-offthread-refused-not-released src/request/request.c testSession \
  'Session.HandedOverFromAnotherThreadIsReleasedOnTheConnectionsThread' \
    '    } else {
      ghsrv_call_complete(c, r);
    }' \
    '    } else {
      c->release = NULL;
      ghsrv_call_complete(c, r);
    }'

# A chunk line too long because of its size's digits refused as content
# too large.
plant chunk-size-as-body src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '    case GHTTP_LIMIT_PART_CHUNK_SIZE:
    case GHTTP_LIMIT_PART_CHUNK_EXTENSION:
      refuse(h, GHSRV_REFUSE_CHUNK_LINE);' \
    '    case GHTTP_LIMIT_PART_CHUNK_SIZE:
      refuse(h, GHSRV_REFUSE_BODY);
      return;
    case GHTTP_LIMIT_PART_CHUNK_EXTENSION:
      refuse(h, GHSRV_REFUSE_CHUNK_LINE);'

# The codec's content cap mapped to 400 rather than 413.
plant codec-body-not-413 src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '    case GHTTP_LIMIT_PART_BODY:
      refuse(h, GHSRV_REFUSE_BODY);' \
    '    case GHTTP_LIMIT_PART_BODY:
      refuse(h, GHSRV_REFUSE_MALFORMED);'

# The codec's field-section cap mapped to 400 rather than 431.
plant codec-fields-not-431 src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '    case GHTTP_LIMIT_PART_FIELD_SECTION:
      refuse(h, GHSRV_REFUSE_FIELDS);' \
    '    case GHTTP_LIMIT_PART_FIELD_SECTION:
      refuse(h, GHSRV_REFUSE_MALFORMED);'

# The codec's method cap mapped to 400 rather than 501.
plant codec-method-not-501 src/engine/h1.c testH1_engine \
  'H1Refusal.EachRefusalHasItsStatusDateAndClose' \
    '    case GHTTP_LIMIT_PART_METHOD:
      refuse(h, GHSRV_REFUSE_METHOD);' \
    '    case GHTTP_LIMIT_PART_METHOD:
      refuse(h, GHSRV_REFUSE_MALFORMED);'

# Transfer-Encoding written in a 1xx response, which has no content.
plant te-in-1xx src/engine/h1.c testH1_engine \
  'H1Framing.NoContentOn304OrInA1xx' \
    '        !put_response_fields(h, head->fields, head->field_count, status) ||
        !out_str(h, "\r\n")) {
      h->out_len = before;
      return GHSRV_ERR_OOM;' \
    '        !put_response_fields(h, head->fields, head->field_count, status) ||
        !out_str(h, "Transfer-Encoding: chunked\r\n") ||
        !out_str(h, "\r\n")) {
      h->out_len = before;
      return GHSRV_ERR_OOM;'

# The last chunk written when a refusal (here a malformed chunk) closes a
# response already begun.
plant last-chunk-after-refusal src/engine/h1.c testH1_engine \
  'H1MidBody.ARefusalMidBodyCancelsAndClosesWithoutAStatus' \
    '  case GHSRV_OUTCOME_CLOSE:
    if (close_delimited_body(h)) {' \
    '  case GHSRV_OUTCOME_CLOSE:
    if (h->x.chunked) {
      out_str(h, "0\r\n\r\n");
    }
    if (close_delimited_body(h)) {'

# The last chunk written when the application fails a response it began.
plant last-chunk-after-fail src/engine/h1.c testH1_engine \
  'H1MidBody.AFailedChunkedResponseHasNoLastChunk' \
    '  if (h->x.wr != H1_WRITE_NONE) {
    cut_off_response(h);
    return GHSRV_OK;
  }
  // No head yet' \
    '  if (h->x.wr != H1_WRITE_NONE) {
    if (h->x.chunked) {
      out_str(h, "0\r\n\r\n");
    }
    cut_off_response(h);
    return GHSRV_OK;
  }
  // No head yet'

# A request released mid-response ended as if complete, with the last
# chunk, rather than cut off.
plant last-chunk-after-release src/session/session.c testSession \
  'Session.ReleasedMidResponseCutsItOff' \
    '  if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
    fail_exchange(s, r);' \
    '  if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
  if (r->head_sent) {
    (void)ghsrv_engine_send_trailers(s->engine, now(s), r->exchange, NULL, 0);
  }
  fail_exchange(s, r);'

# A refusal or timeout that closes a close-delimited response closed in
# order, which ends its content as if complete.
plant close-outcome-not-abortive src/engine/h1.c testH1_engine \
  'H1MidBody.ATimeoutInACloseDelimitedResponseResets' \
    '    if (close_delimited_body(h)) {
      close_now(h, cut_close(h));' \
    '    if (close_delimited_body(h)) {
      close_now(h, GHSRV_ENGINE_CLOSED);'

# A failure with no head answered 500 and Connection: close, but neither
# the staged close nor the exchange's end follow: the engine reads on and
# the application may still write. Seen from outside, on the wire.
plant fuzz-fail-keeps-exchange src/engine/h1.c fuzz-replay \
  'a write after close\|a handler run after the connection said it closes' \
    '  int written = put_simple_response(h, 500);
  exchange_forget(h);
  if (!written) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return GHSRV_OK;
  }
  staged_close(h);' \
    '  int written = put_simple_response(h, 500);
  if (!written) {
    close_now(h, GHSRV_ENGINE_CLOSED);
    return GHSRV_OK;
  }'

# A session whose content buffer grows by doubling past the unread bound.
plant content-buffer-past-bound src/session/session.c testSession \
  'Session.ContentBuffersStayWithinTheUnreadBound' \
    '  if (n > most && need <= most) {
    n = most;
  }' \
    '  (void)most;'

# A session over HTTP/2 that says its requests came by HTTP/1.1, holds their
# content to HTTP/1.1's bound, or asks HTTP/1.1's engine to refuse them.
plant h2-session-protocol src/request/request.c testSession \
  'H2Session.ARequestIsHandledAndAnswered @ h2-session-protocol' \
    '  if (request->version_major == 2) {' \
    '  if (request->version_major == 3) {'
plant h2-session-unread-bound src/session/session.c testSession \
  'H2Session.ContentBuffersFollowTheStreamsBound @ h2-session-unread-bound' \
    '  s->unread_max = s->engine->ops->unread_bound(s->engine);' \
    '  s->unread_max = s->engine->limits.h1_max_unread_body_bytes;'
plant h2-session-pressed src/session/session.c testSession \
  'H2Session.APressedServerRefusesTheStreamAlone @ h2-session-pressed' \
    '  if (s->engine->ops->over_budget(s->engine, now(s), exchange) != GHSRV_OK) {' \
    '  if (ghsrv_h1_over_budget(s->engine, now(s), exchange) != GHSRV_OK) {'

# Turns at a shared connection given by stream, so the first response holds
# back the rest; content behind a held head forgotten; a write that would fit
# what is left of the connection's window left waiting; and a canceled
# exchange's place never given back.
plant h2-session-starved src/engine/h2.c testSession \
  'H2Session.ResponsesTakeTurns @ h2-session-starved' \
    '  order_set(h, H2_BY_TURN, s, turn, s->served);' \
    '  order_set(h, H2_BY_TURN, s, turn, s->id);'
plant h2-session-behind-head src/engine/h2.c testSession \
  'H2Session.ContentBehindAHeldHeadIsSent @ h2-session-behind-head' \
    '    s->waits_on_head = left;
    return;' \
    '    return;'
plant h2-session-least src/engine/h2.c testSession \
  'H2Session.ASmallWriteFitsWhatIsLeftOfTheConnectionsWindow @ h2-session-least' \
    '    s = first(h, H2_BY_LEAST);' \
    '    return 0;'
plant h2-session-place-lost src/session/session.c testSession \
  'H2Session.ACanceledRequestKeepsItsPlaceUntilReleased @ h2-session-place-lost' \
    '    (void)ghsrv_engine_abort(s->engine, now(s), r->exchange);
  } else if' \
    '  } else if'

# The cleartext preface: a request answered only once 24 octets are in; one
# that begins as the preface does given to HTTP/1.1 an octet short; the head
# begun not timed; and a listener for HTTP/2 alone serving HTTP/1.1.
plant h2-sniff-waits src/driver/driver.c testDriver \
  'H2Socket.AShortRequestIsAnsweredWithoutWaiting @ h2-sniff-waits' \
    '  if (same < n) {' \
    '  if (same < n && len >= GHTTP_H2_PREFACE_SIZE) {'
plant h2-sniff-replay-drops src/driver/driver.c testDriver \
  'H2Socket.ARequestThatBeginsAsThePrefaceDoesKeepsEveryOctet @ h2-sniff-replay' \
    '      feed(d, conn, preface() + 1, d->prefaced - 1);' \
    '      d->prefaced == 2 || feed(d, conn, preface() + 2, d->prefaced - 2);'
plant h2-sniff-untimed src/driver/driver.c testDriver \
  'H2Socket.AHeadBegunAsThePrefaceIsTimedAsAnyHead @ h2-sniff-untimed' \
    '      (void)feed(d, conn, preface(), 1);' \
    '      (void)0;'
plant h2-only-serves-http1 src/driver/driver.c testDriver \
  'H2Socket.AListenerForHttp2AloneAnswersNothingElse @ h2-only-answers-http1' \
    '    if ((protocols & GHSRV_PROTOCOL_HTTP1) != 0) {' \
    '    if (protocols != 0) {'

# The driver's part in HTTP/2: h2 negotiated and not served, a renegotiation
# not acted on, a connection reset with its GOAWAY, and a stop not told.
plant h2-alpn-not-served src/driver/driver.c testTls \
  'TlsH2.ARequestIsServedOnItsStream @ h2-alpn-not-served' \
    '      (void)start_session(d, conn, GHSRV_ENGINE_HTTP2);' \
    '      close_unanswered(d, conn);'
plant h2-driver-renegotiation src/driver/driver.c testDriver \
  'H2Socket.ARenegotiationEndsAnHttp2Connection @ h2-driver-renegotiation' \
    '  } else if (d->session != NULL &&
      ghsrv_session_renegotiation(d->session) == GHSRV_OK) {' \
    '  } else if (d->session == NULL &&
      ghsrv_session_renegotiation(d->session) == GHSRV_OK) {'
plant h2-goaway-reset src/driver/driver.c testDriver \
  'H2Socket.AGoawayIsNotLostToAReset @ h2-goaway-reset' \
    '    if (pending == 0) {
      close_in_stages(d);
    }
    break;
  case GHSRV_ENGINE_CLOSED:' \
    '    if (pending == 0) {
      (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
    }
    break;
  case GHSRV_ENGINE_CLOSED:'
plant h2-stop-untold src/driver/driver.c testDriver \
  'H2Socket.AStopIsTwoGoawaysAndTheAcceptedAnswered @ h2-stop-untold' \
    '  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {' \
    '  (void)deadline;
  if (0) {'

# The bytes kept to recognize the HTTP/2 preface taken from the first feed
# of a head only, so a preface cut in two is refused with 505 instead of
# closed silently.
plant split-loses-prefix src/engine/h1.c testH1_engine \
  'H1Split.EveryCutGivesTheUncutResult' \
    '  size_t room = H1_PREFIX_BYTES - h->prefix_len;' \
    '  if (h->prefix_len > 0) {
    return;
  }
  size_t room = H1_PREFIX_BYTES - h->prefix_len;'

# A session that stops ticking once the connection has closed, so the
# output a closed connection still has to write is never bounded.
plant session-tick-stops-at-close src/session/session.c testSession \
  'Session.AClosedConnectionsOutputIsStillBoundedByTheWriteRule' \
    '  for (int i = 0; i < TICK_ROUNDS; i++) {' \
    '  for (int i = 0; i < TICK_ROUNDS && !s->closed; i++) {'

# A call from another thread on a request the library has let go of,
# posted to the connection's loop, which may be gone by then.
plant post-after-let-go src/request/request.c testSession \
  'Session.ACallAfterTheLibraryLetGoFailsAtOnceFromAnyThread' \
    '  if (!r->attached) {
    // The library has let go' \
    '  if (0) {
    // The library has let go'

# A call refused for want of memory forgotten, so a handler that gives up
# after it is blamed with 500 for what was the server's want of memory.
plant memory-refusal-blamed-on-handler src/request/request.c testSession \
  'Session.AHandlerThatGivesUpAfterARefusalForMemoryIs503' \
    '  if (result == GHSRV_ERR_OOM) {
    gcu_atomic_size_store(&request->memory_refused, 1);' \
    '  if (0) {
    gcu_atomic_size_store(&request->memory_refused, 1);'

# ---- The connection driver ---------------------------------------------------

# Reading on while a response is outstanding, so a pipelined request is
# parsed before the one ahead of it is answered, and a peer that sends
# without end is read without end.
plant read-during-pipelined-response src/driver/driver.c testDriver \
  'H1Socket.PipelinedRequestIsNotReadWhileAResponseIsOutstanding' \
    '    int want = ghsrv_session_wants_read(s);' \
    '    int want = 1;
    (void)ghsrv_session_wants_read;'
plant paused-read-unbounded src/driver/driver.c testDriver \
  'H1Socket.PausedReadIsBoundedByTheHoldBuffer' \
    '    int want = ghsrv_session_wants_read(s);' \
    '    int want = 1;
    (void)ghsrv_session_wants_read;'

# A response that says close, followed by an abortive close: unread bytes
# from the peer turn it into a reset that can destroy the response.
plant write-done-closes-at-once src/driver/driver.c testDriver \
  'H1Socket.WriteDoneHalfClosesThenLingers' \
    '    // stages once it is written.
    if (pending == 0) {
      close_in_stages(d);
    }' \
    '    // stages once it is written.
    if (pending == 0) {
      (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));
    }'

# The peer closed its side and the connection is closed before the
# response has been handed on.
plant closed-drops-output src/driver/driver.c testDriver \
  'H1Socket.ClosedWritesTheResponseFirst' \
    '    // side is let go as soon as the FIN is out.
    if (pending == 0) {' \
    '    // side is let go as soon as the FIN is out.
    if (pending == 0 || pending > 0) {'

# A response the engine abandoned, closed as if it were whole: the FIN
# lets the peer take the part sent for all of it.
plant aborted-closes-orderly src/driver/driver.c testDriver \
  'H1Socket.AbortedResetsAtOnce' \
    '    // unread resets the connection.
    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));' \
    '    // unread resets the connection.
    close_in_stages(d);'

# The connection's deadline set once and never again, so every timer after
# the first fires at the wrong time.
plant deadline-not-rearmed src/driver/driver.c testDriver \
  'H1Socket.DeadlineFollowsTheSessionAfterEveryFlush' \
    '  (void)gnio_conn_set_deadline(c, at == GHSRV_DEADLINE_NONE ? GNIO_NEVER : at);' \
    '  if (d->ticks == 0 && gnio_conn_deadline(c) == GNIO_NEVER) {
    (void)gnio_conn_set_deadline(c, at == GHSRV_DEADLINE_NONE ? GNIO_NEVER : at);
  }'

# A deadline already passed, ticked inside the flush instead of left to the
# connection's next call.
plant deadline-fires-in-flush src/driver/driver.c testDriver \
  'H1Socket.PastDeadlineFiresAtTheNextCall' \
    '  uint64_t at = ghsrv_session_next_deadline(s);' \
    '  uint64_t at = ghsrv_session_next_deadline(s);
  if (at != GHSRV_DEADLINE_NONE && at <= clock_ms(d)) {
    (void)ghsrv_session_tick(s);
    at = ghsrv_session_next_deadline(s);
  }'

# The early notice of the peer's half-close taken as the end, so pipelined
# requests sent before a half-close go unanswered.
plant hangup-cancels src/driver/driver.c testDriver \
  'H1Socket.PipelinedRequestsThenHalfCloseGetEveryResponse' \
    '  if (d->is_hook && d->hook.on_hangup != NULL) {' \
    '  (void)held;
  if (!d->is_hook) {
    (void)gnio_conn_close(conn, GNIO_END_LOCAL);
    return;
  }
  if (d->is_hook && d->hook.on_hangup != NULL) {'

# More handed to the connection than it has room for.
plant output-past-room src/driver/driver.c testDriver \
  'H1Socket.FlushNeverExceedsTheOutputRoom' \
    '    size_t n = len < room ? len : room;' \
    '    size_t n = room > 0 ? len : 0;'

# The session told that all of its output was taken when the connection
# took only part of it.
plant consume-more-than-written src/driver/driver.c testDriver \
  'H1Socket.ConsumeIsExactlyWhatNetTook' \
    '    if (ghsrv_session_output_consume(s, n) != GHSRV_OK) {' \
    '    if (ghsrv_session_output_consume(s, len) != GHSRV_OK) {'

# The lingering close's two bounds passed in each other's places.
plant linger-bounds-swapped src/driver/driver.c testDriver \
  'H1Socket.LingeringCloseIsBoundedAtTwoSecondsAndSixtyFourKiB' \
    '    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,
                      d->limits.linger_max_discard_bytes));' \
    '    (void)gone(d, gnio_conn_close_staged(c, d->limits.linger_max_discard_bytes,
                      d->timeouts.linger_ms));'

# The session kept past the connection's end, so a read the application
# has waiting is never told and later calls are taken as if it were live.
plant session-after-end src/driver/driver.c testDriver \
  'H1Socket.NothingRunsAfterTheConnectionEnds @ session-ended-with-connection' \
    '  d->session = NULL;
  ghsrv_session_destroy(s);
  driver_free(d, in_call);' \
    '  d->session = NULL;
  (void)s;
  (void)in_call;'

# The tail of a staged close left without the write rule, so a peer that
# takes none of it holds the closing connection for ever.
plant staged-tail-unbounded src/driver/driver.c testDriver \
  'H1Socket.StagedCloseTailIsBoundedByTheWriteRule' \
    '  GNIO_Result ruled = gnio_conn_set_write_progress(c, &rule);' \
    '  GNIO_Result ruled = GNIO_OK;
  (void)rule;'

# ---- The server -----------------------------------------------------------------

# The session's wake ignored, so what a call from another thread produces
# waits for the next connection event.
plant wake-ignored src/driver/driver.c testServer \
  'Server.ResponseFromAnotherThreadIsWritten' \
    '  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d->ended || d->session == NULL) {
    return;
  }
  enter(d);
  flush(d);' \
    '  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d != NULL) {
    return;
  }
  enter(d);
  flush(d);'

# The request's peer taken from the socket, so a PROXY listener reports the
# proxy as the client.
plant peer-address-from-socket src/driver/driver.c testServer \
  'Server.RequestPeerIsTheProxyClientOnAProxyListener' \
    '    d->info = *config->info;' \
    '    d->info = *config->info;
    d->info.peer = config->info->socket_peer;
    d->info.local = config->info->socket_local;'

# Connections and requests allocated outside the server's budget.
plant budget-not-charged src/server/server.c testServer \
  'Budget.SessionsAndRequestsAreChargedToTheServerBudget' \
    '  c.allocator = gnio_budget_allocator(gnio_server_budget(s->net));' \
    '  c.allocator = s->base;'

# The driver made on the default allocator instead of the one it is given
# (the server's budget), so its memory is never charged.
plant driver-not-charged src/driver/driver.c testServer \
  'Budget.AConnectionsDriverSessionAndHeadAreChargedThenGivenBack @ driver-charged-to-budget' \
    '  GHSRV_Driver * d = gcu_allocator_calloc(a, 1, sizeof *d);' \
    '  GHSRV_Driver * d = gcu_allocator_calloc(ghsrv_allocator_default(), 1, sizeof *d);' \
    '  gcu_allocator_free(d->allocator, d);' \
    '  gcu_allocator_free(ghsrv_allocator_default(), d);'

# Attaching a loop that does nothing, so the server has no loop to accept
# on.
plant attach-loop-stubbed src/server/server.c testServer \
  'Server.AnAttachedLoopServesAndIsWaitedForByDestroy @ attached-loop-listens' \
    '      loops_done(server, gnio_server_attach_loop(server->net, loop, &l));' \
    '      loops_done(server, GNIO_OK);'

# Adopting a listener that does nothing, so nothing accepts on it.
plant adopt-listener-stubbed src/server/server.c testServer \
  'Server.AnAdoptedListenerServes @ adopted-listener-serves' \
    '      : gnio_server_adopt_listener(
            server->net, on->native, on->family, &lc, &listener);' \
    '      : GNIO_OK;'

# One server thread whatever the count asked for.
plant run-threads-one src/server/server.c testLoopback \
  'Loopback.ManyClientsOverSeveralThreads @ clients-spread-over-loops' \
    '  return loops_done(server, gnio_server_run_threads(server->net, count));' \
    '  return loops_done(server, gnio_server_run_threads(server->net, 1));'

# A pressed budget not consulted at a new head, so it is served.
plant pressure-not-read-at-head src/session/session.c testServer \
  'Budget.PressureAtTheDefaultShareIsExactToTheByte @ pressure-at-share-refused' \
    '  if (s->config.pressed != NULL && s->config.pressed(s->config.pressed_user)) {' \
    '  if (0) {'

# The same, under load: sixteen clients whose responses come from worker
# threads wait for an event that never comes.
plant wake-ignored-under-load src/driver/driver.c testLoopback \
  'LoopbackWorkers.HandlersAnsweringFromOtherThreadsUnderLoad @ worker-responses-under-load' \
    '  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d->ended || d->session == NULL) {
    return;
  }
  enter(d);
  flush(d);' \
    '  GHSRV_Driver * d = (GHSRV_Driver *)user;
  if (d != NULL) {
    return;
  }
  enter(d);
  flush(d);'

# The destroy refusal counting a live request twice, once as the request and
# once as the budget memory `net` reports as held elsewhere. (Ignoring the
# request count alone changes nothing a caller can see: `net` still refuses
# on the request's memory and reports it as the one thing held.)
plant destroy-counts-request-twice src/server/server.c testServer \
  'Server.DestroyIsRefusedWhileTheApplicationHoldsARequest' \
    '  if (requests > 0 && net_held == 1) {' \
    '  if (requests > 0 && net_held == 1 && 0) {'
# ...and the refusal blind to open connections.
plant destroy-ignores-connections src/server/server.c testServer \
  'Server.DestroyIsRefusedWhileConnectionsRun' \
    '  return gcu_atomic_size_load(&server->connections) +' \
    '  return 0 +'

# A listener made once the server is stopping.
plant listen-after-stop src/server/server.c testServer \
  'Server.ListenAfterStopIsRefused' \
    '  if (server->stopping || server->destroying) {
    (void)GCU_MUTEX_UNLOCK(server->lock);' \
    '  if (server->destroying) {
    (void)GCU_MUTEX_UNLOCK(server->lock);' \
    '    ghsrv_listener_free(record);
    return stopping(server) ? GHSRV_ERR_REFUSED : from_net(r);' \
    '    ghsrv_listener_free(record);
    return from_net(r);'

# This library's limits and timeouts not checked when the server is made.
plant config-unchecked src/server/server.c testServer \
  'Server.ConfigIsValidatedByBothLayers' \
    '  if (config == NULL || out_server == NULL || config->handler == NULL ||
      ghsrv_limits_validate(&config->limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(&config->timeouts) != GHSRV_OK ||
      (config->websocket != NULL && config->websocket->upgrade == NULL)) {' \
    '  if (config == NULL || out_server == NULL || config->handler == NULL) {'

# ---- Stopping ----------------------------------------------------------------------

# The sessions told to drain with no deadline, so a handler that never
# answers holds its connection until net's backstop.
plant stop-waits-on-handler src/driver/driver.c testServer_stop \
  'ServerStop.FinishesAtTheDrainDeadlineWithAHandlerThatNeverResponds' \
    '  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {' \
    '  (void)deadline;
  if (ghsrv_session_shutdown(d->session, UINT64_MAX / 2) != GHSRV_OK) {'

# The drain deadline never reaching the sessions: they cancel at the stop.
plant drain-deadline-ignored src/driver/driver.c testServer_stop \
  'ServerStop.EngineDrainDeadlineCancelsBeforeNetsBackstop @ answered-within-drain' \
    '  d->stop_deadline_ms = d->config.hooks.drain_deadline != NULL' \
    '  d->stop_deadline_ms = 0 != 0' 

# net's backstop set to a fixed hour, so a connection nothing else will end
# outlives the drain and the linger.
plant backstop-fixed-hour src/server/server.c testServer_stop \
  'ServerStop.NetsBackstopIsTheDrainPlusTheLinger @ backstop-not-past-drain-plus-linger' \
    '      from_net(gnio_server_stop(server->net, net_ms));' \
    '      from_net(gnio_server_stop(server->net, net_ms > 0 ? 3600000 : 0));'

# net's backstop set to the drain alone, so a lingering close is cut off at
# the drain deadline.
plant backstop-drain-alone src/server/server.c testServer_stop \
  'ServerStop.NetsBackstopIsTheDrainPlusTheLinger @ backstop-not-before-drain-plus-linger' \
    '      from_net(gnio_server_stop(server->net, net_ms));' \
    '      from_net(gnio_server_stop(server->net,
          net_ms == 0 || drain_ms < room ? drain_ms : room));'

# The engine given a drain deadline a second later than the stop's.
plant drain-deadline-late src/driver/driver.c testServer_stop \
  'ServerStop.EngineDrainDeadlineCancelsBeforeNetsBackstop @ drain-deadline-is-the-engines' \
    '  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {' \
    '  if (ghsrv_session_shutdown(d->session, deadline + 1000) != GHSRV_OK) {'

# A draining engine starting a new request: the stop reaches the session,
# but a head that completes during the drain is served.
plant drain-serves-new-head src/engine/h1.c testServer_stop \
  'ServerStop.HeadDuringDrainGets503AndClose @ drain-head-not-served' \
    '  if (h->draining) {
    refuse(h, GHSRV_REFUSE_DRAINING);' \
    '  if (0) {
    refuse(h, GHSRV_REFUSE_DRAINING);'

# The stop never reaching the sessions: an idle connection is not closed at
# the stop, and nothing is drained.
plant stop-not-reaching-sessions src/driver/driver.c testServer_stop \
  'ServerStop.IdleConnectionIsClosedAtOnce @ idle-closed-at-stop' \
    '  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {
    internal_error(d);
  }' \
    '  (void)deadline;'

# A second stop moving the drain deadline.
plant second-stop-extends src/server/server.c testServer_stop \
  'ServerStop.SecondStopKeepsTheEarlierDeadline @ second-stop-keeps-the-deadline' \
    '    server->drain_deadline = now + (drain_ms < room ? drain_ms : room);
    server->in_stop = 1;
  }' \
    '    server->in_stop = 1;
  }
  server->drain_deadline = now + (drain_ms < room ? drain_ms : room);'

# The allocation-failure path that leaks: a driver whose session could not
# be made never freed when its connection ends.
plant driver-oom-leaks-the-driver src/driver/driver.c testDriver \
  'H1Socket.EveryAllocationRefusedInTurnLeaksNothing' \
    '  GHSRV_Session * s = d->session;
  d->session = NULL;
  ghsrv_session_destroy(s);
  driver_free(d, in_call);' \
    '  GHSRV_Session * s = d->session;
  d->session = NULL;
  if (s == NULL) {
    return;
  }
  ghsrv_session_destroy(s);
  driver_free(d, in_call);'

# The accept that cannot make its driver leaving the connection counted, so
# a server that met it is never destroyed.
plant accept-oom-counts-a-connection src/server/server.c testBudget_pressure \
  'Budget.EveryAllocationOfAConnectionRefusedInTurn' \
    '  if (r != GHSRV_OK) {
    (void)gcu_atomic_size_fetch_sub(&s->connections, 1);' \
    '  if (r != GHSRV_OK) {'

# A handler's own call, made inside a call from outside every driver call,
# flushing from inside the session: the connection ends there and the session
# is freed under the handler's caller.
plant session-wakes-inside-its-own-frames src/session/session.c testDriver \
  'H1Socket.SyncEndInsideAHandlerWaitsForTheOutermostCall @ sync-end-under-handler' \
    '  enter(s);
  int changed = 0;
  GHSRV_Result result = perform(s, c, &changed);' \
    '  int changed = 0;
  GHSRV_Result result = perform(s, c, &changed);
  enter(s);'

# The drain deadline saturated to UINT64_MAX, which the engine refuses as
# no deadline: a stop with an endless drain drains nothing.
plant drain-deadline-unclamped src/server/server.c testServer_stop \
  'ServerStop.AnEndlessDrainStillDrains @ endless-drain-idle-closed' \
    '    server->drain_deadline = now + (drain_ms < room ? drain_ms : room);' \
    '    server->drain_deadline =
        drain_ms > UINT64_MAX - now ? UINT64_MAX : now + drain_ms;'

# A driver made without checking its timeouts: a zero write window and stall
# would reach the staged close, whose write rule `net` then refuses, leaving
# the closing connection's tail unbounded.
plant driver-timeouts-unchecked src/driver/driver.c testDriver \
  'H1Socket.NoDriverIsMadeWithAWriteRuleTheConnectionRefuses @ write-rule-zero-refused' \
    '  if (ghsrv_limits_validate(&limits) != GHSRV_OK ||
      ghsrv_timeouts_validate(&timeouts) != GHSRV_OK) {' \
    '  if (ghsrv_limits_validate(&limits) != GHSRV_OK) {'

# The timers of RFC 9112 section 9.5 as a peer on a socket meets them: each
# deadline the engine arms for one, removed, so that the connection is
# woken for it late or never.
plant head-deadline-not-armed src/engine/h1.c testDriver \
  'H1Socket.HeadTimeoutClosesAtTenSeconds @ head-408-at-ten-seconds' \
    '    d = min_u64(d, add_sat(h->head_start, t->h1_head_ms));' \
    '    (void)0;'

plant body-window-not-armed src/engine/h1.c testDriver \
  'H1Socket.SlowBodyClosedByTheRateFloor @ slow-body-408-at-floor' \
    '    d = min_u64(d, ghsrv_rate_window_end(&h->body, t->body_rate_window_ms));' \
    '    (void)0;'

plant write-window-not-armed src/engine/h1.c testDriver \
  'H1Socket.SlowReaderClosedByTheWriteRule @ slow-reader-ended-at-floor' \
    '      d = min_u64(d, ghsrv_rate_window_end(&h->wr, t->write_rate_window_ms));' \
    '      (void)0;'

# The engine reading bytes without first running the timers that have
# passed, so a deadline that passed while nothing called the connection is
# not acted on when an application call enters.
plant timers-not-run-at-entry src/engine/h1.c testDriver \
  'H1Socket.ATimerPassedWhenAnApplicationCallEntersActsInThatCall @ passed-timer-acts-in-the-call' \
    '  // outcome reports nothing (a staged close) lets them be read after it.
  if (run_timers(h, now_ms) && pop_event(h, ev)) {' \
    '  // outcome reports nothing (a staged close) lets them be read after it.
  if (0 && run_timers(h, now_ms) && pop_event(h, ev)) {'

# The library's own errors not counted.
plant internal-errors-not-counted src/driver/driver.c testDriver \
  'H1Socket.AnInternalErrorIsCounted @ internal-error-counted' \
    '    (void)gcu_atomic_size_fetch_add(d->config.hooks.internal_errors, 1);' \
    '    (void)0;'

# A call queued to the connection's loop just before the library let go,
# cancelled when that loop is destroyed: its completion, due on the same
# loop, which takes no more posts, is dropped instead of run there.
plant completion-lost-at-loop-destroy src/request/request.c testDriver \
  'H1Socket.ACallQueuedAsTheLoopIsDestroyedIsStillReported @ queued-call-reported-at-loop-destroy' \
    '  if (refused == GCU_LOOP_ERR_STATE && loop == call->request->loop &&' \
    '  if (refused == GCU_LOOP_ERR_STATE && 0 && loop == call->request->loop &&'

# A connection whose session cannot be made for want of memory left open
# and silent, with neither a response nor a close. Where the protocol is
# still being told apart, a connection with no session is closed at its
# first octets, so that is left off too.
plant open-oom-left-silent src/driver/driver.c testBudget_pressure \
  'Budget.EveryAllocationOfAConnectionRefusedInTurn @ sweep-arm-silent' \
    '    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
    return 0;
  }
  if (d->early_window) {' \
    '    (void)conn;
    d->sniffing = 0;
    return 0;
  }
  if (d->early_window) {'

# ---- Budget pressure ----------------------------------------------------------

# The pressure refusal answering 503 but keeping the connection: the
# exchange is canceled and a 503 written as if the handler had answered,
# with no close.
plant 503-without-close src/engine/h1.c testBudget_pressure \
  'Budget.PressedServerAnswers503WithConnectionClose' \
    '  engine->now_ms = now_ms;
  refuse(h, GHSRV_REFUSE_OVER_BUDGET);
  return GHSRV_OK;' \
    '  engine->now_ms = now_ms;
  const H1Why why = {GHSRV_CANCEL_REFUSED, 0, GHSRV_REFUSE_OVER_BUDGET};
  cancel_exchange(h, why);
  size_t before = h->out_len;
  h->own_write = 1;
  if (put_status_line(h, 503) && put_date(h) &&
      out_str(h, "Content-Length: 0\r\n\r\n")) {
    output_started(h, before);
  }
  h->own_write = 0;
  return GHSRV_OK;'

# The server's net limits not passed to net, which then runs on its own
# defaults (no pressure share, its own budget). Refusing an accept while the
# budget is pressed is net's own decision, guarded by net's plants; this
# library's part is passing the limits through.
plant net-limits-dropped src/server/server.c testBudget_pressure \
  'Budget.PressedServerRefusesAccepts @ net-limits-passed-through' \
    '  nc.limits = config->net_limits;' \
    '  gnio_limits_default(&nc.limits);'

# ---- The echo example -----------------------------------------------------------

# The echo answering before it reads, so a client that sent
# Expect: 100-continue is never asked for its content.
plant echo-answers-before-reading examples/echo.h testEcho \
  'EchoLoopback.ExpectContinueIsAskedForTheContent' \
    '  x->head = h;
  if (ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {' \
    '  x->head = h;
  x->responded = 1;
  if (ghsrv_request_respond(request, &h, 0, NULL) != GHSRV_OK ||
      ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK) {'

# The echo reading a request that has no content instead of answering it
# empty, so its response is chunked and carries a body.
plant echo-get-without-content-read examples/echo.h testEcho \
  'EchoLoopback.HeadAndGetWithoutContentAreEmpty @ get-without-content-is-empty' \
    '  } else if (is_head || !has_content) {' \
    '  } else if (is_head || (0 && !has_content)) {'

# The echo reading its next piece before the last is taken into the
# output, so a client that does not read makes the server queue copies of
# the body until the budget refuses one.
plant echo-reads-ahead-of-its-writes examples/echo.h testEcho \
  'EchoBounded.ALargeBodyIsEchoedWithinASmallerBudget @ echo-within-budget' \
    '  if (ghsrv_request_write(request, data, len, end, &done) != GHSRV_OK) {
    echo_done(x);
  }' \
    '  if (ghsrv_request_write(request, data, len, end, end ? &done : NULL) !=
          GHSRV_OK ||
      (!end && ghsrv_request_read(request, echo_read, x, NULL) != GHSRV_OK)) {
    echo_done(x);
  }'

# The targets a client tests with: fewer bytes than asked for, a digest of
# the last piece alone, no trailer section, and the slow answer at once.
plant echo-large-short examples/echo.h testEcho \
  'EchoRoutes.LargeIsThatManyBytesOfThePattern @ echo-large-short' \
    '    generate = (uint64_t)large;' \
    '    generate = (uint64_t)large - 1;'
plant echo-digest-partial examples/echo.h testEcho \
  'EchoRoutes.DigestSaysWhatTheContentWas @ echo-digest-partial' \
    '  x->digest = echo_digest(x->digest, data, len);' \
    '  x->digest = echo_digest(ECHO_DIGEST_EMPTY, data, len);'
plant echo-trailers-dropped examples/echo.h testEcho \
  'EchoRoutes.TrailersFollowTheEchoedContent @ echo-trailers-dropped' \
    '  if (ghsrv_request_finish(x->request, fields, n, &done) != GHSRV_OK) {' \
    '  if (ghsrv_request_finish(x->request, fields, 0, &done) != GHSRV_OK) {'
plant echo-slow-at-once examples/echo.h testEcho \
  'EchoRoutes.SlowAnswersAfterItsTime @ echo-slow-at-once' \
    '  gcu_thread_sleep(slow->ms);' \
    '  gcu_thread_sleep(0);'
plant echo-cookies-miscounted examples/echo.h testEcho \
  'EchoRoutes.CookiesAreCountedAndOwnNameAnswersInTheClear @ echo-cookies-miscounted' \
    '      size_t cookies = 1;' \
    '      size_t cookies = 0;'

# ---- TLS, proxies and HTTPS -----------------------------------------------------

# `h2` advertised by a listener of HTTP/1.1 alone.
plant alpn-h2-offered src/server/listener.c testTls \
  'TlsAlpn.AnH1ListenerDoesNotOfferH2 @ h2-not-offered-by-h1' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over != H2_NOT_SERVED) {
    b->alpn[n++] = "h2";' \
    '  {
    b->alpn[n++] = "h2";'

# `http/1.0` left off the list, so a client offering it alone is
# refused.
plant alpn-http10-dropped src/server/listener.c testTls \
  'TlsAlpn.NoProtocolAndHttp10AreServedInHttp1 @ http10-advertised' \
    '    b->alpn[n++] = "http/1.0";
' \
    ''

# A caller's ALPN list silently replaced instead of refused.
plant alpn-by-hand src/server/listener.c testListener \
  'ListenerConfig.TheAlpnListIsTheServers @ alpn-in-settings-refused' \
    '    *why = "the ALPN list is the server'"'"'s to build";
    return GHSRV_ERR_INVALID;
' \
    ''

# A caller's `net.tls` accepted.
plant tls-field-passed src/server/listener.c testListener \
  'ListenerConfig.NetsFieldsTheServerSetsMustBeUnset @ net-tls-refused' \
    '  if (c->net.tls != NULL) {' \
    '  if (0) {'

# A listener of no protocol accepted.
plant empty-set-accepted src/server/listener.c testListener \
  'ListenerConfig.TheProtocolsAreKnownAndSome @ empty-set-refused' \
    '  if (c->protocols == 0 || (c->protocols & ~known) != 0) {' \
    '  if ((c->protocols & ~known) != 0) {'

# A listener left at its defaults does not serve HTTP/2.
plant h2-default-left-http1 src/server/server.c testListener \
  'ListenerConfig.ADefaultListenerServesBothProtocols @ h2-on-by-default' \
    '  config->protocols = GHSRV_PROTOCOL_HTTP1 | GHSRV_PROTOCOL_HTTP2;' \
    '  config->protocols = GHSRV_PROTOCOL_HTTP1;'
plant h2-session-write-per-frame src/session/session.c testSession \
  'H2Session.ABatchOfTinyWindowUpdatesCostsOneWrite @ h2-session-write-per-frame' \
  '  if (len > 0) {
    memcpy(s->in + s->in_at + s->in_len, data, len);
    s->in_len += len;
  }
  enter(s);
  if (s->pha_pending && s->in_len > s->engine->limits.pha_max_buffered_bytes) {
    // More held behind the question than the bound: the connection is closed
    // rather than the held octets given to the protocol early.
    ghsrv_engine_note_limit(s->engine, GHSRV_LIMIT_PHA_MAX_BUFFERED_BYTES);
    ghsrv_sess_pha_fail(s, GHSRV_CANCEL_CONNECTION_LOST, 0);
  }
  settle(s);
  leave(s);' \
  '  enter(s);
  for (size_t at = 0; at < len; at += 13) {
    const size_t n = len - at < 13 ? len - at : 13;
    memcpy(s->in + s->in_at + s->in_len, data + at, n);
    s->in_len += n;
    settle(s);
  }
  leave(s);'

# A write the engine refused still named as one waiting for a window.
plant h2-refused-write-pending src/engine/h2.c testH2_engine \
  'H2Writers.ARefusedWriteIsNotWaitedFor @ h2-refused-write-pending' \
    '    if ((uint64_t)len > left) {
      return write_refused(h, s, GHSRV_ERR_INVALID);' \
    '    if ((uint64_t)len > left) {
      return GHSRV_ERR_INVALID;'
plant h2-want-zero-kept src/engine/h2.c testH2_engine \
  'H2Writers.NothingQueuedClearsTheWait @ h2-want-zero-kept' \
    '    if (s->write_pending) {
      (void)write_refused(h, s, GHSRV_OK);
    }' \
    '    (void)h;'
# The engine and the session both keeping a stale name, so that the other
# streams on the connection are never served.
plant h2-stale-writer-starves src/engine/h2.c testSession \
  'H2Session.ARefusedWriteDoesNotStarveTheOthers @ h2-stale-writer-starves' \
    '    if ((uint64_t)len > left) {
      return write_refused(h, s, GHSRV_ERR_INVALID);' \
    '    if ((uint64_t)len > left) {
      return GHSRV_ERR_INVALID;' \
    '    if (s->write_pending) {
      (void)write_refused(h, s, GHSRV_OK);
    }' \
    '    (void)h;'

# The server's own refusals counted against the client's budget of resets.
plant h2-pressure-counted src/engine/h2.c testSession \
  'H2Session.RefusalsForPressureDoNotEndAnHonestClient @ h2-pressure-counted' \
    '  return cause != GHSRV_REFUSE_OUT_OF_MEMORY &&
      cause != GHSRV_REFUSE_OVER_BUDGET && cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;' \
    '  return cause != GHSRV_REFUSE_OUT_OF_MEMORY &&
      cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;'
plant h2-provoked-uncounted src/engine/h2.c testSession \
  'H2Session.RefusalsTheClientProvokesStillEndTheConnection @ h2-provoked-uncounted' \
    '  return cause != GHSRV_REFUSE_OUT_OF_MEMORY &&
      cause != GHSRV_REFUSE_OVER_BUDGET && cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;' \
    '  return cause == GHSRV_REFUSE_VERSION;'

# HTTP/2 that TLS cannot carry: refused beside HTTP/1.1, or offered anyway.
plant h2-unservable-refused-beside-h1 src/server/listener.c testListener \
  'ListenerConfig.Http2OverTls12NeedsItsSuiteAndGroup @ h2-unservable-refused-beside-h1' \
    '  if (protocols == GHSRV_PROTOCOL_HTTP2 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {'
plant h2-adopt-refused-beside-h1 src/server/listener.c testTls \
  'TlsAlpn.AnAdoptedListenerLeavesH2OutWhereItCannotBeCarried @ h2-adopt-refused-beside-h1' \
    '  if (protocols == GHSRV_PROTOCOL_HTTP2 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {'
plant h2-reload-refused-beside-h1 src/server/listener.c testTls \
  'TlsAlpn.AReloadOntoSettingsH2CannotUseKeepsServing @ h2-reload-refused-beside-h1' \
    '  if (protocols == GHSRV_PROTOCOL_HTTP2 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && hook_count == 0 &&
      h2_over_tls(c) == H2_NOT_SERVED) {'
plant h2-offered-where-unservable src/server/listener.c testTls \
  'TlsAlpn.ADefaultListenerWithoutTheH2SuiteServesHttp1 @ h2-offered-where-unservable' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over != H2_NOT_SERVED) {' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0) {'
plant h2-on-tls12-without-suite src/server/listener.c testTls \
  'TlsAlpn.WithTls13AllowedAnH2SuiteLessListenerServesH2OnIt @ h2-on-tls12-without-suite' \
    '    if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over == H2_TLS13_ONLY) {' \
    '    if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over == H2_NOT_SERVED) {'
plant h2-reload-unchecked src/server/listener.c testTls \
  'TlsAlpn.AnH2OnlyListenerIsNotReloadedOntoSettingsItCannotServe @ h2-reload-unchecked' \
    '  GHSRV_Result result =
      check_tls(settings, record->protocols, record->hook_count, &why);
  if (result != GHSRV_OK) {
    return result;
  }' \
    '  GHSRV_Result result = GHSRV_OK;
  (void)why;'
plant h2-reload-key-unchecked src/server/listener.c testTls \
  'TlsAlpn.AnH2OnlyListenerIsNotReloadedOntoSettingsItCannotServe @ h2-reload-key-unchecked' \
    '      (has_h2_suite(c) && has_h2_group(c) && !h2_needs_narrowing(c))) {' \
    '      (has_h2_suite(c) && has_h2_group(c))) {'

plant h2-cancel-keeps-content src/session/session.c testSession \
  'H2Session.ACanceledRequestFreesWhatWasNeverRead @ h2-cancel-keeps-content' \
    '  drop_unread(s, r);
  delivered(s, r);' \
    '  delivered(s, r);'

plant h2-stop-lost-while-sniffing src/driver/driver.c testDriver \
  'H2Socket.AStopWhileTheDecisionIsPendingIsHeld @ h2-stop-lost-while-sniffing' \
    '  apply_stop(d);
  flush(d);
  return !d->ended;' \
    '  flush(d);
  return !d->ended;'
plant h2-stop-outlived src/driver/driver.c testDriver \
  'H2Socket.AStopWhileTheDecisionIsPendingIsHeld @ h2-stop-outlived' \
    '  if (d->session == NULL) {
    if (d->sniffing) {' \
    '  if (d->session == NULL) {
    d->stopping = 0;
    if (d->sniffing && 0) {'

plant h2-oversize-answered src/engine/h2.c testH2_engine \
    'H2Abuse.ManySmallFieldsAreRefused @ h2-oversize-answered' \
    '    refuse(h, id, GHSRV_REFUSE_FIELDS, ended, h->e->secure);
    return;
  }
  const GHTTP_Request * req' \
    '    (void)reset_unserved(h, id, GHTTP_H2_ENHANCE_YOUR_CALM, 1);
    return;
  }
  const GHTTP_Request * req'

plant h2-stream-cap-advertised src/engine/h2.c testH2_engine \
    'H2Start.AStreamCapUnderTheDefaultWindowHoldsFromTheAcknowledgment @ h2-stream-cap-advertised' \
    '  cl->initial_window_size = l->h2_max_stream_buffered_bytes > INT32_MAX
      ? INT32_MAX
      : (uint32_t)l->h2_max_stream_buffered_bytes;' \
    '  cl->initial_window_size = 70000;'

plant h2-required-suite-negotiated src/server/listener.c testTls \
    'TlsH2.TheRequiredSuiteIsTheOneNegotiated @ h2-required-suite-negotiated' \
    '  if ((protocols & GHSRV_PROTOCOL_HTTP2) != 0 && over != H2_NOT_SERVED) {' \
    '  if (0) {'

plant h2-fail-answered src/engine/h2.c testH2_engine \
    'H2Response.AFailureBeforeAnyHeadIsAnswered500AndAfterOneCutOff @ h2-fail-answered' \
    '  if (known(h, exchange, &s) == GHSRV_OK && !s->responded) {' \
    '  if (known(h, exchange, &s) == GHSRV_OK && !s->responded && 0) {'
plant h2-fail-after-head-answered src/engine/h2.c testH2_engine \
    'H2Response.AFailureBeforeAnyHeadIsAnswered500AndAfterOneCutOff @ h2-fail-after-head-answered' \
    '  return end_short(e, now_ms, exchange, GHTTP_H2_INTERNAL_ERROR);
}

static GHSRV_Result h2_shutdown(' \
    '  return end_short(e, now_ms, exchange, GHTTP_H2_NO_ERROR);
}

static GHSRV_Result h2_shutdown('

# The combinations of HTTP/2 with TLS, a proxy, a stop and a stalled reader, each seen to fail at its own seam.
plant h2-reload-name-dropped src/driver/driver.c testTls \
    'TlsH2.AReloadThatDropsANameLeavesOpenConnectionsTheirs @ h2-reload-name-dropped' \
    '    v->refuse = GHSRV_REFUSE_MISDIRECTED;' \
    '    v->refuse = 0;'
plant h2-resumed-name-checked src/authority/authority.c testTls \
    'TlsH2.AResumedSessionIsAnswered421ForANameItsCertificateLacks @ h2-resumed-name-checked' \
    '  return origin->cert != NULL &&
      gcert_x509_verify_host(origin->cert, a.host, n, NULL) == GCERT_OK;' \
    '  return 1;'
plant h2-late-response-canceled src/session/session.c testTls \
    'TlsH2.AResponseAfterTheStreamWasResetIsCanceled @ h2-late-response-canceled' \
    '  if (r->cancelled) {
    // Kept for its place in the engine only.
    return GHSRV_ERR_CANCELLED;
  }' \
    '  if (0) {
    return GHSRV_ERR_CANCELLED;
  }' \
    '    result = ghsrv_engine_respond(s->engine, now(s), r->exchange, &c->head,
        c->end);
    if (result != GHSRV_OK) {
      return result;' \
    '    result = ghsrv_engine_respond(s->engine, now(s), r->exchange, &c->head,
        c->end);
    if (result != GHSRV_OK && result != GHSRV_ERR_CANCELLED) {
      return result;'

plant h2-proxy-peer src/driver/driver.c testTls \
    'TlsH2.BehindAProxyHeaderARequestHasItsClient @ h2-proxy-peer' \
    '    sc.peer = &d->info.peer;' \
    '    sc.peer = &d->info.socket_peer;'
plant h2-client-cert src/driver/driver.c testTls \
    'TlsH2.ARequestCarriesTheClientsCertificate @ h2-client-cert' \
    '  case GHSRV_DISPATCH_H2:
    if (read_tls(d, conn)) {' \
    '  case GHSRV_DISPATCH_H2:
    if (1) {'
plant h2-tls-stop-told src/driver/driver.c testTls \
    'TlsH2.AStopAnswersWhatIsInFlightAndDestroyCountsIt @ h2-tls-stop-told' \
    '  if (ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {' \
    '  if (d->tls == NULL && ghsrv_session_shutdown(d->session, deadline) != GHSRV_OK) {'
plant h2-gateway-prior-knowledge src/driver/driver.c testProxy \
    'Proxy.AGatewaysPriorKnowledgeCarriesHttps @ h2-gateway-prior-knowledge' \
    '  origin.gateway = d->from_proxy && l->trust.gateway;' \
    '  origin.gateway = 0;'
plant echo-h2-stall-budget examples/echo.h testEcho \
    'EchoBounded.AnHttp2ReaderThatStallsIsHeldWithinTheBudget @ echo-h2-stall-budget' \
    '  if (ghsrv_request_write(request, x->chunk, n, x->left == 0, &done) !=
      GHSRV_OK) {
    echo_done(x);
  }' \
    '  (void)done;
  if (ghsrv_request_write(request, x->chunk, n, x->left == 0, NULL) !=
      GHSRV_OK) {
    echo_done(x);
  } else if (x->left != 0) {
    echo_generate(request, GHSRV_OK, x);
  } else {
    echo_done(x);
  }'

plant h2-cancel-frees-view src/session/session.c testSession \
  'H2Session.ACanceledRequestKeepsTheViewItWasGiven @ h2-cancel-frees-view' \
    '  gcu_allocator_free(s->allocator, r->body);
  r->body = NULL;' \
    '  gcu_allocator_free(s->allocator, r->body);
  memset((void *)r->slice, 0, r->slice_len);
  r->body = NULL;'

# HTTP/2 under pressure and over its bounds, against the real budget.
plant h2-pressure-refused-stream src/driver/driver.c testBudget_pressure \
    'Budget.PressedServerRefusesAnHttp2StreamAndKeepsTheConnection @ h2-pressure-refused-stream' \
    '  sc.pressed = d->config.hooks.pressed;' \
    '  sc.pressed = kind == GHSRV_ENGINE_HTTP2 ? NULL : d->config.hooks.pressed;'
plant h2-pressure-sibling-refused src/session/session.c testBudget_pressure \
    'Budget.AnHttp2UploadUnderWayFinishesWhileASiblingIsRefused @ h2-pressure-sibling-refused' \
    '  if (s->config.pressed != NULL && s->config.pressed(s->config.pressed_user)) {' \
    '  if (s->config.pressed != NULL && s->engine->ops->major == 1 &&
      s->config.pressed(s->config.pressed_user)) {'
plant h2-unread-bound-held src/engine/h2.c testBudget_pressure \
    'BudgetBounds.UnreadHttp2ContentIsHeldToTheConnectionsBound @ h2-unread-bound-held' \
    '    if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {
      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, len);' \
    '    if (1) {
      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, len);'

plant h2-sniff-replay-table src/driver/driver.c testDriver \
    'H2Socket.EveryPlaceTheOctetsLeaveThePrefaceAtIsReplayedWhole @ h2-sniff-replay-table' \
    '      feed(d, conn, preface() + 1, d->prefaced - 1);' \
    '      feed(d, conn, preface() + 1, d->prefaced);'
plant h2-hundred-streams-composed src/engine/h2.c testDriver \
    'H2Socket.AHundredStreamsWithAnUnreadUploadAndAZeroWindowAreServed @ h2-hundred-streams-composed' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {' \
    '  if (h->stream_count + 1 >= h->e->limits.h2_max_dispatched_streams) {'

plant h2-sniff-eof-uncaught src/driver/driver.c testDriver \
    'H2Socket.AnEndBeforeTheDecisionIsHttp1sAtEveryCut @ h2-sniff-eof-uncaught' \
    '  } else if (!d->sniffing || catch_up(d, conn)) {
    (void)ghsrv_session_input_end(d->session);' \
    '  } else if (!d->sniffing) {
    (void)ghsrv_session_input_end(d->session);'
plant echo-misdirected-unreachable examples/echo.h testEcho \
  'EchoRoutes.MisdirectedSaysHowManyTimesAnOwnNameWasRefused @ echo-misdirected-unreachable' \
    '  if (head != NULL && head->target_len == 12 &&
      memcmp(head->target, "/misdirected", 12) == 0) {' \
    '  if (head != NULL && head->target_len == 11 &&
      memcmp(head->target, "/misdirected", 12) == 0) {'

plant h2-fail-hsts-from-the-exchange src/engine/h2.c testH2_engine \
    'H2Parity.AFailedRequestIsAnsweredForItsSchemeNotTheTransports @ h2-fail-hsts-from-the-exchange' \
    '    (void)answer(h, s->id, 500, s->st.content_complete && !s->is_connect,
        s->https, 0);' \
    '    (void)answer(h, s->id, 500, s->st.content_complete && !s->is_connect,
        h->e->secure, 0);'
plant h2-oversize-hsts-from-transport src/engine/h2.c testH2_engine \
    'H2Parity.AnOversizeHeadIsAnsweredForTheTransportInBothProtocols @ h2-oversize-hsts-from-transport' \
    '    refuse(h, id, GHSRV_REFUSE_FIELDS, ended, h->e->secure);
    return;
  }
  const GHTTP_Request * req' \
    '    refuse(h, id, GHSRV_REFUSE_FIELDS, ended, 0);
    return;
  }
  const GHTTP_Request * req'

plant h2-fail-held-head-answered src/engine/h2.c testH2_engine \
    'H2Response.AFailureWhileTheHeadIsHeldCutsItOffAndWritesNoHead @ h2-fail-held-head-answered' \
    '  if (known(h, exchange, &s) == GHSRV_OK && !s->responded) {
    (void)answer(h, s->id, 500,' \
    '  if (known(h, exchange, &s) == GHSRV_OK &&
      (!s->responded || s->held_final != NULL)) {
    (void)answer(h, s->id, 500,'

plant h2-bound-refusal-counted-twice src/engine/h2.c testH2_engine \
    'H2Refusals.ARefusalTheClientProvokesIsCounted @ h2-bound-refusal-counted-twice' \
    '    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);' \
    '    refuse_as(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https, 1);'
plant h2-pressure-unbounded src/engine/h2.c testH2_engine \
    'H2Refusals.TheServersOwnRefusalsAreBoundedPerInterval @ h2-pressure-unbounded' \
    '  if (++h->pressure_refused > h->pressure_cap && !codec_failed(h)) {' \
    '  if (++h->pressure_refused > h->pressure_cap && 0) {'
plant h2-pressure-interval-not-renewed src/engine/h2.c testH2_engine \
    'H2Refusals.TheServersOwnRefusalsAreBoundedPerInterval @ h2-pressure-interval-not-renewed' \
    '  if (now < h->pressure_start ||
      now - h->pressure_start >= h->pressure_interval_ms) {' \
    '  if (now < h->pressure_start) {'

plant session-stale-names-alternate src/session/session.c testSession \
    'H2Session.AnEngineThatKeepsNamingTwoStaleExchangesDoesNotHangThePass @ session-stale-names-alternate' \
    '        again |= dropped[i] == exchange;' \
    '        again |= dropped[i] == exchange && 0;'
plant session-stale-names-all-told src/session/session.c testSession \
    'H2Session.EveryStaleExchangeTheEngineNamesOnceIsToldItHasNoContent @ session-stale-names-all-told' \
    '#define WRITE_DROPPED_MAX 16u' \
    '#define WRITE_DROPPED_MAX 2u'

plant h2-request-fields-leaked src/engine/h2.c testDriver \
  'H2Socket.EveryAllocationRefusedInTurnLeaksNothing @ h2-sweep-balance' \
    '  gcu_allocator_free(e->allocator, h->fields);
' \
    ''
plant h2c-upgrade-answered-101 src/engine/h1.c testDriver \
  'H2Socket.AnUpgradeToH2cIsIgnored @ h2c-upgrade-ignored' \
    '  // section 10.1.1).
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  GHSRV_ExpectAction expect;' \
    '  // section 10.1.1).
  GHSRV_MessageInfo info;
  fill_info(h, &info);
  GHSRV_ExpectAction expect;
  for (size_t i = 0; i < n; i++) {
    if (h->fields[i].value_len == 3 &&
        memcmp(h->fields[i].value, "h2c", 3) == 0) {
      (void)out_str(h,
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n");
    }
  }'

# RFC 9113 section 9.2.2's suite not asked for.
plant h2-suite-unchecked src/server/listener.c testListener \
  'ListenerConfig.Http2OverTls12NeedsItsSuiteAndGroup @ h2-suite-required' \
    '(has_h2_suite(c) && has_h2_group(c) && !h2_needs_narrowing(c))' \
    '(1 && has_h2_group(c) && !h2_needs_narrowing(c))'

# RFC 9113 section 9.2.2's group not asked for.
plant h2-group-unchecked src/server/listener.c testListener \
  'ListenerConfig.Http2OverTls12NeedsItsSuiteAndGroup @ h2-group-required' \
    '(has_h2_suite(c) && has_h2_group(c) && !h2_needs_narrowing(c))' \
    '(has_h2_suite(c) && 1 && !h2_needs_narrowing(c))'

# A listener that can serve nothing accepted.
plant h2-rsa-unchecked src/server/listener.c testListener \
  'ListenerConfig.AnH2ListenerThatCouldServeNothingIsRefused @ h2-rsa-required' \
    '(has_h2_suite(c) && has_h2_group(c) && !h2_needs_narrowing(c))' \
    '(has_h2_suite(c) && has_h2_group(c) && 1)'

# `h2` selected on TLS 1.2 by a server with no RSA key.
plant h2-narrowing-dropped src/server/listener.c testTls \
  'TlsAlpn.WithoutAnRsaKeyH2IsSelectedUnderTls13Only @ no-rsa-no-h2-on-tls12' \
    'b->config.alpn_tls13_only_count = 1;' \
    'b->config.alpn_tls13_only_count = 0;'

# A caller's own early-data settings accepted.
plant early-data-accepted src/server/listener.c testListener \
  'ListenerConfig.EarlyDataIsSetWithItsOwnField @ early-data-refused' \
    '  if (c->max_early_data != 0 || c->anti_replay != NULL) {' \
    '  if (c->anti_replay != NULL) {'

# A reload that skips the listener's own checks.
plant reload-unchecked src/server/listener.c testTls \
  'TlsReload.ARefusedReloadChangesNothing @ reload-checked' \
    '  if (result != GHSRV_OK) {
    return result;
  }
  if (record->early_max_bytes != 0) {' \
    '  (void)result;
  if (record->early_max_bytes != 0) {'

# A client with no ALPN served HTTP/1.1 by an HTTP/2-only listener.
plant h2only-serves-h1 src/server/dispatch.c testTls \
  'TlsAlpn.AnH2OnlyListenerNeverServesHttp1 @ h2only-serves-nothing-in-h1' \
    'return h1 ? GHSRV_DISPATCH_H1 : GHSRV_DISPATCH_CLOSE;' \
    'return h1 ? GHSRV_DISPATCH_H1 : GHSRV_DISPATCH_H1;'

# The HTTP/2 preface answered with a response the client cannot read.
plant preface-505 src/engine/h1.c testTls \
  'TlsAlpn.TheH2PrefaceOnAnH1SessionIsClosedWithNoResponse @ preface-unanswered-over-tls' \
    '    if (h->prefix_len >= sizeof kH2Preface - 1 &&' \
    '    if (0 && h->prefix_len >= sizeof kH2Preface - 1 &&'

# The preface closed quietly in the clear alone.
plant preface-answered-tls src/engine/h1.c testTls \
  'TlsAlpn.TheH2PrefaceOnAnH1SessionIsClosedWithNoResponse @ preface-unanswered-over-tls' \
    '    if (h->prefix_len >= sizeof kH2Preface - 1 &&' \
    '    if (!h->e->secure && h->prefix_len >= sizeof kH2Preface - 1 &&'

# A connection handed to another protocol's hook.
plant hook-misrouted src/server/dispatch.c testTls \
  'TlsHook.AHookHasTheConnectionItsProtocolSelects @ hook-own-handler' \
    '        *out_hook = i;' \
    '        *out_hook = 0;'

# A hook's timer with no handler swallowed.
plant hook-timeout-ignored src/driver/driver.c testTls \
  'TlsHook.ANullOnTimeoutEndsTheConnectionAsNetWould @ hook-timeout-ends' \
    '  if (d->is_hook && d->hook.on_timeout != NULL) {
    d->hook.on_timeout(conn, d->hook_ctx, which);' \
    '  if (d->is_hook) {
    if (d->hook.on_timeout != NULL) {
      d->hook.on_timeout(conn, d->hook_ctx, which);
    }'

# Every TLS connection ended without `close_notify`.
plant idle-no-close-notify src/driver/driver.c testTls \
  'TlsClose.AnIdleTimeoutSendsCloseNotify @ idle-close-notify' \
    '    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,
                      d->limits.linger_max_discard_bytes));' \
    '    (void)gone(d, d->tls != NULL ? gnio_conn_close(c, GNIO_END_LOCAL)
        : gnio_conn_close_staged(c, d->timeouts.linger_ms,
              d->limits.linger_max_discard_bytes));'

# A response cut off ended as if it were whole.
plant abort-sends-close-notify src/driver/driver.c testTls \
  'TlsClose.ACutOffResponseEndsWithoutCloseNotify @ abort-no-close-notify' \
    '      if (d->tls != NULL && ghsrv_session_response_cut(s)) {' \
    '      if (d->tls != NULL && ghsrv_session_response_cut(s) && 0) {'

# A cut-off response's connection reset, losing what had not yet been sent.
plant cut-resets-unsent src/driver/driver.c testTls \
  'TlsClose.ACutOffCloseDelimitedResponseSendsAllThatWasWritten @ cut-sends-all' \
    '  GNIO_Result r = gnio_conn_close_truncated(c, GNIO_NEVER,
      d->timeouts.linger_ms, d->limits.linger_max_discard_bytes);' \
    '  GNIO_Result r = gnio_conn_close(c, GNIO_END_LOCAL);'

# A policy sent over a non-secure transport (RFC 6797 section 7.2).
plant hsts-cleartext src/engine/h1.c testH1_engine \
  'H1Secure.StrictTransportSecurityFollowsTheScheme @ hsts-stripped-in-the-clear' \
    '  return h->x.https_known ? h->x.https : h->e->secure;' \
    '  return h != NULL;'

# Behind a gateway, the transport's scheme decides instead of the
# request's.
plant hsts-gateway-transport src/engine/h1.c testProxy \
  'Proxy.HstsBehindAGatewayFollowsTheEffectiveScheme @ hsts-behind-gateway' \
    '  return h->x.https_known ? h->x.https : h->e->secure;' \
    '  return h->e->secure;'

# The listener's policy never added.
plant hsts-missing src/engine/policy.c testTls \
  'TlsHsts.ItIsOnEveryHttpsResponseOnce @ hsts-sent' \
    '  if (!sent && ghsrv_policy_hsts(engine, https, status, &own)) {' \
    '  if (!sent && 0 && ghsrv_policy_hsts(engine, https, status, &own)) {'

# A response the engine writes itself has no policy.
plant hsts-missing-on-refusal src/engine/h1.c testTls \
  'TlsHsts.ItIsOnEveryHttpsResponseOnce @ hsts-on-refusal' \
    '      put_sts(h, status) &&
' \
    ''

# An application's second field sent.
plant hsts-twice src/engine/policy.c testH1_engine \
  'H1Secure.StrictTransportSecurityFollowsTheScheme @ hsts-second-dropped' \
    '      if (!sts || sent) {' \
    '      if (!sts) {'

# The listener's policy added beside the application's.
plant hsts-added-twice src/engine/policy.c testH1_engine \
  'H1Secure.StrictTransportSecurityFollowsTheScheme @ hsts-not-added-twice' \
    '  if (!sent && ghsrv_policy_hsts(engine, https, status, &own)) {' \
    '  if (ghsrv_policy_hsts(engine, https, status, &own)) {'

# A policy on an interim response.
plant hsts-on-1xx src/engine/policy.c testH1_engine \
  'H1Secure.StrictTransportSecurityFollowsTheScheme @ no-hsts-on-1xx' \
    '  return status >= 200 && status != 421 && https;' \
    '  return status != 421 && https;'

# A policy for an origin the connection does not answer for.
plant hsts-on-421 src/engine/policy.c testTls \
  'Tls421.ARequestForAnotherOriginIsRefusedAndTheConnectionClosed @ no-hsts-on-421' \
    '  return status >= 200 && status != 421 && https;' \
    '  return status >= 200 && https;'

# The policy allowed in a trailer section.
plant hsts-in-trailers src/message/message.c testH1_engine \
  'H1Secure.StrictTransportSecurityIsNoTrailer @ hsts-not-in-trailers' \
    '      "strict-transport-security"};' \
    '      "x-never-sent"};'

# A request over TLS called `http`.
plant scheme-from-config src/engine/h1.c testH1_engine \
  'H1Secure.TheSchemeIsTheTransports @ secure-scheme' \
    '  h->x.head.scheme = h->e->secure ? "https" : "http";
  h->x.head.scheme_len = h->e->secure ? 5 : 4;' \
    '  h->x.head.scheme = "http";
  h->x.head.scheme_len = 4;'

# An invalid authority in the target served.
plant host-syntax-accepted src/engine/h1.c testH1_engine \
  'H1Secure.AnInvalidAuthorityInTheTargetIsRefused @ target-authority-parsed' \
    '  if (ghttp_authority_parse(t + a, b - a, &parsed) != GHTTP_OK) {' \
    '  if (ghttp_authority_parse(t + a, b - a, &parsed) != GHTTP_OK && 0) {'

# The certificate's names not asked.
plant uncovered-served src/authority/authority.c testAuthority \
  'Authority.ANameOutsideTheCertificateIsNotServed @ uncovered-refused' \
    '  return origin->cert != NULL &&
      gcert_x509_verify_host(origin->cert, a.host, n, NULL) == GCERT_OK;' \
    '  return 1;'

# Any port served.
plant port-unchecked src/authority/authority.c testAuthority \
  'Authority.ListedPortsReplaceTheLocalPort @ listed-ports-only' \
    '  if (!port_accepted(origin, a.has_port ? a.port : HTTPS_PORT)) {' \
    '  if (!port_accepted(origin, a.has_port ? a.port : HTTPS_PORT) && 0) {'

# No port taken for the listener's instead of 443.
plant port-default-local src/authority/authority.c testAuthority \
  'Authority.TheDefaultPortIsTheSchemes @ default-port-443' \
    'a.has_port ? a.port : HTTPS_PORT' \
    'a.has_port ? a.port : origin->local_port'

# One trailing dot makes it another name.
plant dot-defeats src/authority/authority.c testAuthority \
  'Authority.CaseAndOneTrailingDotAreTheSameName @ trailing-dot' \
    '  if (n > 0 && a.host[n - 1] == '"'"'.'"'"') {
    n--;
  }
' \
    ''

# An IPv6 literal looked up with its brackets.
plant brackets-defeat src/authority/authority.c testAuthority \
  'Authority.ANameAndAddressOfTheCertificateAreServed @ brackets-removed' \
    'gcert_x509_verify_host(origin->cert, a.host, n, NULL)' \
    'gcert_x509_verify_host(origin->cert,
          a.host_kind == GHTTP_HOST_IPV6 ? a.host - 1 : a.host,
          a.host_kind == GHTTP_HOST_IPV6 ? n + 2 : n, NULL)'

# `https` served over a connection that has no TLS.
plant scheme-unchecked src/authority/authority.c testAuthority \
  'Authority.TheSchemeMustBeTheTransports @ https-in-clear' \
    '  if (!https != !origin->tls) {' \
    '  if (!https != !origin->tls && 0) {'

# A CONNECT's authority replaced as an origin's.
plant connect-checked src/driver/driver.c testProxy \
  'Proxy.AConnectTakesTheClientAlone @ connect-not-checked' \
    '  if (v->scheme_len == 0) {
    return;
  }
' \
    ''

# The origin check's answer ignored.
plant misdirected-served src/driver/driver.c testTls \
  'Tls421.ARequestForAnotherOriginIsRefusedAndTheConnectionClosed @ misdirected-421' \
    '    v->refuse = GHSRV_REFUSE_MISDIRECTED;
' \
    ''

# The origin checked against a certificate that is not the connection's.
plant stale-identity src/driver/driver.c testTls \
  'TlsReload.NewConnectionsUseTheNewSettingsAndOldOnesKeepTheirs @ origin-of-own-certificate' \
    '  d->has_cert = 1;
  return 1;' \
    '  static unsigned char kept[4096];
  static size_t kept_len;
  if (kept_len == 0 && len <= sizeof kept) {
    memcpy(kept, der, len);
    kept_len = len;
  }
  if (gcert_x509_parse(kept, kept_len, &d->cert) != GCERT_OK) {
    return 0;
  }
  d->has_cert = 1;
  return 1;'

# The fields believed from any peer.
plant forwarded-untrusted src/driver/driver.c testProxy \
  'Proxy.AnUnlistedPeerIsBelievedAboutNothing @ unlisted-not-believed' \
    '    d->from_proxy = l != NULL &&
        gnio_prefix_match(
            l->trust.proxies, l->trust.proxy_count, &d->info.socket_peer);' \
    '    d->from_proxy = l != NULL;'

# The gateway's exemption given to unlisted peers.
plant gateway-unconditional src/driver/driver.c testProxy \
  'Proxy.AnUnlistedPeerIsBelievedAboutNothing @ gateway-only-for-listed' \
    '  origin.gateway = d->from_proxy && l->trust.gateway;' \
    '  origin.gateway = l != NULL && l->trust.gateway;'

# A forwarded host put over an absolute-form target's authority.
plant forwarded-host-over-target src/driver/driver.c testProxy \
  'Proxy.AListedProxyIsBelievedAboutTheClientAndHost @ absolute-form-over-forwarded-host' \
    '  if (!absolute) {
    if (d->forwarded.host' \
    '  if (!absolute || 1) {
    if (d->forwarded.host'

# A proxy's connections capped as one client's.
plant caps-not-passed src/server/server.c testProxy \
  'Proxy.AProxysConnectionsAreCappedAsAProxys @ proxy-cap-not-client-cap' \
    '  lc.forwarding_proxies = record->trust.proxies;
  lc.forwarding_proxy_count = record->trust.proxy_count;
' \
    ''

# A line's elements walked from the client's end.
plant forwarded-leftmost src/forwarded/forwarded.c testForwarded \
  'Forwarded.TheClientIsTheFirstHopThatIsNoListedProxy @ walk-from-the-right' \
    '      size_t start = scratch->spans[2 * (k - 1)];
      size_t stop = scratch->spans[2 * (k - 1) + 1];' \
    '      size_t start = scratch->spans[2 * (count - k)];
      size_t stop = scratch->spans[2 * (count - k) + 1];'

# The walk goes on past a hop that is no listed proxy.
plant forwarded-past-stop src/forwarded/forwarded.c testForwarded \
  'Forwarded.LinesAreWalkedFromTheLast @ unreached-not-read' \
    'return GHSRV_ERR_INVALID;
      }
      going = take_node(trust, &node, text, out);' \
    'return GHSRV_ERR_INVALID;
      }
      (void)take_node(trust, &node, text, out);'

# The same, caught by the fuzz harness's invariant.
plant forwarded-past-stop-fuzz src/forwarded/forwarded.c fuzz-replay \
  'a line left of the stop was read' \
    'return GHSRV_ERR_INVALID;
      }
      going = take_node(trust, &node, text, out);' \
    'return GHSRV_ERR_INVALID;
      }
      (void)take_node(trust, &node, text, out);'

# `X-Forwarded-For` walked past a hop that is no listed proxy.
plant xff-leftmost src/forwarded/forwarded.c testForwarded \
  'Forwarded.XForwardedForIsWalkedFromTheRight @ xff-from-the-right' \
    '        going = take_node(trust, &node, text, out);' \
    '        (void)take_node(trust, &node, text, out);'

# A malformed value falls back to the proxy's address.
plant forwarded-malformed-ignored src/forwarded/forwarded.c testForwarded \
  'Forwarded.AReachedValueThatIsMalformedIsRefused @ forwarded-malformed' \
    '      if (!read_node(text, &node)) {
        return GHSRV_ERR_INVALID;
      }' \
    '      if (!read_node(text, &node)) {
        out->source = GHSRV_CLIENT_DIRECT;
        break;
      }'

# The scheme of the ending element dropped.
plant proto-of-the-first-element src/forwarded/forwarded.c testForwarded \
  'Forwarded.SchemeAndHostComeFromTheElementTheWalkEndsOn @ proto-of-the-ending-element' \
    '  if (end.has_proto && !parse_scheme(' \
    '  if (end.has_proto && 0 && !parse_scheme('

# The syntax the listener did not choose honored.
plant both-syntaxes-read src/forwarded/forwarded.c testProxy \
  'Proxy.XForwardedReadsWhatIsDeclared @ one-syntax-read' \
    '      : walk_x(trust, fields, field_count, scratch, out);
' \
    '      : walk_x(trust, fields, field_count, scratch, out);
  if (r == GHSRV_OK && trust->syntax == GHSRV_FORWARDED_X_FORWARDED) {
    r = walk_forwarded(trust, fields, field_count, allocator, scratch,
        scratch->text, out);
  }
'

# The first value of a list taken, which the client can write.
plant xproto-first-value src/forwarded/forwarded.c testForwarded \
  'Forwarded.XForwardedProtoAndHostTakeTheLastValue @ x-last-value' \
    '      size_t start = f->value_len;
      while (start > 0 && f->value[start - 1] != '"'"','"'"') {
        start--;
      }
      *out = trim(f->value + start, f->value_len - start);' \
    '      size_t stop = 0;
      while (stop < f->value_len && f->value[stop] != '"'"','"'"') {
        stop++;
      }
      *out = trim(f->value, stop);'

# An undeclared field read.
plant undeclared-field-read src/forwarded/forwarded.c testForwarded \
  'Forwarded.OnlyWhatIsDeclaredIsRead @ undeclared-not-read' \
    '  if (trust->x_fields & GHSRV_X_FORWARDED_HOST) {' \
    '  if (1) {'

# The record points into the connection's memory.
plant record-aliases-connection src/driver/tls_info.c testTls \
  'Tls.AClientCertificateIsReportedAfterTheConnectionIsGone @ client-leaf-copied' \
    '    info->client_chain.der[i] = keep(&at, chain.der[i], chain.der_len[i]);' \
    '    info->client_chain.der[i] = chain.der[i];'

# An endpoint forgotten and not destroyed.
plant endpoint-leaked src/server/listener.c testTls \
  'TlsDestroy.TheServerDestroysItsEndpoints @ destroy-with-tls' \
    '  if (gnio_tls_endpoint_destroy(record->endpoint, NULL) != GNIO_OK) {
    return 0;
  }
' \
    ''

# A canceled request's read reported as the end of its content.
plant truncated-as-complete src/session/session.c testTls \
  'TlsClose.ATruncatedUploadIsNeverReportedComplete @ truncated-not-complete' \
    '    ghsrv_call_deliver_read(c, result, NULL, 0, 0);' \
    '    (void)result;
    ghsrv_call_deliver_read(c, GHSRV_OK, NULL, 0, 1);'

# A cut-off response that shows its own truncation, or that never began,
# ended as one the close delimits.
plant framed-cut-without-close-notify src/engine/h1.c testTls \
  'TlsClose.ARequestAbandonedUnansweredClosesInOrder @ cut-unanswered-close-notify' \
    '  if (delimited) {
    h->e->response_cut = 1;
  }' \
    '  h->e->response_cut = 1;
  (void)delimited;'

# What a cut-off close-delimited response had written, dropped.
plant cut-drops-written src/session/session.c testTls \
  'TlsClose.ACutOffResponseEndsWithoutCloseNotify @ cut-part-arrives' \
    '  s->engine->keep_cut_output = config->secure;' \
    '  s->engine->keep_cut_output = 0;'

# A client's "https" in its target taken for its transport's.
plant written-https-sends-policy src/engine/policy.c testH1_engine \
  'H1Secure.ATargetsSchemeAloneNeverSendsAPolicyInTheClear @ no-hsts-on-a-written-https' \
    '  *out_https = secure && (head->scheme == NULL || head->scheme_len == 5);' \
    '  *out_https = head->scheme == NULL ? secure : head->scheme_len == 5;'

# A target refused part read, its scheme believed.
plant bad-target-sends-policy src/engine/h1.c testH1_engine \
  'H1Secure.ATargetsSchemeAloneNeverSendsAPolicyInTheClear @ no-hsts-on-a-bad-target' \
    '  return h->x.https_known ? h->x.https : h->e->secure;' \
    '  if (h->x.https_known) {
    return h->x.https;
  }
  return h->x.head.scheme != NULL ? h->x.head.scheme_len == 5 : h->e->secure;'

# What a proxy said of the client's transport, not passed to the engine.
plant proxy-transport-ignored src/driver/driver.c testProxy \
  'Proxy.HstsBehindAGatewayFollowsTheEffectiveScheme @ hsts-behind-gateway' \
    '    v->secure = d->forwarded.https;' \
    '    (void)v;'

# A destroy going ahead while a reload releases the listener it used.
plant destroy-during-reload src/server/server.c testTls \
  'TlsDestroy.NotWhileAReloadReleasesAClosedListener @ destroy-waits-for-a-release' \
    '  (void)reloaded(server, GHSRV_RELOAD_TLS, r != NULL ? r->name : NULL, result);
  if (r != NULL) {' \
    '  (void)reloaded(server, GHSRV_RELOAD_TLS, r != NULL ? r->name : NULL, result);
  if (r != NULL) {
    call_done(server);
    give_back(server, r);
    return result;'

# A destroy going ahead while a listen runs.
plant destroy-during-listen src/server/server.c testTls \
  'TlsDestroy.NotWhileAListenRuns @ destroy-waits-for-a-listen' \
    '  server->calls++;
  (void)GCU_MUTEX_UNLOCK(server->lock);
  result = listen_made(server, on, config, out_listener);
  call_done(server);' \
    '  (void)GCU_MUTEX_UNLOCK(server->lock);
  result = listen_made(server, on, config, out_listener);'

# A closed listener never released.
plant closed-tls-kept src/server/server.c testTls \
  'TlsDestroy.AClosedListenersTlsIsReleased @ closed-tls-released' \
    '  lc.on_closed = on_closed;' \
    '  (void)on_closed;'

# A closed listener released only as far as its endpoint.
plant closed-copies-kept src/server/listener.c testTls \
  'TlsDestroy.AClosedCleartextListenerReleasesItsCopies @ closed-cleartext-released' \
    '  gcu_allocator_free(a, (void *)record->trust.proxies);
  record->trust.proxies = NULL;' \
    '  (void)0;'

# A listener released under the reload that is using it.
plant closed-released-under-reload src/server/server.c testTls \
  'TlsDestroy.ClosedDuringAReloadIsReleasedAfterIt @ closed-waits-for-a-reload' \
    '  const int last = r->users == 1 && r->closed;' \
    '  const int last = r->closed;'

# A listener that closed during a reload, left to the server's destroy.
plant closed-during-reload-kept src/server/server.c testTls \
  'TlsDestroy.ClosedDuringAReloadIsReleasedAfterIt @ reload-releases-the-closed' \
    '  record->users++;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  give_back(s, record);' \
    '  const int unused = record->users == 0;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  if (unused) {
    ghsrv_listener_release(record);
  }' \
    '  const int last = r->users == 1 && r->closed;' \
    '  const int last = 0;'

# A closed listener reloaded all the same.
plant closed-reloaded src/server/server.c testTls \
  'TlsDestroy.AClosedListenersTlsIsReleased @ closed-reload-refused' \
    '      : server->stopping || server->destroying || r->closed' \
    '      : server->stopping || server->destroying'

# An error the codec kept nothing of, taken for the peer's.
plant h2-unkept-error-silent src/engine/h2.c testCounts_engine \
  'CountsEngine.AnErrorTheCodecKeptNothingOf @ unkept-error-code' \
    '      if (codec_failed(h)) {
        codec_ended(h);
      } else {' \
    '      if (1) {
        codec_ended(h);
      } else {'
plant h2-unkept-error-cause src/engine/h2.c testCounts_engine \
  'CountsEngine.AnErrorTheCodecKeptNothingOf @ unkept-error-cause' \
    '                : GHSRV_CONNECTION_INTERNAL);
        end_connection(h, GHTTP_H2_INTERNAL_ERROR);' \
    '                : GHSRV_CONNECTION_CODEC_ERROR);
        end_connection(h, GHTTP_H2_INTERNAL_ERROR);'

# A listener closed by itself that goes on listening.
plant close-not-asked src/server/server.c testTls \
  'TlsClose.ItsConnectionsAreServedOnAndItsAddressIsFree @ close-told' \
    '  const GHSRV_Result result = from_net(gnio_listener_close(listener));' \
    '  const GHSRV_Result result = GHSRV_OK;'

# The close of one listener not reported.
plant close-not-told src/server/server.c testTls \
  'TlsClose.ItsConnectionsAreServedOnAndItsAddressIsFree @ close-told' \
    '    ghsrv_events_tell_reserved(&((GHSRV_Server *)ctx)->events, &f);
    return;' \
    '    return;'

# A listener given back still known by its pointer, which another may have.
plant close-pointer-kept src/server/server.c testTls \
  'TlsClose.ItsConnectionsAreServedOnAndItsAddressIsFree @ close-once' \
    '  r->net = NULL;
  r->given_back = 1;' \
    '  r->given_back = 1;'

# The record of a listener given back kept until the server is destroyed.
plant close-record-kept src/server/server.c testTls \
  'TlsClose.NothingOfAClosedListenerIsKept @ close-frees' \
    '  const int gone = r->users == 0 && r->closed && r->given_back;' \
    '  const int gone = 0;'

# Memory for what a connection receives that does not come from the
# application's allocator.
plant received-past-the-allocator src/server/server.c testWiping \
  'Wiping.NothingReceivedIsLeftWhenTheAllocatorOverwrites @ wiping-covers' \
    '  c.allocator = gnio_budget_allocator(gnio_server_budget(s->net));' \
    '  c.allocator = ghsrv_allocator_default();'

# A block that grew and left what it held behind.
plant wiping-realloc-leaves examples/wiping.h testWiping \
  'Wiping.NothingReceivedIsLeftWhenTheAllocatorOverwrites @ wiping-covers' \
    '  wiping_free(ctx, p);
  return q;' \
    '  free((WipingHeader *)p - 1);
  return q;'

# The application's own `on_closed` taken and then overwritten.
plant net-on-closed-taken src/server/listener.c testListener \
  'ListenerConfig.NetsFieldsTheServerSetsMustBeUnset @ net-on-closed-refused' \
    '  if (c->net.on_accept != NULL || c->net.on_closed != NULL ||' \
    '  if (c->net.on_accept != NULL ||'

# An ended connection's callback passed over, as if nothing had ended it.
plant loop-end-ignored src/driver/driver.c testServer \
  'Server.ADestroyedLoopEndsAConnectionItHadPaused @ loop-destroy-ends-paused' \
    '  d->ended = 1;
  d->conn = NULL;
  enter(d);' \
    '  if (reason == GNIO_END_IO) {
    return;
  }
  d->ended = 1;
  d->conn = NULL;
  enter(d);'

# An empty last line passed over for an earlier one the client wrote.
plant xfield-empty-last-skipped src/forwarded/forwarded.c testForwarded \
  'Forwarded.AnEmptyLastXForwardedValueIsMalformed @ x-empty-last' \
    '      return out->n > 0 ? 1 : -1;' \
    '      if (out->n > 0) {
        return 1;
      }'

# An X-Forwarded-For ending in nothing walked from an earlier member.
plant xff-empty-last-skipped src/forwarded/forwarded.c testForwarded \
  'Forwarded.AnEmptyLastXForwardedForValueIsMalformed @ xff-empty-last' \
    '        if (member.n == 0) {
          return GHSRV_ERR_INVALID;
        }' \
    '        if (member.n == 0) {
          continue;
        }'

# An empty member passed over once a listed proxy has been passed.
plant xff-empty-reached-skipped src/forwarded/forwarded.c testForwarded \
  'Forwarded.AnEmptyXForwardedForMemberTheWalkReachesIsMalformed @ xff-empty-reached' \
    '        if (member.n == 0) {
          return GHSRV_ERR_INVALID;
        }' \
    '        if (member.n == 0) {
          if (out->source != GHSRV_CLIENT_DIRECT) {
            continue;
          }
          return GHSRV_ERR_INVALID;
        }'

# A parameter given twice compared against every one before it.
plant forwarded-quadratic src/forwarded/forwarded.c testForwarded \
  'Forwarded.ManyParametersAreCheckedInLinearTime @ parameters-linear' \
    '    if (!add_name(scratch->names, &used, p.name)) {
      return GHSRV_ERR_INVALID;
    }' \
    '    size_t j = 0;
    Pair q;
    while (next_pair(s, n, &j, &q) == 1 && q.name.p != p.name.p) {
      if (q.name.n == p.name.n && memcmp(q.name.p, p.name.p, p.name.n) == 0) {
        return GHSRV_ERR_INVALID;
      }
    }
    if (!add_name(scratch->names, &used, p.name)) {
      return GHSRV_ERR_INVALID;
    }'

# The client's `Host` left beside an authority that is not it.
plant host-not-replaced src/engine/policy.c testH1_engine \
  'H1Secure.TheHostReportedIsTheTargetsAuthority @ host-is-the-targets' \
    '      fields[i].value = authority;
      fields[i].value_len = len;' \
    '      (void)authority;
      (void)len;'

plant host-not-added src/engine/h1.c testH1_engine \
  'H1Secure.TheHostReportedIsTheTargetsAuthority @ host-added' \
    '  if (found || len == 0) {' \
    '  if (found || len == 0 || h != NULL) {'

plant host-not-forwarded src/engine/h1.c testProxy \
  'Proxy.TheHostReadIsTheForwardedOne @ host-is-forwarded' \
    '  if (form != GHTTP_TARGET_AUTHORITY && !agree_host(h)) {' \
    '  if (form == GHTTP_TARGET_ABSOLUTE && !agree_host(h)) {'

# ---- What the first review found no test would see ------------------------

# A proxy's host not held to the certificate: the client's is checked instead.
plant forwarded-host-unchecked src/driver/driver.c testProxy \
  'Proxy.WhatIsForwardedOverTlsIsCheckedToo @ forwarded-host-checked' \
    '          &origin, v->scheme_len == 5, v->authority, v->authority_len)) {' \
    '          &origin, v->scheme_len == 5, head->authority, head->authority_len)) {'

# The scratch's text grown without keeping the new block.
plant scratch-not-kept src/forwarded/forwarded.c testForwarded \
  'Forwarded.TheScratchGrows @ scratch-regrown' \
    '  s->text = p;
  s->text_cap = need;' \
    '  if (s->text == NULL) {
    s->text = p;
  }
  s->text_cap = need;'

# A quoted-pair left as written.
plant quoted-pair-kept src/forwarded/forwarded.c testForwarded \
  'Forwarded.AQuotedPairIsUndone @ quoted-pair' \
    '    if (p->quoted && p->value.p[i] == '"'"'\\'"'"' && i + 1 < p->value.n) {' \
    '    if (0 && p->value.p[i] == '"'"'\\'"'"' && i + 1 < p->value.n) {'

# A reload that forgets the hooks' protocols.
plant reload-drops-hooks src/server/listener.c testTls \
  'TlsHook.AReloadKeepsTheProtocols @ reload-keeps-hooks' \
    '      record->hooks, record->hook_count, fetcher, &record->early,' \
    '      NULL, 0, fetcher, &record->early,'

# A reload that frees the settings the endpoint now reads.
plant reload-frees-current src/server/listener.c testTls \
  'TlsReload.ARotationAfterAReload @ rotation-after-reload' \
    '    record->block = b;
    b = old;' \
    '    (void)old;'

# A hook not told what happens to its connection.
plant hook-timeout-closes src/driver/driver.c testTls \
  'TlsHook.AHookIsToldEverythingOfItsConnection @ hook-timeout' \
    '    d->hook.on_timeout(conn, d->hook_ctx, which);' \
    '    (void)gone(d, gnio_conn_close(conn, timeout_reason(which)));'

plant hook-drain-unsaid src/driver/driver.c testTls \
  'TlsHook.AHookIsToldEverythingOfItsConnection @ hook-drain' \
    '      d->hook.on_drain(conn, d->hook_ctx);' \
    '      (void)conn;'

plant hook-eof-unsaid src/driver/driver.c testTls \
  'TlsHook.AHookIsToldEverythingOfItsConnection @ hook-read-eof' \
    '      d->hook.on_read_eof(conn, d->hook_ctx);' \
    '      (void)conn;'

plant hook-hangup-unsaid src/driver/driver.c testTls \
  'TlsHook.AHookIsToldEverythingOfItsConnection @ hook-hangup' \
    '    d->hook.on_hangup(conn, d->hook_ctx, held);' \
    '    (void)conn;
    (void)held;'

plant hook-stop-unsaid src/driver/driver.c testTls \
  'TlsHook.AHookIsToldEverythingOfItsConnection @ hook-stop' \
    '      d->hook.on_stop(conn, d->hook_ctx);' \
    '      (void)conn;'

# The caller's arrays kept instead of copied.
plant ports-aliased src/server/listener.c testTls \
  'TlsListen.TheListenerCopiesItsPorts @ ports-copied' \
    '  r->ports = copy(allocator, config->authority_ports,
      config->authority_port_count, sizeof *r->ports, &failed);' \
    '  r->ports = (uint16_t *)config->authority_ports;' \
    '  gcu_allocator_free(a, record->ports);' \
    ''

plant prefixes-aliased src/server/listener.c testProxy \
  'Proxy.TheListenerCopiesItsPrefixes @ prefixes-copied' \
    '  r->trust.proxies = copy(allocator, config->trust.proxies,
      config->trust.proxy_count, sizeof *r->trust.proxies, &failed);' \
    '  r->trust.proxies = config->trust.proxies;' \
    '  gcu_allocator_free(a, (void *)record->trust.proxies);' \
    ''

# The TLS record pointing into the connection, or saying less.
plant record-identity-lost src/driver/tls_info.c testTls \
  'Tls.TheRecordIsItsOwnCopy @ record-identity' \
    '  info->identity = identity;' \
    '  info->identity = 0;
  (void)identity;'

plant record-alpn-aliased src/driver/tls_info.c testTls \
  'Tls.TheRecordIsItsOwnCopy @ record-alpn-copied' \
    '  info->alpn = keep(&at, alpn, alpn_len);' \
    '  info->alpn = alpn;'

plant record-name-aliased src/driver/tls_info.c testTls \
  'Tls.TheRecordIsItsOwnCopy @ record-name-copied' \
    '  info->server_name = keep(&at, name, name_len);' \
    '  info->server_name = name;'

plant record-declined-lost src/driver/tls_info.c testTls \
  'Tls.TheRecordIsItsOwnCopy @ record-declined' \
    '  info->client_auth = auth;' \
    '  info->client_auth = auth == GTLS_CLIENT_AUTH_DECLINED
      ? GTLS_CLIENT_AUTH_NOT_REQUESTED : auth;'

plant failed-listen-kept src/server/server.c testTls \
  'TlsListen.AFailedListenLeavesNothingHeld @ failed-listen-freed' \
    '    ghsrv_listener_free(record);
    return stopping(server) ? GHSRV_ERR_REFUSED : from_net(r);' \
    '    return stopping(server) ? GHSRV_ERR_REFUSED : from_net(r);'

plant endpoint-outside-budget src/server/listener.c testTls \
  'TlsListen.TlsMemoryIsTheBudgets @ endpoint-in-budget' \
    '      ec.allocator = budget;' \
    '      ec.allocator = NULL;
      (void)budget;'

plant tls-record-outside-budget src/driver/driver.c testTls \
  'TlsListen.TlsMemoryIsTheBudgets @ tls-record-in-budget' \
    '  GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &record);' \
    '  GHSRV_Result r = ghsrv_tls_record_create(
      conn, ghsrv_allocator_default(), &record);'

# A hook's protocol preferred to HTTP's.
plant hooks-preferred src/server/listener.c testTls \
  'TlsHook.TheServersPreferenceDecides @ prefers-http-to-hooks' \
    '    b->alpn[n++] = hooks[i].alpn;' \
    '    memmove(b->alpn + 1, b->alpn, n * sizeof b->alpn[0]);
    b->alpn[0] = hooks[i].alpn;
    n++;'

plant connect-scheme-lost src/session/session.c testTls \
  'Tls.AConnectOverTlsIsHttps @ connect-scheme' \
    '  r->scheme = ev->request->scheme_len == 0 ? s->config.scheme' \
    '  r->scheme = ev->request->scheme_len == 0 ? "http"'

plant target-scheme-replaced src/driver/driver.c testProxy \
  'Proxy.AProxysProtoLeavesATargetsSchemeAlone @ target-scheme-kept' \
    '  if (!absolute) {
    if (d->forwarded.host != NULL) {' \
    '  if (absolute && d->forwarded.has_scheme) {
    v->scheme = d->forwarded.https ? "https" : "http";
    v->scheme_len = d->forwarded.https ? 5 : 4;
  }
  if (!absolute) {
    if (d->forwarded.host != NULL) {'

plant refusal-policy-by-transport src/engine/h1.c testProxy \
  'Proxy.ARefusalBehindAGatewayCarriesThePolicy @ hsts-on-a-refusal' \
    '  return !ghsrv_policy_hsts(h->e, https_exchange(h), status, &f) ||' \
    '  return !ghsrv_policy_hsts(h->e, h->e->secure, status, &f) ||'

plant single-key-not-narrowed src/server/listener.c testTls \
  'TlsAlpn.ASingleKeyThatIsNotRsaNarrowsH2 @ single-key-no-h2-on-tls12' \
    '    return gcert_key_kind(config->key) != GCERT_X509_RSA;' \
    '    return 0;'

plant anti-replay-alone-taken src/server/listener.c testTls \
  'TlsListen.AntiReplayAloneIsRefused @ anti-replay-refused' \
    '  if (c->max_early_data != 0 || c->anti_replay != NULL) {' \
    '  if (c->max_early_data != 0) {'

plant ipv6-bits-unchecked src/server/listener.c testProxy \
  'Proxy.AnIpv6PrefixOverItsBitsIsRefused @ ipv6-bits' \
    '  return p->address.family == GCU_SOCKET_IPV6 && p->bits <= 128;' \
    '  return p->address.family == GCU_SOCKET_IPV6 && p->bits <= 255;'

plant mapped-peer-unlisted src/driver/driver.c testProxy \
  'Proxy.AnIpv4MappedPeerIsListed @ mapped-peer-listed' \
    '    d->from_proxy = l != NULL &&' \
    '    d->from_proxy = l != NULL &&
        d->info.socket_peer.family == GCU_SOCKET_IPV4 &&'

# No close_notify on an orderly close.
plant staged-close-hard src/driver/driver.c testTls \
  'TlsClose.AnOrderlyCloseSendsCloseNotify @ close-token-close-notify' \
    '    (void)gone(d, gnio_conn_close_staged(c, d->timeouts.linger_ms,
                      d->limits.linger_max_discard_bytes));' \
    '    (void)gone(d, gnio_conn_close(c, GNIO_END_LOCAL));'

# A listener with no endpoint taken for one that cannot be released.
plant cleartext-copies-kept src/server/listener.c testTls \
  'TlsDestroy.AClosedCleartextListenerReleasesItsCopies @ closed-cleartext-released' \
    '  if (record->endpoint == NULL) {
    return 1;
  }' \
    '  if (record->endpoint == NULL) {
    return 0;
  }'

# A name the listener gave up, resumed all the same.
plant resumption-past-the-name src/server/listener.c testTls \
  'TlsReload.ASessionOfferedAfterAnIdentitySwap @ swapped-away-name-refused' \
    '  b->settings = *s;' \
    '  b->settings = *s;
  b->settings.strict_server_name = GNIO_SNI_STRICT_OFF;'

# A resumed connection not held to the certificate chosen for it.
plant resumed-unjudged src/driver/driver.c testTls \
  'TlsReload.ASessionOfferedAfterAnIdentitySwap @ resumed-judged-by-the-new-certificate' \
    '  if (!ghsrv_authority_served(' \
    '  if (0 && !ghsrv_authority_served('

# ---- HTTP/2: the limits --------------------------------------------------------

# A connection buffer that cannot hold one stream's content.
plant h2-connection-cap-below-stream src/core/settings.c testLimits \
  'Limits.ValidateRefusesAConnectionBufferBelowItsFloors @ h2-connection-cap-below-stream-cap' \
    '  if (limits->h2_max_connection_buffered_bytes <
          limits->h2_max_stream_buffered_bytes ||
      limits->h2_max_connection_buffered_bytes < H2_INITIAL_WINDOW) {' \
    '  if (limits->h2_max_connection_buffered_bytes < H2_INITIAL_WINDOW) {'

# ---- WebSocket: the Origin -----------------------------------------------------

# Two origins that differ only in scheme read as one.
plant ws-origin-scheme-ignored src/authority/authority.c testOrigin \
  'Origin.ADifferentSchemeIsAnotherOrigin @ scheme-ignored' \
    '  if (s != want_len) {
    return 0;
  }
  for (size_t i = 0; i < s; i++) {
    if (ascii_lower((unsigned char)origin[i]) != want[i]) {
      return 0;
    }
  }' \
    '  (void)want;
  (void)want_len;'

# Host compared with case.
plant ws-origin-host-case src/authority/authority.c testOrigin \
  'Origin.TheHostIsComparedWithoutRegardToCase @ host-case' \
    '    if (ascii_lower((unsigned char)o.host[i]) != ascii_lower((unsigned char)r.host[i])) {' \
    '    if (o.host[i] != ascii_lower((unsigned char)r.host[i])) {'

# A trailing dot is another name.
plant ws-origin-trailing-dot src/authority/authority.c testOrigin \
  'Origin.OneTrailingDotIsTheSameName @ origin-trailing-dot' \
    '  size_t n = a->host_len;
  if (n > 0 && a->host[n - 1] == '"'"'.'"'"') {
    n--;
  }
  return n;' \
    '  return a->host_len;'

# A port left out is taken to be port 0.
plant ws-origin-default-port src/authority/authority.c testOrigin \
  'Origin.ADefaultPortMayBeLeftOutOrWrittenOnEitherSide @ default-port' \
    '  unsigned dflt = https ? 443u : 80u;' \
    '  unsigned dflt = 0u;'

# An origin that carries a path is read as its origin.
plant ws-origin-path-accepted src/authority/authority.c testOrigin \
  'Origin.WhatIsNotASerializedOriginIsNotTheSameAsAnything @ path' \
    '  if (ghttp_authority_parse(origin + s + 3, origin_len - s - 3, &o) != GHTTP_OK' \
    '  size_t olen = origin_len - s - 3;
  for (size_t i = 0; i < olen; i++) {
    if (origin[s + 3 + i] == '"'"'/'"'"') {
      olen = i;
      break;
    }
  }
  if (ghttp_authority_parse(origin + s + 3, olen, &o) != GHTTP_OK'

# A colon with no port in an origin is read as the default port.
plant ws-origin-empty-port src/authority/authority.c testOrigin \
  'Origin.WhatIsNotASerializedOriginIsNotTheSameAsAnything @ empty-port' \
    '  if (origin_len > 0 && origin[origin_len - 1] == '"'"':'"'"') {
    return 0;  // a port is digits, and a colon with none is not an origin
  }' \
    '  (void)0;'

# ---- WebSocket: the message layer ---------------------------------------------

# An Upgrade below HTTP/1.1 is taken for one.
plant ws-upgrade-http10 src/message/ws_message.c testWs_message \
  'WsMessage.AnUpgradeInHttp10IsIgnored_Rfc9110_7_8 @ upgrade-http10' \
    '  if (kind != GHSRV_ENGINE_HTTP1 || version_minor < 1) {' \
    '  (void)version_minor;
  if (kind != GHSRV_ENGINE_HTTP1) {'

# A method other than GET is taken for a handshake.
plant ws-method-unchecked src/message/ws_message.c testWs_message \
  'WsMessage.OnlyGetOpensAWebSocketInHttp11 @ method-unchecked' \
    '  return head->method_len == 3 && memcmp(head->method, "GET", 3) == 0
      && list_has' \
    '  return list_has'

# The handshake over HTTP/1.0 is answered, because the codec is told 1.1.
plant ws-handshake-http10-accepted src/message/ws_message.c testWs_message \
  'WsMessage.AnUpgradeInHttp10IsRefusedNotAnswered101 @ http10-accepted' \
    '(int)version_minor)' \
    '1 + 0 * (int)version_minor)'

# The Origin is never judged.
plant ws-origin-unjudged src/message/ws_message.c testWs_message \
  'WsMessage.AnOriginThatIsNotTheRequestsOwnIsRefusedWith403UnlessAllowed @ origin-unjudged' \
    '  if (sr.accepted && sr.has_origin' \
    '  if (0 && sr.accepted && sr.has_origin'

# An allocation failure while the codec's request is built is an invalid head.
plant ws-message-oom-as-invalid src/message/ws_message.c testWs_message \
  'WsMessage.EveryAllocationOfAHandshakeFailingInTurnIsAnAnswerAndLeaksNothing @ ws-handshake-oom-sweep' \
    '    result = sr == GHTTP_ERR_OOM ? GHSRV_ERR_OOM : GHSRV_ERR_INVALID;' \
    '    result = GHSRV_ERR_INVALID;'

# ---- The handshake's bounds, each raised in turn ------------------------------

plant ws-handshake-bytes-raised src/message/ws_message.c testWs_message \
  'WsMessage.TenThousandFieldsAreRefusedWith431AndHoldNothingUnbounded_CVE_2024_37890 @ ws-handshake-bytes-limit' \
    '  so.limits = options->limits;
' \
    '  GHTTP_WsLimits widened;
  ghttp_ws_limits_default(&widened);
  widened.max_handshake_bytes = (size_t)1 << 30;
  so.limits = &widened;
'

plant ws-offers-raised src/message/ws_message.c testWs_message \
  'WsMessage.TheNinthExtensionOfferIs400AndSoAreTooManyParameters @ ws-offers-limit' \
    '  so.limits = options->limits;
' \
    '  GHTTP_WsLimits widened;
  ghttp_ws_limits_default(&widened);
  widened.max_extension_offers = 30;
  so.limits = &widened;
'

plant ws-params-raised src/message/ws_message.c testWs_message \
  'WsMessage.TheNinthExtensionOfferIs400AndSoAreTooManyParameters @ ws-params-limit' \
    '  so.limits = options->limits;
' \
    '  GHTTP_WsLimits widened;
  ghttp_ws_limits_default(&widened);
  widened.max_extension_params = 30;
  so.limits = &widened;
'

# A hook that says no is overruled.
plant ws-origin-hook-ignored src/message/ws_message.c testWs_message \
  'WsMessage.AHookThatSaysNoLeavesTheOriginRefusedWith403 @ ws-origin-hook-ignored' \
    '      && !(options->origin_allowed
           && options->origin_allowed(options->origin_ctx, sr.origin, sr.origin_len))) {' \
    '      && !(options->origin_allowed
           && (options->origin_allowed(options->origin_ctx, sr.origin, sr.origin_len) || 1))) {'

# A request with no Origin is refused when a hook is present.
plant ws-origin-absent-refused src/message/ws_message.c testWs_message \
  'WsMessage.AnAbsentOriginIsAcceptedAndNeverAsked @ ws-origin-absent-refused' \
    '  if (sr.accepted && sr.has_origin' \
    '  if (sr.accepted && (sr.has_origin || options->origin_allowed)'

# The request's own origin is put to the hook.
plant ws-origin-same-asked src/message/ws_message.c testWs_message \
  'WsMessage.TheRequestsOwnOriginIsNotAskedAbout @ ws-origin-same-asked' \
    '      && !ghsrv_origin_same(sr.origin, sr.origin_len, options->https,' \
    '      && !!ghsrv_origin_same(sr.origin, sr.origin_len, options->https,'

# A Host that is not the :authority passes.
plant ws-h2-host-differs src/message/ws_message.c testWs_message \
  'WsMessage.AHostThatIsNotTheAuthorityOverHttp2IsMalformed_Rfc9113_8_3_1 @ ws-h2-host-differs' \
    '  if (kind == GHSRV_ENGINE_HTTP2 && host_differs(head)) {' \
    '  if (0 && kind == GHSRV_ENGINE_HTTP2 && host_differs(head)) {'

# The Origin is judged before the request is validated: a request with a bad
# Origin and nothing else wrong is the same 403 as one with everything wrong.
plant ws-origin-before-validation src/message/ws_message.c testWs_message \
  'WsMessage.AMalformedRequestIsA400WhateverItsOriginIs @ origin-before-validation' \
    '  if (sr.accepted && sr.has_origin' \
    '  if (sr.has_origin'

# ---- WebSocket: the engine ----------------------------------------------------

# The server role is assumed: a client is made where one was asked for.
plant ws-role-assumed src/engine/ws.c testWs_engine \
  'WsEngine.OnlyTheServerRoleIsBuilt @ role-assumed' \
    '  if (p->role != GHSRV_ROLE_SERVER) {
    return GHSRV_ERR_UNSUPPORTED;  // the client role is not provided
  }' \
    '  (void)0;'

# The codec is made in the client role: it expects unmasked frames and masks its own.
plant ws-role-client src/engine/ws.c testWs_engine \
  'WsEngine.MaskedTextAndBinaryMessagesAreDelivered @ role-client' \
    'ghttp_ws_conn_create(a, GHTTP_WS_SERVER, &cl, p->negotiated, &ws->c)' \
    'ghttp_ws_conn_create(a, GHTTP_WS_CLIENT, &cl, p->negotiated, &ws->c)'

# A Ping is delivered to the application.
plant ws-ping-delivered src/engine/ws.c testWs_engine \
  'WsEngine.AFragmentedMessageIsOneDeliveryAndAPingInsideItIsAnswered @ ping-delivered' \
    '    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_CLOSE) {' \
    '    if (ev.type == GHTTP_WS_EVENT_TEXT || ev.type == GHTTP_WS_EVENT_BINARY
        || ev.type == GHTTP_WS_EVENT_PING || ev.type == GHTTP_WS_EVENT_CLOSE) {'

# The engine decodes past the delivery it holds.
plant ws-read-ahead src/engine/ws.c testWs_engine \
  'WsEngine.ItDecodesOneDeliveryAndStopsThere @ read-ahead' \
    '  while (!ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_DONE) {' \
    '  while (!ws->held_app && ws->phase < GHSRV_WS_DONE) {'

# The message cap is the codec's own 16 MiB.
plant ws-message-default src/engine/ws.c testWs_engine \
  'WsEngine.AMessageOfTheCapIsDeliveredAndOneOctetMoreIsNot @ message-default' \
    '  cl.max_message_bytes = msg;' \
    '  cl.max_message_bytes = (uint64_t)16 << 20;'

# The frame cap is left at the message cap (the codec allows no more), not the server's own.
plant ws-frame-cap-not-applied src/engine/ws.c testWs_engine \
  'WsEngine.AFrameHeaderPastTheFrameCapIsRefusedBeforeItsPayload @ frame-cap-16' \
    '  cl.max_frame_payload = frame;' \
    '  cl.max_frame_payload = msg;'

# A WebSocket's own lower cap is not applied.
plant ws-per-connection-cap-ignored src/engine/ws.c testWs_engine \
  'WsEngine.AWebSocketMayLowerTheMessageCapButNeverRaiseIt @ per-connection-cap' \
    '  if (p->max_message_bytes != 0) {
    msg = min_size(msg, p->max_message_bytes);
  }' \
    '  (void)0;'

# The fragment cap is not passed to the codec.
plant ws-fragments-unset src/engine/ws.c testWs_engine \
  'WsEngine.TheFragmentCapIsTheServers @ fragments-unset' \
    '  cl.max_fragments = (uint32_t)(l->ws_max_fragments > UINT32_MAX ? UINT32_MAX : l->ws_max_fragments);' \
    '  (void)0;'

# The control-frame cap is not passed to the codec.
plant ws-control-unset src/engine/ws.c testWs_engine \
  'WsEngine.TheControlFrameCapIsTheServersAndCountsPerInterval @ control-unset' \
    '  cl.max_control_per_interval = (uint32_t)(l->ws_max_control_per_interval > UINT32_MAX
          ? UINT32_MAX : l->ws_max_control_per_interval);' \
    '  (void)0;'

# The codec is never ticked: its per-interval count never renews.
plant ws-codec-unticked src/engine/ws.c testWs_engine \
  'WsEngine.APeerThatPingsEveryThirtySecondsLivesForHoursOfVirtualTime @ codec-unticked' \
    '  ghttp_ws_conn_tick(ws->c, ws->now);
}' \
    '  (void)0;
}'

# The part size is not the server's.
plant ws-stream-chunk-unset src/engine/ws.c testWs_engine \
  'WsEngineStream.APartIsAtMostTheChunkAndThePartsJoinToTheMessage @ stream-chunk-unset' \
    'ghttp_ws_conn_set_streaming(ws->c, chunk)' \
    'ghttp_ws_conn_set_streaming(ws->c, (size_t)1 << 20)'

# Streaming lifts the message cap.
plant ws-stream-total-uncapped src/engine/ws.c testWs_engine \
  'WsEngineStream.TheMessageCapIsTheWholeMessagesNotAParts @ stream-total-uncapped' \
    '  cl.max_message_bytes = msg;' \
    '  cl.max_message_bytes = p->streaming ? (uint64_t)1 << 40 : msg;'

# A frame's end that no octet follows is never finished.
plant ws-pending-end src/engine/ws.c testWs_engine \
  'WsEngineStream.AFrameThatEndsWhereAPartDoesIsFinishedWithNoFurtherOctet @ pending-end' \
    '  return ws && ws->pump_after && !ws->held_set && !ws->held_app &&
      ws->phase < GHSRV_WS_DONE;' \
    '  return (ws != NULL) && 0;'

# No keepalive Ping.
plant ws-no-ping src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.APingGoesOutAtTheIntervalAndNotAMillisecondBefore @ no-ping' \
    '      (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);' \
    '      (void)0;'

# The ping interval is measured from the opening only.
plant ws-ping-from-open src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.TheIntervalRunsFromTheLastFrameReceivedNotFromTheOpening @ ping-from-open' \
    '    rearm_ping(ws, ws->now);
    rearm_idle(ws, ws->now);
  }
  if (!now_in) {' \
    '    rearm_idle(ws, ws->now);
  }
  if (!now_in) {'

# A frame received does not restart the idle time.
plant ws-pong-no-reset src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.AnyFrameRestartsTheIdleTimeAPongIncluded @ pong-no-reset' \
    '    rearm_idle(ws, ws->now);
  }
  if (!now_in) {' \
    '  }
  if (!now_in) {'

# The idle time never closes.
plant ws-idle-never src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.APeerThatIsSilentForTheIdleTimeIsClosedWith1000 @ idle-never' \
    '    if (now >= ws->idle_at) {' \
    '    if (0 && now >= ws->idle_at) {'

# The peer's clocks run while the application is not reading.
plant ws-idle-while-paused src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.ThePeersClocksStandStillWhileTheApplicationIsNotReading @ idle-while-paused' \
    '  return !ws->frozen && ws->phase == GHSRV_WS_OPEN;' \
    '  return ws->phase == GHSRV_WS_OPEN;'

# The frame clock is not armed for a partial header.
plant ws-frame-clock-header src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.ThePartOfAHeaderIsAFrameInProgressToo @ frame-clock-header' \
    '    ws->fr_on = 1;
    ghsrv_rate_progress(&ws->fr, ws->now, n);' \
    '    ws->fr_on = n > 1;
    ghsrv_rate_progress(&ws->fr, ws->now, n);'

# The frame clock starts once for the WebSocket, not once for each frame.
plant ws-frame-clock-per-message src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.EachFrameOfAMessageHasAClockOfItsOwn @ frame-clock-per-message' \
    '    ghsrv_rate_start(&ws->fr, ws->now, ws->t.body_rate_grace_ms);
    ws->fr_on = 1;' \
    '    if (ws->fr.last == 0) {
      ghsrv_rate_start(&ws->fr, ws->now, ws->t.body_rate_grace_ms);
    }
    ws->fr_on = 1;'

# The rate floor is not applied to a frame.
plant ws-frame-rate-floor src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.OneOctetASecondInsideABigFrameIsProgressAndStillBelowTheFloor @ frame-rate-floor' \
    '  ws->t = *p->timeouts;' \
    '  ws->t = *p->timeouts;
  ws->t.body_min_bytes_per_second = 0;'

# The close timer starts when the Close is queued, not when it has left.
plant ws-close-timer-from-queue src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.ThePeerOwesAnAnswerFromTheMomentOurCloseHasLeft @ close-timer-from-queue' \
    '    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;' \
    '    ws->we_closed_first = st == GHTTP_WS_STATE_CLOSING;
    ws->close_timer_on = ws->we_closed_first;
    ws->close_at = ghsrv_rate_add_sat(ws->now, ws->t.ws_close_ms);'

# The close timer is never applied.
plant ws-close-timer-off src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.ThePeerOwesAnAnswerFromTheMomentOurCloseHasLeft @ close-timer-off' \
    '  if (ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {' \
    '  if (0 && ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {'

# No write stall for a WebSocket over HTTP/1.1.
plant ws-write-clock-h1 src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.OutputThePeerDoesNotTakeEndsTheWebSocketAfterTheStall @ write-clock-h1' \
    '  if (ws->write_clocks && ws->wr_on && out_size(ws) > 0 && ws->phase != GHSRV_WS_ABORTED) {' \
    '  if (0 && ws->write_clocks && ws->wr_on && out_size(ws) > 0 && ws->phase != GHSRV_WS_ABORTED) {'

# No Close on a stop.
plant ws-drain-no-1001 src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.AStopSendsCloseGoingAway @ drain-no-1001' \
    '    close_for(ws, 1001, "going away");' \
    '    (void)0;'

# A WebSocket outlives the stop's deadline.
plant ws-drain-past-deadline src/engine/ws.c testWs_engine_timers \
  'WsEngineTimers.AStopEndsAWebSocketWhoseDeadlineComesBeforeTheCloseTimer @ drain-past-deadline' \
    '  if (ws->drain_on && now >= ws->drain_at) {' \
    '  if (0 && ws->drain_on && now >= ws->drain_at) {'

# A send fails when the queue is full instead of taking what fits.
plant ws-send-backpressure-fails src/engine/ws.c testWs_engine_send \
  'WsEngineSend.TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds @ send-backpressure' \
    '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }' \
    '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      result = GHSRV_ERR_LIMIT;
      break;
    }'

# The queue has no bound of the engine's.
plant ws-send-unbounded src/engine/ws.c testWs_engine_send \
  'WsEngineSend.TheQueueIsBoundedAndASendTakesWhatFitsAndSucceeds @ send-unbounded' \
    '    if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {
      break;
    }' \
    '    if (0) {
      break;
    }'

# A call over the cap is not refused before it is queued.
plant ws-send-call-cap src/engine/ws.c testWs_engine_send \
  'WsEngineSend.ACallOverTheMessageCapQueuesNothing @ send-call-cap' \
    '  if (len > ws->max_message || ws->send_total > ws->max_message - len) {' \
    '  if (ws->send_total > ws->max_message - len) {'

# The total of a message is not counted across calls.
plant ws-send-total-cap src/engine/ws.c testWs_engine_send \
  'WsEngineSend.ACallOverTheMessageCapQueuesNothing @ send-total-cap' \
    '  if (len > ws->max_message || ws->send_total > ws->max_message - len) {' \
    '  if (len > ws->max_message) {'

# Text is not validated before it is queued.
plant ws-send-utf8-unchecked src/engine/ws.c testWs_engine_send \
  'WsEngineSend.TextThatIsNotUtf8IsRefusedBeforeAnyOfItIsQueued @ send-utf8-unchecked' \
    '    if (len > 0 && ghttp_ws_utf8_feed(&v, data, len) != GHTTP_OK) {
      return GHSRV_ERR_INVALID;
    }' \
    '    (void)v;'

# A send after the end is invalid, not cancelled.
plant ws-send-after-end-invalid src/engine/ws.c testWs_engine_send \
  'WsEngineSend.AfterOurCloseASendIsInvalidAndAfterTheEndItIsCancelled @ send-after-end' \
    '  end = end != 0;
  if (ws->phase == GHSRV_WS_ABORTED || ws->final_pending || ws->final_delivered) {
    return GHSRV_ERR_CANCELLED;' \
    '  end = end != 0;
  if (ws->phase == GHSRV_WS_ABORTED || ws->final_pending || ws->final_delivered) {
    return GHSRV_ERR_INVALID;'

# The compression threshold is not applied.
plant ws-deflate-min src/engine/ws.c testWs_engine_deflate \
  'WsEngineDeflate.ShortMessagesGoOutUncompressedAndLongOnesCompressed @ deflate-min' \
    '  ghttp_ws_conn_set_compress_min(ws->c, p->compress_min_bytes);' \
    '  ghttp_ws_conn_set_compress_min(ws->c, 0);'

# The compressor's memory comes from the process, not the connection's allocator.
plant ws-deflate-uncounted src/engine/ws.c testWs_engine_deflate \
  'WsEngineDeflate.ACompressionAllocationGoesThroughTheWebSocketsAllocator @ deflate-uncounted' \
    'ghttp_ws_conn_create(a, GHTTP_WS_SERVER, &cl, p->negotiated, &ws->c)' \
    'ghttp_ws_conn_create(NULL, GHTTP_WS_SERVER, &cl, p->negotiated, &ws->c)'

# The server's limits are not given to the codec at all.
plant ws-limits-unpassed src/engine/ws.c testWs_engine_deflate \
  'WsEngineDeflate.AMessageThatInflatesPastTheCapIsRefusedAtTheOctetAndHeldNoLarger @ bomb-uncapped' \
    'ghttp_ws_conn_create(a, GHTTP_WS_SERVER, &cl, p->negotiated, &ws->c)' \
    'ghttp_ws_conn_create(a, GHTTP_WS_SERVER, NULL, p->negotiated, &ws->c)'

# The expansion ratio is not passed to the codec.
plant ws-ratio-unset src/engine/ws.c testWs_engine_deflate \
  'WsEngineDeflate.TheExpansionRatioLimitEndsABombEarlierThanTheMessageCap @ ratio-unset' \
    '  cl.max_expansion_ratio = l->ws_max_expansion_ratio;' \
    '  (void)0;'

# The default policy leaves context takeover on.
plant ws-deflate-takeover-default src/message/ws_message.c testWs_message \
  'WsMessage.TheDefaultPolicyStatesNoContextTakeoverInBothDirections @ deflate-takeover-default' \
    '  params->server_no_context_takeover = 1;' \
    '  params->server_no_context_takeover = 0;'

# The extension is offered while the budget is pressed.
plant ws-deflate-pressed src/message/ws_message.c testWs_message \
  'WsMessage.TheExtensionIsNotOfferedWhileTheBudgetIsPressed @ deflate-pressed' \
    '  so.enable_deflate = options->deflate && !options->pressed;' \
    '  so.enable_deflate = options->deflate;'

# ---- WebSocket engine: what the fuzz harness checks --------------------------------

# A ping that moves no clock: the deadline stays in the past.
plant fuzz-ws-ping-clock src/engine/ws.c fuzz-replay \
    'a tick left a deadline that is not in the future' \
    '      ws->ping_at = ghsrv_rate_add_sat(ws->ping_at, ws->t.ws_ping_interval_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
      }' ''

# Reading on while a delivery is held.
plant fuzz-ws-read-ahead src/engine/ws.c fuzz-replay \
    'octets were read while a delivery was held' \
    '  while (!ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_DONE) {' \
    '  while (!ws->held_app && ws->phase < GHSRV_WS_DONE) {'

# A part larger than the chunk.
plant fuzz-ws-part-over-chunk src/engine/ws.c fuzz-replay \
    'a delivery larger than the cap' \
    'ghttp_ws_conn_set_streaming(ws->c, chunk)' \
    'ghttp_ws_conn_set_streaming(ws->c, chunk * 2)'

# An abort that tells the application nothing.
plant fuzz-ws-abort-silent src/engine/ws.c fuzz-replay \
    'an aborted WebSocket delivered no CLOSE' \
    '  }
  end_event(ws, 1006);
}' \
    '  }
}'

# The final CLOSE delivered again.
plant fuzz-ws-close-twice src/engine/ws.c fuzz-replay \
    'has_delivery disagrees with take' \
    '  if (ws->final_pending && !ws->final_delivered) {' \
    '  if (ws->final_pending) {'

# More memory held than the limits allow.
plant fuzz-ws-memory-bound src/engine/ws.c fuzz-replay \
    'the engine held more memory than its limits allow' \
    '  ws->a = a;
  ws->t = *p->timeouts;' \
    '  ws->a = a;
  ws->t = *p->timeouts;
  (void)gcu_allocator_malloc(a, (size_t)8 << 20);'

# Memory left after the engine is destroyed.
plant fuzz-ws-leak src/engine/ws.c fuzz-replay \
    'memory was left allocated after destroy' \
    '  if (ws) {
    ghttp_ws_conn_destroy(ws->c);
    gcu_allocator_free(ws->a, ws);' \
    '  if (ws) {
    gcu_allocator_free(ws->a, ws);'

# ---- WebSocket engine: clocks and ends the first review found unguarded -------

plant ws-unfreeze-keeps-frame-clock src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.AFrameClockStartsAgainWhenTheApplicationReadsAfterAHeldPart @ unfreeze-restarts-frame-clock' \
    '  arm_peer_clocks(ws, now);
  if (ws->fr_on) {
    ghsrv_rate_restart(&ws->fr, now);
  }
}' \
    '  arm_peer_clocks(ws, now);
}'

plant ws-ping-no-catch-up src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.APingAfterALongGapIsOneAndTheNextIsAnIntervalFromNow @ ping-catch-up' \
    '      if (ws->ping_at <= now) {
        ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
      }
' \
    ''

plant ws-second-stop-ignored src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.ASecondStopWithAnEarlierDeadlineMovesTheDeadlineUp @ second-stop-earlier' \
    '  if (!ws->drain_on || deadline_ms < ws->drain_at) {' \
    '  if (!ws->drain_on) {'

plant ws-write-deadline-no-window src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.TheWriteDeadlineIsTheEarlierOfTheStallAndTheEndOfTheRateWindow @ write-window-in-deadline' \
    'min_u64(ghsrv_rate_stall_at(&ws->wr, ws->t.write_stall_ms),
                            ghsrv_rate_window_end(&ws->wr, ws->t.write_rate_window_ms))' \
    'ghsrv_rate_stall_at(&ws->wr, ws->t.write_stall_ms)'

plant ws-oom-after-close-kept-open src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.AnAllocationFailureAfterOurCloseEndsTheWebSocketAtOnce @ oom-after-close' \
    '    end_event(ws, 1011);
  } else {
    abort_ws(ws);
  }' \
    '    end_event(ws, 1011);
  }'

plant ws-close-timer-early src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.AnIdleCloseWithASilentPeerEndsAtTheCloseTime @ close-silent-peer' \
    'now >= ws->close_at) {
    timeout_fired(ws, GHSRV_TIMEOUT_WS_CLOSE);
    abort_ws(ws);
    return;
  }
  // A frame that is taking too long.' \
    'now + 1 >= ws->close_at) {
    timeout_fired(ws, GHSRV_TIMEOUT_WS_CLOSE);
    abort_ws(ws);
    return;
  }
  // A frame that is taking too long.'

plant ws-frame-stall-early src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.AFrameCutAtEveryOctetIsHeldToTheStallTimeAndNotBeyond @ cut-frame-stall' \
    'now >= ghsrv_rate_stall_at(&ws->fr, ws->t.body_stall_ms)) {
      ws->fr_on = 0;' \
    'now + 1 >= ghsrv_rate_stall_at(&ws->fr, ws->t.body_stall_ms)) {
      ws->fr_on = 0;'

plant ws-idle-state-kept src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.ThousandIdleCompressedConnectionsHoldNoCompressionState @ idle-state-per-connection' \
    '  ws->output_max = l->output_max_bytes;
' \
    '  ws->output_max = l->output_max_bytes;
  (void)gcu_allocator_malloc(a, 65536);
'

# The excess is planted on the send, so that only a connection that sends holds
# it: planted on every connection, the thousand idle ones of the test before the
# asserting one took gigabytes, and a capped run was killed before it.
plant ws-worst-case-exceeded src/engine/ws.c testWs_engine_verify \
  'WsEngineVerify.TheWorstCaseOfOneConnectionAtTheDefaultsIsWithinTheStatedFigure @ worst-case-memory' \
    '  binary = binary != 0;
  end = end != 0;
' \
    '  binary = binary != 0;
  end = end != 0;
  (void)gcu_allocator_malloc(ws->a, (size_t)1 << 20);
'

plant ws-oom-mapped-ok src/engine/ws.c testWs_engine_parity \
  'WsEngineParity.EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing @ sweep-send-outcome' \
    '    case GHTTP_ERR_OOM: return GHSRV_ERR_OOM;' \
    '    case GHTTP_ERR_OOM: return GHSRV_OK;'

plant ws-send-failure-swallowed src/engine/ws.c testWs_engine_parity \
  'WsEngineParity.EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing @ sweep-send-outcome' \
    '      result = after_send(ws, r);
      break;' \
    '      (void)after_send(ws, r);
      break;'

plant ws-create-leak-on-error src/engine/ws.c testWs_engine_parity \
  'WsEngineParity.EveryAllocationFailingInTurnEndsAWebSocketAndLeaksNothing @ sweep-leak' \
    '  if (r != GHTTP_OK) {
    gcu_allocator_free(a, ws);
    return r == GHTTP_ERR_OOM' \
    '  if (r != GHTTP_OK) {
    return r == GHTTP_ERR_OOM'

# ---- The WebSocket defaults, each one planted ---------------------------------

plant limit-default-ws-max-message-bytes include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_MESSAGE_BYTES ((size_t)1 << 20)' \
    '#define GHSRV_DEFAULT_WS_MAX_MESSAGE_BYTES ((size_t)16 << 20)'

plant limit-default-ws-max-frame-payload include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_FRAME_PAYLOAD ((size_t)1 << 20)' \
    '#define GHSRV_DEFAULT_WS_MAX_FRAME_PAYLOAD ((size_t)512 << 10)'

plant limit-default-ws-max-upgrade-body-bytes include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_UPGRADE_BODY_BYTES ((size_t)4 << 10)' \
    '#define GHSRV_DEFAULT_WS_MAX_UPGRADE_BODY_BYTES ((size_t)64 << 10)'

plant limit-default-ws-stream-chunk-bytes include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_STREAM_CHUNK_BYTES ((size_t)64 << 10)' \
    '#define GHSRV_DEFAULT_WS_STREAM_CHUNK_BYTES ((size_t)32 << 10)'

plant limit-default-ws-max-fragments include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_FRAGMENTS ((size_t)1024)' \
    '#define GHSRV_DEFAULT_WS_MAX_FRAGMENTS ((size_t)65536)'

plant limit-default-ws-max-control-per-interval include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_CONTROL_PER_INTERVAL ((size_t)128)' \
    '#define GHSRV_DEFAULT_WS_MAX_CONTROL_PER_INTERVAL ((size_t)100000)'

plant limit-default-ws-max-expansion-ratio include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_WS_MAX_EXPANSION_RATIO ((size_t)1032)' \
    '#define GHSRV_DEFAULT_WS_MAX_EXPANSION_RATIO ((size_t)100000)'

plant limit-default-output-max-bytes include/ghoti.io/http-server/limits.h testLimits \
  'Limits.DefaultsAreTheAcceptedValues @ limit-default' \
    '#define GHSRV_DEFAULT_OUTPUT_MAX_BYTES ((size_t)64 << 10)' \
    '#define GHSRV_DEFAULT_OUTPUT_MAX_BYTES ((size_t)1 << 20)'

# ---- WebSocket: what the first review found ---------------------------------

plant ws-admit-not-worst src/engine/ws.c testWs_engine_review \
  'WsEngineReview.ACompressedFrameIsAdmittedWhenTheQueueIsJustUnderItsBound @ send-compressed-admit' \
    '  ws->buffered_max = ws->output_max + GHSRV_WS_FRAME_WORST(quantum) + GHSRV_WS_CONTROL_SLACK;' \
    '  ws->buffered_max = ws->output_max + quantum + GHSRV_WS_CONTROL_SLACK;'

plant ws-ping-unreserved src/engine/ws.c testWs_engine_review \
  'WsEngineReview.AnApplicationThatPingsInALoopIsRefusedBeforeTheRoomOfTheCloseAndThePongIsUsed @ ping-unreserved' \
    '  size_t reserve = 2 * GHSRV_WS_CONTROL_MAX;' \
    '  size_t reserve = 0;'

plant ws-drain-close-gated-on-room src/engine/ws.c testWs_engine_review \
  'WsEngineReview.AStopSendsItsCloseWithTheQueueFullOfPings @ drain-full-queue' \
    '  if (ws->phase == GHSRV_WS_OPEN) {
    close_for(ws, 1001, "going away");' \
    '  if (ws->phase == GHSRV_WS_OPEN && ghttp_ws_conn_output_size(ws->c) < ws->output_max) {
    close_for(ws, 1001, "going away");'

plant ws-idle-close-gated-on-room src/engine/ws.c testWs_engine_review \
  'WsEngineReview.TheIdleCloseIsQueuedWithTheQueueFullAndNoDeadlineIsLeftInThePast @ idle-full-queue' \
    '      close_for(ws, 1000, "idle");' \
    '      if (ghttp_ws_conn_output_size(ws->c) < ws->output_max) {
        close_for(ws, 1000, "idle");
      }'

plant ws-ping-clock-stuck src/engine/ws.c testWs_engine_review \
  'WsEngineReview.APingThatCannotBeQueuedStillMovesItsClock @ ping-clock-stuck' \
    '      if (ping_room(ws, 0)) {
        (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);
        sync(ws);
      }
      ws->ping_at = ghsrv_rate_add_sat(ws->ping_at, ws->t.ws_ping_interval_ms);
      if (ws->ping_at <= now) {
        ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
      }' \
    '      if (ping_room(ws, 0)) {
        (void)ghttp_ws_conn_send_ping(ws->c, NULL, 0);
        sync(ws);
        ws->ping_at = ghsrv_rate_add_sat(ws->ping_at, ws->t.ws_ping_interval_ms);
        if (ws->ping_at <= now) {
          ws->ping_at = ghsrv_rate_add_sat(now, ws->t.ws_ping_interval_ms);
        }
      }'

plant ws-write-grace-once src/engine/ws.c testWs_engine_review \
  'WsEngineReview.TheWriteGraceAppliesToOutputThatBeginsLongAfterTheLast @ write-grace-per-output' \
    '    ghsrv_rate_set_grace(&ws->wr, ws->now, ws->t.write_rate_grace_ms);
' \
    ''

plant ws-held-kept-on-close src/engine/ws.c testWs_engine_review \
  'WsEngineReview.ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut @ close-while-held' \
    '    if (discarding(ws) && ws->held_set && ws->held.type == GHSRV_WS_EV_MESSAGE) {' \
    '    if (0 && discarding(ws) && ws->held_set && ws->held.type == GHSRV_WS_EV_MESSAGE) {'

plant ws-closing-keeps-messages src/engine/ws.c testWs_engine_review \
  'WsEngineReview.ACloseSentWhileAMessageIsHeldIsAnsweredAndTheCloseTimerDoesNotRunOut @ closing-discards' \
    'EVENT_BINARY) && discarding(ws)) {' \
    'EVENT_BINARY) && 0 && discarding(ws)) {'

plant ws-reoffer-unchecked src/engine/ws.c testWs_engine_review \
  'WsEngineReview.TheRemainderOfATextMessageIsCheckedWhateverWasOfferedBefore @ reoffer-validated' \
    '  if (!binary) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.' \
    '  if (!binary && !ws->send_open) {
    // The whole call before any of it: nothing is queued from text that is not UTF-8.'

plant ws-chunk-above-frame src/engine/ws.c testWs_engine_review \
  'WsEngineReview.APartIsNeverLargerThanTheFrameItIsCutFromWhateverTheChunkSays @ chunk-lowered-to-frame' \
    '  size_t chunk = min_size(min_size(l->ws_stream_chunk_bytes, frame), (size_t)1 << 30);' \
    '  size_t chunk = min_size(l->ws_stream_chunk_bytes, (size_t)1 << 30);'

plant ws-output-wrap-unchecked src/engine/ws.c testWs_engine_review \
  'WsEngineReview.AnOutputBoundThatTheMarginWouldWrapIsRefusedAtCreation @ output-wrap-create' \
    '      || l->output_max_bytes > SIZE_MAX / 4) {' \
    '      || 0) {'

plant ws-read-after-close src/engine/ws.c testWs_engine_review \
  'WsEngineReview.OctetsAfterThePeersCloseAreNotReadAndNotAnError @ after-close-unread' \
    '  return ws && !ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_DONE;' \
    '  return ws && !ws->held_set && !ws->held_app && ws->phase < GHSRV_WS_ABORTED;'

# ---- WebSocket: the limits -----------------------------------------------------

# The chunk is refused for being above the frame cap, which a deployment that
# never streams would then have to know.
plant ws-chunk-above-frame-cap src/core/settings.c testLimits \
  'Limits.ValidateRefusesAStreamingChunkBelowACodePointAndNotOneAboveTheFrameCap @ ws-chunk-above-frame-cap' \
    '  if (limits->ws_stream_chunk_bytes < GHSRV_WS_STREAM_CHUNK_MIN) {' \
    '  if (limits->ws_stream_chunk_bytes < GHSRV_WS_STREAM_CHUNK_MIN ||
      limits->ws_stream_chunk_bytes > limits->ws_max_frame_payload) {'

# An output bound the engine's margin would wrap.
plant ws-output-max-wraps src/core/settings.c testLimits \
  'Limits.ValidateRefusesAnOutputBoundThatTheEnginesSumWouldWrap @ ws-output-max-wraps' \
    '  if (limits->output_max_bytes > SIZE_MAX / 4) {' \
    '  if (0) {'

# A part too small to hold one code point of text.
plant ws-chunk-below-a-code-point src/core/settings.c testLimits \
  'Limits.ValidateRefusesAStreamingChunkBelowACodePointAndNotOneAboveTheFrameCap @ ws-chunk-below-a-code-point' \
    '  if (limits->ws_stream_chunk_bytes < GHSRV_WS_STREAM_CHUNK_MIN) {' \
    '  if (limits->ws_stream_chunk_bytes < 1) {'

# A fragment cap the codec's 32-bit count would wrap.
plant ws-fragments-past-32-bits src/core/settings.c testLimits \
  'Limits.ValidateRefusesFragmentAndControlCapsPast32Bits @ ws-fragments-past-32-bits' \
    '  if (limits->ws_max_fragments > UINT32_MAX ||' \
    '  if (0 ||'

plant ws-control-past-32-bits src/core/settings.c testLimits \
  'Limits.ValidateRefusesFragmentAndControlCapsPast32Bits @ ws-control-past-32-bits' \
    '      limits->ws_max_control_per_interval > UINT32_MAX) {' \
    '      0) {'

# ---- The rate window --------------------------------------------------------

# A window exactly at the floor judged as below it.
plant rate-floor-at-the-floor-fails src/engine/rate.c testRate \
  'Rate.AWindowAtTheFloorPassesAndOneByteBelowFails' \
    '    if (r->win_bytes * 1000u < (uint64_t)min_bytes_per_second * window_ms) {' \
    '    if (r->win_bytes * 1000u <= (uint64_t)min_bytes_per_second * window_ms) {'

# A restart that forgets the grace period.
plant rate-restart-forgets-grace src/engine/rate.c testRate \
  'Rate.ARestartKeepsTheGraceAndForgetsTheWindowBeforeIt' \
    'void ghsrv_rate_restart(GHSRV_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now > r->grace_end ? now : r->grace_end;' \
    'void ghsrv_rate_restart(GHSRV_Rate * r, uint64_t now) {
  r->last = now;
  r->win_start = now;'

# Octets that arrive before the window opens counted in it.
plant rate-counts-before-the-window src/engine/rate.c testRate \
  'Rate.OctetsBeforeTheWindowOpensAreNotCountedButAreProgress' \
    '  if (now >= r->win_start) {
    r->win_bytes += n;' \
    '  if (1) {
    r->win_bytes += n;'

# ---- A failed request's answer ------------------------------------------------

# The exchange forgotten before the 500 is written, so the 500 takes the
# transport's scheme.
plant fail-answer-forgets-scheme src/engine/h1.c testH1_engine \
  'H1Secure.TheAnswerToAFailedRequestFollowsItsScheme @ fail-no-hsts-on-a-forwarded-http' \
    '  int written = put_simple_response(h, 500);
  exchange_forget(h);' \
    '  exchange_forget(h);
  int written = put_simple_response(h, 500);'

# ---- HTTP/2: the outcome tables ------------------------------------------------

# A request the server is over budget for answered 503, not refused unprocessed.
plant h2-over-budget-answered src/message/message.c testMessage \
  'MessageRefusal.Http2OutcomesAreTheTable @ h2-unprocessed-is-refused-stream' \
    '  if (unprocessed &&
      (cause == GHSRV_REFUSE_OVER_BUDGET || cause == GHSRV_REFUSE_DRAINING)) {' \
    '  if (unprocessed && cause == GHSRV_REFUSE_DRAINING) {'

# One slow stream takes the connection with it.
plant h2-write-timeout-ends-connection src/message/message.c testMessage \
  'MessageTimeout.Http2OutcomesAreTheTable @ h2-write-timeout-is-a-stream' \
    '  case GHSRV_TIMEOUT_H2_HEADER_BLOCK:
  case GHSRV_TIMEOUT_H2_CONNECTION_WRITE:
    // Nothing else' \
    '  case GHSRV_TIMEOUT_WRITE_PROGRESS:
  case GHSRV_TIMEOUT_H2_HEADER_BLOCK:
  case GHSRV_TIMEOUT_H2_CONNECTION_WRITE:
    // Nothing else' \
    '  case GHSRV_TIMEOUT_BODY_PROGRESS:
  case GHSRV_TIMEOUT_WRITE_PROGRESS:
  case GHSRV_TIMEOUT_WS_CLOSE:' \
    '  case GHSRV_TIMEOUT_BODY_PROGRESS:
  case GHSRV_TIMEOUT_WS_CLOSE:'

# The engine's HTTP/2 connection: its timers, and the codec's clock.
plant h2-every-stream-retimed src/engine/h2.c testH2_engine \
    'H2Cost.AFrameCostsNothingForTheStreamsItDoesNotName @ h2-every-stream-retimed' \
    '  finish_drain(h);
  const int shut' '  finish_drain(h);
  restate_all(h);
  const int shut'

plant h2-preface-not-timed src/engine/h2.c testH2_engine \
    'H2Start.ThePrefaceIsTimed @ h2-preface-not-timed' \
    '  if (!h->peer_eof && !h->settings_seen) {' '  if (h->peer_eof && !h->settings_seen) {'
plant h2-settings-ack-not-timed src/engine/h2.c testH2_engine \
    'H2Start.TheAcknowledgementOfTheServersSettingsIsTimed @ h2-settings-ack-not-timed' \
    '  if (!h->peer_eof && !h->settings_acked) {' '  if (h->peer_eof && !h->settings_acked) {'
plant h2-clock-not-told src/engine/h2.c testH2_engine \
    'H2Clock.TheCodecIsToldTheTime @ h2-clock-not-told' \
    '  ghttp_h2_conn_tick(h->codec, now);
}' '  (void)h;
  (void)now;
}'

plant h2-authority-unparsed src/engine/h2.c testH2_engine \
    'H2Head.AnAuthorityThatIsNotOneIs400 @ h2-authority-unparsed' \
    '      !ghsrv_policy_authority(
          head->authority, head->authority_len, connect) ||' '      0 ||'
plant h2-later-stream-unchecked src/engine/h2.c testH2_engine \
    'H2Head.EveryStreamsHeadIsChecked @ h2-later-stream-unchecked' \
    '  int cause = ghsrv_policy_check_head(h->e, head, 0, &https);' \
    '  int cause = id == 1 ? ghsrv_policy_check_head(h->e, head, 0, &https) : 0;'
plant h2-421-ends-connection src/engine/h2.c testH2_engine \
    'H2Head.ASchemeThatIsNotTheConnectionsIs421OnItsStream @ h2-421-ends-connection' \
    '    refuse(h, id, (GHSRV_RefusalCause)cause, ended, https);
    return;' '    refuse(h, id, (GHSRV_RefusalCause)cause, ended, https);
    end_connection(h, GHTTP_H2_NO_ERROR);
    return;'

plant h2-data-after-head src/engine/h2.c testH2_engine \
    'H2Response.NoContentIsSentWhereNoneIsAllowed @ h2-data-after-head' \
    '  const int ends = end || s->no_data;' '  const int ends = end;' \
    '    *out_accepted = len;
    if (end && s->held_final != NULL) {' '    *out_accepted = len;
    if (len > 0) {
      size_t t = 0;
      (void)ghttp_h2_conn_send_data(h->codec, s->id, data, len, 0, &t);
    }
    if (end && s->held_final != NULL) {'
plant h2-short-body-complete src/engine/h2.c testH2_engine \
    'H2Response.ContentOtherThanDeclaredIsNeverEndedAsComplete @ h2-short-body-complete' \
    '    if (end && (uint64_t)len < left) {' '    if (len > left && end) {'
plant h2-respond-fails-backpressure src/engine/h2.c testH2_engine \
    'H2Response.HeadsWaitForRoomAndKeepTheirOrder @ h2-respond-fails-backpressure' \
    '  if (s->held_interim != NULL && head->status != 100) {
    return GHSRV_OK;
  }' '  if (!output_has_room(h)) {
    return GHSRV_ERR_OOM;
  }'
plant h2-held-out-of-order src/engine/h2.c testH2_engine \
    'H2Response.HeadsWaitForRoomAndKeepTheirOrder @ h2-held-out-of-order' \
    'order_set(h, H2_BY_HELD, s, holds(s), s->held_seq);' \
    'order_set(h, H2_BY_HELD, s, holds(s), s->id);'
plant h2-101-sent src/engine/engine.c testH2_engine \
    'H2Response.InterimResponsesAndTheOnesNotSent @ h2-101-sent' \
    '  if (head->status == 101 && engine->kind == GHSRV_ENGINE_HTTP2) {' \
    '  if (head->status == 101 && engine->kind == GHSRV_ENGINE_HTTP1) {'
plant h2-response-done-unreset src/engine/h2.c testH2_engine \
    'H2Response.AResponseThatEndsFirstResetsTheRequest @ h2-response-done-unreset' \
    '    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_NO_ERROR);' \
    '    (void)h;'

plant h2-connection-credit-held src/engine/h2.c testH2_engine \
    'H2Content.CreditFollowsTheBufferCapsAndTheReader @ h2-connection-credit-held' \
    '    if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {' \
    '    if (h->unread == 0) {'
plant h2-connection-cap-not-applied src/engine/h2.c testH2_engine \
    'H2Content.CreditFollowsTheBufferCapsAndTheReader @ h2-connection-cap-not-applied' \
    '    if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {' \
    '    if (h->unread > 0) {'
plant h2-stream-credit-before-reading src/engine/h2.c testH2_engine \
    'H2Content.CreditFollowsTheBufferCapsAndTheReader @ h2-stream-credit-before-reading' \
    '      (void)ghttp_h2_conn_consume_connection(h->codec, s->id, len);
    } else {' \
    '      (void)ghttp_h2_conn_consume(h->codec, s->id, len);
    } else {'
plant h2-100-not-sent src/engine/h2.c testH2_engine \
    'H2Content.AContinueWhenTheContentIsWanted @ h2-100-not-sent' \
    '  if (action == GHSRV_EXPECT_CONTINUE) {' '  if (action == GHSRV_EXPECT_CLOSE_AFTER) {'
plant h2-413-not-sent src/engine/h2.c testH2_engine \
    'H2Content.ContentOverTheCapIs413 @ h2-413-not-sent' \
    '          declared > h->e->limits.body_max_bytes)) {' '          0)) {'

plant h2-data-past-bound src/engine/h2.c testH2_engine \
    'H2Send.ContentIsBoundedByTheOutputAndByTheCall @ h2-data-past-bound' \
    '  if (queued >= bound) {
    return 0;
  }' '  if (queued >= SIZE_MAX) {
    return 0;
  }' \
    '  const size_t room = bound - queued;' \
    '  const size_t room = bound > queued ? bound - queued : 0;'
plant h2-quantum src/engine/h2.c testH2_engine \
    'H2Send.ContentIsBoundedByTheOutputAndByTheCall @ h2-quantum' \
    '  size_t take = min_size(len, H2_QUANTUM);' '  size_t take = len;'
plant h2-tiny-data-frame src/engine/h2.c testH2_engine \
    'H2Send.ATinyWindowDrawsNoTinyFrames @ h2-tiny-data-frame' \
    '  if (window < least_worth(h, len)) {' '  if (window == 0) {'

plant h2-block-untimed src/engine/h2.c testH2_engine \
    'H2Clocks.AHeaderBlockIsTimedFromItsFirstOctet @ h2-block-untimed' \
    '  if (h->begun && h->block) {' '  if (h->begun && h->block && h->peer_eof) {'
plant h2-block-timed-from-the-last-one src/engine/h2.c testH2_engine \
    'H2Clocks.AHeaderBlockIsTimedFromItsFirstOctet @ h2-block-timed-from-the-last-one' \
    '  if (!h->begun || p.offset != h->begun_at) {' '  if (!h->begun) {'
plant h2-body-not-timed src/engine/h2.c testH2_engine \
    'H2Clocks.ContentThatStopsResetsItsStream @ h2-body-not-timed' \
    '  s->body_running = due;
  order_set(h, H2_BY_BODY, s, due,' \
    '  s->body_running = due && h->peer_eof;
  order_set(h, H2_BY_BODY, s, s->body_running,'
plant h2-partial-data-not-progress src/engine/h2.c testH2_engine \
    'H2Clocks.ALargeFrameArrivingSlowlyIsProgress @ h2-partial-data-not-progress' \
    '  if (p.type == GHTTP_H2_PENDING_FRAME && p.frame_type == GHTTP_H2_DATA &&' \
    '  if (p.type == GHTTP_H2_PENDING_NONE && p.frame_type == GHTTP_H2_DATA &&'
plant h2-blocked-stream-blamed src/engine/h2.c testH2_engine \
    'H2Clocks.AClientThatCannotSendIsNotBlamed @ h2-blocked-stream-blamed' \
    '      recv <= 0 || ghttp_h2_conn_connection_recv_window(h->codec) <= 0;' \
    '      recv < -recv;'

plant h2-write-not-timed src/engine/h2.c testH2_engine \
    'H2Clocks.AWindowLeftShutResetsItsStream @ h2-write-not-timed' \
    '  s->write_running = held;
  order_set(h, H2_BY_WRITE, s, held,' \
    '  s->write_running = held && h->peer_eof;
  order_set(h, H2_BY_WRITE, s, s->write_running,'
plant h2-write-floor src/engine/h2.c testH2_engine \
    'H2Clocks.AWindowOpenedALittleDoesNotRenewTheFloor @ h2-write-floor' \
    's->write_bytes * 1000u >= floor) {' \
    's->write_bytes <= UINT64_MAX - floor) {'
plant h2-stream-blamed-for-socket src/engine/h2.c testH2_engine \
    'H2Clocks.ASlowStreamIsOnlyOneItsOwnWindowHolds @ h2-stream-blamed-for-socket' \
    '      send < (int64_t)least_worth(h, s->write_left);' '      send >= 0;'
plant h2-connection-write src/engine/h2.c testH2_engine \
    'H2Clocks.OutputNotTakenEndsTheConnection @ h2-connection-write' \
    '  h->sending = waiting;' '  h->sending = waiting && h->peer_eof;'
plant h2-ping-counts-as-write src/engine/h2.c testH2_engine \
    'H2Clocks.AnswersToPingAreNotProgressPastAShutConnectionWindow @ h2-ping-counts-as-write' \
    '    return content < n ? (size_t)content : n;' \
    '    (void)content;
    return n;'
plant h2-ping-restarts-idle src/engine/h2.c testH2_engine \
    'H2Clocks.AnIdleConnectionIsClosed @ h2-ping-restarts-idle' \
    '  if (!busy && !h->idle) {' '  if (!busy) {'
plant h2-busy-is-idle src/engine/h2.c testH2_engine \
    'H2Clocks.AnIdleConnectionIsClosed @ h2-busy-is-idle' \
    '  const int busy = h->live > 0;' \
    '  const int busy = 0;'

plant h2-rapid-reset src/engine/h2.c testH2_engine \
    'H2Refusals.AHandlerHoldsItsPlaceUntilTheApplicationLetsGo @ h2-rapid-reset' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {' \
    '  if (h->stream_count > h->e->limits.h2_max_dispatched_streams) {'
plant h2-answers-uncounted src/engine/h2.c testH2_engine \
    'H2Refusals.ARefusalTheClientProvokesIsCounted @ h2-answers-uncounted' \
    '    (void)ghttp_h2_conn_count_refusal(h->codec);
  }' '  }'
plant h2-refusals-uncounted src/engine/h2.c testH2_engine \
    'H2Refusals.ARefusalTheClientProvokesIsCounted @ h2-refusals-uncounted' \
    '  return counted ? ghttp_h2_conn_refuse_stream(h->codec, id, code)
                 : ghttp_h2_conn_reset_stream(h->codec, id, code);' \
    '  (void)counted;
  return ghttp_h2_conn_reset_stream(h->codec, id, code);'
plant h2-refused-after-response src/engine/h2.c testH2_engine \
    'H2Refusals.ARequestThatCannotBeCarriedIsRefused @ h2-refused-after-response' \
    '  if (s == NULL || s->cancelled || s->responded) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // A CONNECT' \
    '  if (s == NULL || s->cancelled) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // A CONNECT'

plant h2-refused-connect-left-open src/engine/h2.c testH2_engine \
    'H2Refusals.AConnectAnsweredAfterItsHeadIsNotLeftOpen @ h2-refused-connect-left-open' \
    '        s->st.content_complete && !s->is_connect, s->https, provoked(cause));' \
    '        s->st.content_complete, s->https, provoked(cause));'
plant h2-ended-connect-uncounted src/engine/h2.c testH2_engine \
    'H2Refusals.AConnectAnsweredAfterItsHeadIsNotLeftOpen @ h2-ended-connect-uncounted' \
    '    (void)ghttp_h2_conn_count_refusal(h->codec);
  }' '  }'
plant h2-server-refusals-counted src/engine/h2.c testH2_engine \
    'H2Refusals.AConnectAnsweredAfterItsHeadIsNotLeftOpen @ h2-server-refusals-counted' \
    '  return cause != GHSRV_REFUSE_OUT_OF_MEMORY &&
      cause != GHSRV_REFUSE_OVER_BUDGET && cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;' \
    '  return cause != GHSRV_REFUSE_INTERNAL &&
      cause != GHSRV_REFUSE_DRAINING;'

plant h2-finish-repeated src/engine/h2.c testH2_engine \
    'H2End.TheCloseIsActedOnOnceHoweverManyEventsWait @ h2-finish-repeated' \
    '  const int first = !h->peer_eof;' '  const int first = 1;'

plant h2-held-trailers-timed src/engine/h2.c testH2_engine \
    'H2Send.HeldTrailersAreNotTimedByAShutWindow @ h2-held-trailers-timed' \
    '  s->write_pending = 0;
  s->write_left = 0;
  // A section' '  // A section'

plant h2-foreign-ping-ack src/engine/h2.c testH2_engine \
    'H2Drain.AShutdownIsTwoGoaways @ h2-foreign-ping-ack' \
    '        memcmp(cev->data, kDrainPing, sizeof kDrainPing) == 0) {' \
    '        cev->data != NULL) {'
plant h2-drain-no-final src/engine/h2.c testH2_engine \
    'H2Drain.AShutdownIsTwoGoaways @ h2-drain-no-final' \
    '    if (h->announced && cev->data_len == sizeof kDrainPing &&' \
    '    if (h->announced && cev->data_len == 0 &&'
plant h2-ping-past-drain src/engine/h2.c testH2_engine \
    'H2Drain.TheDeadlineBoundsTheWaitAndTheExchanges @ h2-ping-past-drain' \
    '  if (e->close_state == GHSRV_ENGINE_OPEN && h->announced &&' \
    '  if (e->close_state == GHSRV_ENGINE_OPEN && h->announced && !h->draining &&'
plant h2-drain-not-timed src/engine/h2.c testH2_engine \
    'H2Drain.TheDeadlineBoundsTheWaitAndTheExchanges @ h2-drain-not-timed' \
    '  if (h->draining && e->close_state != GHSRV_ENGINE_CLOSED) {' \
    '  if (h->peer_goaway && e->close_state != GHSRV_ENGINE_CLOSED) {'
plant h2-idle-abrupt src/engine/h2.c testH2_engine \
    'H2Drain.AnIdleConnectionEndsInTwoSteps @ h2-idle-abrupt' \
    '  } else if (due.kind == GHSRV_TIMEOUT_H2_IDLE) {
    begin_drain(h);' '  } else if (due.kind == GHSRV_TIMEOUT_H2_IDLE) {
    drain_final(h);'
plant h2-peer-goaway-cuts src/engine/h2.c testH2_engine \
    'H2End.AClientsGoawayLetsWhatIsOpenFinish @ h2-peer-goaway-cuts' \
    '    if (cev->error_code != GHTTP_H2_NO_ERROR) {' '    if (h->peer_goaway == 0) {'
plant h2-eof-incomplete-kept src/engine/h2.c testH2_engine \
    'H2End.AClosedClientIsServedWhatItSentWhole @ h2-eof-incomplete-kept' \
    '        if (!s->cancelled && !s->st.content_complete) {' '        if (0) {'
plant h2-eof-waits-for-window src/engine/h2.c testH2_engine \
    'H2End.AClosedClientIsServedWhatItSentWhole @ h2-eof-waits-for-window' \
    '  while (h->peer_eof && (s = first(h, H2_BY_SHUT)) != NULL) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
  while (h->peer_eof && any_connection_shut(h)) {
    s = first(h, H2_BY_NEED);
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
' \
    '  while (!h->peer_eof && (s = first(h, H2_BY_SHUT)) != NULL) {
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
  while (!h->peer_eof && any_connection_shut(h)) {
    s = first(h, H2_BY_NEED);
    (void)ghttp_h2_conn_reset_stream(h->codec, s->id, GHTTP_H2_CANCEL);
    stream_cancel(h, s, GHSRV_CANCEL_CONNECTION_LOST);
  }
'
plant h2-renegotiation-ignored src/engine/h2.c testH2_engine \
    'H2End.ARenegotiationEndsTheConnection @ h2-renegotiation-ignored' \
    '    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);' '    (void)h;'

plant h2-ping-flood src/engine/h2.c testH2_engine \
    'H2Abuse.APingFloodEndsTheConnection @ h2-ping-flood' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_ping_per_interval = UINT32_MAX;'
plant h2-priority-flood src/engine/h2.c testH2_engine \
    'H2Abuse.APriorityFloodEndsTheConnection @ h2-priority-flood' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_priority_per_interval = UINT32_MAX;'
plant h2-reset-flood src/engine/h2.c testH2_engine \
    'H2Abuse.AResetFloodEndsTheConnection @ h2-reset-flood' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_rst_per_interval = UINT32_MAX - 1;'
plant h2-settings-flood src/engine/h2.c testH2_engine \
    'H2Abuse.ASettingsFloodEndsTheConnection @ h2-settings-flood' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_settings_per_interval = UINT32_MAX;'
plant h2-stream-error-ends-connection src/engine/h2.c testH2_engine \
    'H2Abuse.AnEmptyFieldNameIsItsStreamsError @ h2-stream-error-ends-connection' \
    '  case GHTTP_H2_EVENT_STREAM_ERROR:
    on_stream_error(h, cev->stream_id, cev->error_code);' '  case GHTTP_H2_EVENT_STREAM_ERROR:
    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);
    on_stream_error(h, cev->stream_id, cev->error_code);'
plant h2-internal-buffering src/engine/h2.c testH2_engine \
    'H2Abuse.AClientThatReadsNothingHoldsNoMoreThanTheBound @ h2-internal-buffering' \
    '  if (queued >= bound) {
    return 0;
  }' '  if (queued >= SIZE_MAX) {
    return 0;
  }' \
    '  const size_t room = bound - queued;' \
    '  const size_t room = bound > queued ? bound - queued : 0;'
plant h2-stalled-streams-kept src/engine/h2.c testH2_engine \
    'H2Abuse.ShutWindowsHoldNoContent @ h2-stalled-streams-kept' \
    '  s->write_running = held;
  order_set(h, H2_BY_WRITE, s, held,' \
    '  s->write_running = held && s->id == 1;
  order_set(h, H2_BY_WRITE, s, s->write_running,'
plant h2-empty-data src/engine/h2.c testH2_engine \
    'H2Abuse.FramesThatCarryNothingEndTheConnection @ h2-empty-data' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_empty_data_frames = UINT32_MAX;'
plant h2-empty-continuation src/engine/h2.c testH2_engine \
    'H2Abuse.FramesThatCarryNothingEndTheConnection @ h2-empty-continuation' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_continuation_frames = UINT32_MAX;'
plant h2-hpack-bomb src/engine/h2.c testH2_engine \
    'H2Abuse.AnHpackBombIsNotExpanded @ h2-hpack-bomb' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_header_list_bytes = UINT32_MAX;
  cl->max_header_count = UINT32_MAX;'
plant h2-cookie-crumbs src/engine/h2.c testH2_engine \
    'H2Abuse.ManySmallFieldsAreRefused @ h2-cookie-crumbs' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_cookie_fields = UINT32_MAX;
  cl->max_header_count = UINT32_MAX;'
plant h2-field-count src/engine/h2.c testH2_engine \
    'H2Abuse.ManySmallFieldsAreRefused @ h2-field-count' \
    '  cl->manual_flow_control = 1;' '  cl->manual_flow_control = 1;
  cl->max_header_count = UINT32_MAX;'
plant h2-window-update-restarts-rate src/engine/h2.c testH2_engine \
    'H2Abuse.WindowUpdatesDoNotRenewAHeldStreamsTime @ h2-window-update-restarts-rate' \
    '  count_write_time(s, now);
  s->write_running = held;' \
    '  count_write_time(s, now);
  if (!held) {
    s->write_spent = 0;
  }
  s->write_running = held;'
plant h2-teardown-leak src/engine/h2.c testH2_engine \
    'H2Abuse.AConnectionTornDownInAnyStateLeaksNothing @ h2-teardown-leak' \
    '    release_held(h, h->streams[i]);
    gcu_allocator_free(e->allocator, h->streams[i]);' \
    '    gcu_allocator_free(e->allocator, h->streams[i]);'
plant h2-honest-client-ended src/engine/h2.c testH2_engine \
    'H2Abuse.AnHonestLongConnectionIsNotEnded @ h2-honest-client-ended' \
    '  ghttp_h2_conn_tick(h->codec, now);
}' '  (void)h;
  (void)now;
}'

plant h2-hsts-from-transport src/engine/h2.c testH2_engine \
    'H2Parity.AHeadIsAnsweredAsHttp1AnswersIt @ h2-hsts-from-transport' \
    '  GHTTP_Response * r = build_response(h, s->https, status, head->fields,' \
    '  GHTTP_Response * r = build_response(h, h->e->secure, status, head->fields,'
plant h2-oom-leak src/engine/h2.c testH2_engine \
    'H2Memory.EveryAllocationCanFail @ h2-oom-leak' \
    '    gcu_allocator_free(e->allocator, h);
    return GHSRV_ERR_OOM;
  }
  ghttp_h2_conn_tick' '    return GHSRV_ERR_OOM;
  }
  ghttp_h2_conn_tick'
plant role-h2-client-runs-server src/engine/engine.c testEngine \
    'EngineUnbuilt.EveryProtocolCallIsUnsupportedAndWritesNothing' \
    '    return role == GHSRV_ROLE_SERVER ? &ghsrv_h2_server_ops : NULL;' \
    '    (void)role;
    return &ghsrv_h2_server_ops;'
plant fuzz-h2-cancel-twice src/engine/h2.c fuzz-replay \
    'a cancel delivered twice' \
    '  if (s->cancelled) {
    return;
  }
  s->cancelled = 1;' '  s->cancelled = 1;'
plant fuzz-h2-handlers-past-bound src/engine/h2.c fuzz-replay \
    'more handlers than the bound' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {' \
    '  if (h->stream_count > SIZE_MAX / 2) {'
plant fuzz-h2-write-after-close src/engine/h2.c fuzz-replay \
    'a write after close' \
    '  // Nothing more is written, so no exchange can be finished.
  cancel_all(h);' ''
plant fuzz-h2-unread-bound src/engine/h2.c fuzz-replay \
    'limit exceeded: unread content past its bound' \
    '    if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {' \
    '    if (h->unread < SIZE_MAX) {'

plant h2-write-clock-before-data-left src/engine/h2.c testH2_engine \
    'H2Clocks.AnHonestSlowLinkIsNotResetForContentStillQueued @ h2-write-clock-before-data-left' \
    'open && h->out_total >= s->sent_end && blocked;' \
    'open && blocked;'

plant h2-write-stall-without-slack src/engine/h2.c testH2_engine \
    'H2Clocks.TheStallRunsFromWhenTheContentHasLeft @ h2-write-stall-without-slack' \
    'add_sat(t->write_stall_ms, t->write_rate_grace_ms);' \
    't->write_stall_ms;'

plant h2-short-frames-not-counted src/engine/h2.c testH2_engine \
    'H2Send.AWindowOpenedAnOctetAtATimeDrawsABoundedNumberOfFrames @ h2-short-frames-not-counted' \
    '    if (s->short_sent) {' \
    '    if (s->short_sent && len == 0) {'

plant h2-connection-floor-renewed src/engine/h2.c testH2_engine \
    'H2Clocks.AConnectionWindowReopenedDoesNotRenewTheFloor @ h2-connection-floor-renewed' \
    '      h->send_paused = 1;' \
    '      h->send_paused = 0;'

plant h2-held-100-timed src/engine/h2.c testH2_engine \
    'H2Clocks.AContinueNotYetSentStartsNoContentClock @ h2-held-100-timed' \
    '  if (s->continue_waiting && !s->st.content_received) {' \
    '  if (s->continue_waiting && s->st.content_received) {'

plant h2-queued-window-update-timed src/engine/h2.c testH2_engine \
    'H2Clocks.AWindowUpdateNotYetSentStartsNoContentClock @ h2-queued-window-update-timed' \
    '  return h->out_total >= s->body_gate && !window_shut(h, s);' \
    '  return !window_shut(h, s);'

plant h2-padding-partial-kept src/engine/h2.c testH2_engine \
    'H2Clocks.APaddingOnlyFrameLeavesNoFrameHalfCounted @ h2-padding-partial-kept' \
    '  // The frame is in, padding alone or not.
  s->partial = 0;
' \
    '  if (cev->data_len > 0) {
    s->partial = 0;
  }
'

plant h2-idle-not-restarted src/engine/h2.c testH2_engine \
    'H2Clocks.ARequestTheEngineAnswersRestartsTheIdleTime @ h2-idle-not-restarted' \
    '  h->idle_since = h->e->now_ms;
  GHSRV_ExchangeState state;' \
    '  GHSRV_ExchangeState state;'
plant h2-idle-kept-by-a-reset src/engine/h2.c testH2_engine \
    'H2Clocks.ARequestTheEngineResetsRestartsTheIdleTime @ h2-idle-after-a-reset' \
    '  h->idle_since = h->e->now_ms;
  GHSRV_ExchangeState state;' \
    '  GHSRV_ExchangeState state;' \
    '    status = answer(h, id, o.status, ended, https, counted);' \
    '    h->idle_since = h->e->now_ms;
    status = answer(h, id, o.status, ended, https, counted);'

plant h2-connect-without-port src/engine/h2.c testH2_engine \
    'H2Head.ARequestThatNamesNoPlaceIs400InBothVersions @ h2-connect-without-port' \
    '          head->authority, head->authority_len, connect) ||' \
    '          head->authority, head->authority_len, 0) ||'

plant h1-connect-without-port src/engine/h1.c testH2_engine \
    'H2Head.ARequestThatNamesNoPlaceIs400InBothVersions @ h1-connect-without-port' \
    '    if (!ghsrv_policy_authority(t, tn, 1)) {' \
    '    if (!ghsrv_policy_authority(t, tn, 0)) {'

plant h2-port-without-host src/engine/policy.c testH2_engine \
    'H2Head.ARequestThatNamesNoPlaceIs400InBothVersions @ h2-port-without-host' \
    '  if (len > 0 && a.host_len == 0) {' \
    '  if (len > 0 && a.host_len == 0 && connect) {'

plant h1-empty-host src/engine/h1.c testH2_engine \
    'H2Head.ARequestThatNamesNoPlaceIs400InBothVersions @ h1-empty-host' \
    '(host != NULL && !ghsrv_policy_authority(host, host_len, 0)) ||' \
    '(host == NULL && host_len != 0) ||'

plant h2-empty-host src/engine/h2.c testH2_engine \
    'H2Head.ARequestThatNamesNoPlaceIs400InBothVersions @ h2-empty-host' \
    ' head->authority_len == 0 ||' \
    ''

plant h2-connect-waits-for-content src/engine/h2.c testH2_engine \
    'H2Head.AConnectIsCompleteWithItsHead @ h2-connect-waits-for-content' \
    '  const int complete = ended || connect;' \
    '  const int complete = ended;'

plant h2-connect-data-delivered src/engine/h2.c testH2_engine \
    'H2Head.AConnectIsCompleteWithItsHead @ h2-connect-capped' \
    '  if (s->is_connect) {
    // Let go' \
    '  if (s->is_connect && s->unread > 0) {
    // Let go'

plant h2-connect-left-open src/engine/h2.c testH2_engine \
    'H2Head.AConnectIsCompleteWithItsHead @ h2-connect-left-open' \
    '  if ((!s->st.content_complete || s->is_connect) &&' \
    '  if (!s->st.content_complete &&'

plant h2-scheme-case src/engine/h2.c testH2_engine \
    'H2Head.ASchemeIsComparedIgnoringCase @ h2-scheme-case' \
    '    if ((*p | 0x20) != *lower) {' \
    '    if (*p != *lower) {'

plant h2-length-list src/engine/policy.c testH2_engine \
    'H2Parity.AContentLengthThatIsAListIsRefusedByBothVersions @ h2-length-list' \
    'memchr(fields[i].value, '"'"','"'"', fields[i].value_len)' \
    'memchr(fields[i].value, '"'"';'"'"', fields[i].value_len)'

plant h1-length-list src/engine/h1.c testH2_engine \
    'H2Parity.AContentLengthThatIsAListIsRefusedByBothVersions @ h1-length-list' \
    '      !ghsrv_policy_one_length(h->x.head.fields, h->x.head.field_count)) {' \
    '      h->x.head.field_count > SIZE_MAX / 2) {'

plant h2-expect-before-bound src/engine/h2.c testH2_engine \
    'H2Refusals.TheDispatchBoundIsJudgedBeforeTheExpectationAndTheLength @ h2-expect-before-bound' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {' \
    '  if (at_head != GHSRV_EXPECT_FAILED &&
      h->stream_count >= h->e->limits.h2_max_dispatched_streams) {'

plant h2-trailers-unbounded src/engine/h2.c testH2_engine \
    'H2Response.TrailersWaitForRoomAsHeadsDo @ h2-trailers-unbounded' \
    '(h->order[H2_BY_HELD].n > 0 || !output_has_room(h)))) {' \
    'h->peer_eof)) {'

plant h2-held-trailers-lost src/engine/h2.c testH2_engine \
    'H2Response.TrailersWaitForRoomAsHeadsDo @ h2-held-trailers-lost' \
    '    if (s->held_final == NULL && s->held_trailers == NULL) {' \
    '    if (s->held_final == NULL) {'

plant h2-finish-swallowed src/engine/h2.c testH2_engine \
    'H2End.AClientsCloseWithAnEventWaitingIsStillAClose @ h2-finish-swallowed' \
    '  const int first = !h->peer_eof;' \
    '  if (reported) {
    return GHSRV_OK;
  }
  const int first = !h->peer_eof;'

plant h1-finish-swallowed src/engine/h1.c testH2_engine \
    'H2Parity.AClientsCloseWithAnEventWaitingIsStillAClose @ h1-finish-swallowed' \
    '        e->close_state != GHSRV_ENGINE_ABORTED) {
      h->peer_eof = 1;
' \
    '        e->close_state != GHSRV_ENGINE_ABORTED) {
'

plant h2-cancel-keeps-end src/engine/h2.c testH2_engine \
  'H2Refusals.ACancelTakesTheWaitingEndWithIt @ h2-end-after-cancel' \
    '  s->end_pending = 0;
  s->cancel_pending = 1;' \
    '  s->cancel_pending = 1;'

plant h2-dropped-content-counted src/engine/h2.c testH2_engine \
  'H2Content.AnUploadLeftUnreadReturnsTheRoomItHeld @ h2-dropped-content-still-counted' \
    '  forget_content(h, s);
  release_held(h, s);
  for (int o' \
    '  release_held(h, s);
  for (int o'

plant h2-part-ends-content src/engine/h2.c testH2_engine \
  'H2Send.ContentTakenInPartIsNotEnded @ h2-part-ended' \
    's->id, data, take, end && take == len, &taken);' \
    's->id, data, take, end, &taken);'

plant h2-part-ends-exchange src/engine/h2.c testH2_engine \
  'H2Send.ContentTakenInPartIsNotEnded @ h2-part-done' \
    '  if (end && taken == len) {
    if (s->tunnel) {' \
    '  if (end) {
    if (s->tunnel) {'

plant h2-write-bytes-kept src/engine/h2.c testH2_engine \
  'H2Clocks.AFastFirstWindowDoesNotPayForATrickle @ h2-write-bytes-kept' \
    '    s->write_grace = 0;
    s->write_bytes = 0;' \
    '    s->write_grace = 0;'

plant h2-write-window-never-rolls src/engine/h2.c testH2_engine \
  'H2Clocks.ADownloadThroughASmallWindowGoesOn @ h2-honest-download-reset' \
    's->write_bytes * 1000u >= floor) {' \
    's->write_bytes * 1000u >= floor && 0) {'

plant h2-body-bytes-kept src/engine/h2.c testH2_engine \
  'H2Clocks.AFastUploadThenATrickleIsReset @ h2-body-bytes-kept' \
    '    s->body_win_start += t->body_rate_window_ms;
    s->body_win_bytes = 0;' \
    '    s->body_win_start += t->body_rate_window_ms;'

plant h2-connection-bytes-kept src/engine/h2.c testH2_engine \
  'H2Clocks.ATransportUnderTheFloorEndsTheConnection @ h2-connection-bytes-kept' \
    '    h->send_window_start += t->write_rate_window_ms;
    h->send_window_bytes = 0;' \
    '    h->send_window_start += t->write_rate_window_ms;'

plant h2-early-content-untimed src/engine/h2.c testH2_engine \
  'H2Clocks.ContentSentBeforeThe100IsStillTimed @ h2-early-content-untimed' \
    '!s->st.continue_sent && !s->st.content_received &&
      !s->responded) {' \
    '!s->st.continue_sent &&
      !s->responded) {'

plant h2-sliver-at-the-bound src/engine/h2.c testH2_engine \
  'H2Send.NoSliverAtTheOutputBound @ h2-sliver' \
    'return min_size(take, room > H2_MIN_DATA ? room : H2_MIN_DATA);' \
    'return min_size(take, room);'

plant h2-stream-error-ignored src/engine/h2.c testH2_engine \
  'H2Content.AStreamErrorAfterDispatchCancelsTheExchange @ h2-stream-error-ignored' \
    '    stream_cancel(h, s, cause == GHSRV_REFUSE_TRAILERS
            ? GHSRV_CANCEL_REFUSED
            : GHSRV_CANCEL_CODEC_ERROR);' \
    '    (void)s;'

plant h2-unfinished-refusal-uncounted src/engine/h2.c testH2_engine \
  'H2Abuse.RefusalsOfEveryShapeAreCounted_CVE_2025_8671 @ h2-unfinished-refusal-uncounted' \
    '(void)reset_unserved(h, id, GHTTP_H2_NO_ERROR, counted);' \
    '(void)reset_unserved(h, id, GHTTP_H2_NO_ERROR, 0);'

plant h2-unsent-refusal-uncounted src/engine/h2.c testH2_engine \
  'H2Abuse.RefusalsOfEveryShapeAreCounted_CVE_2025_8671 @ h2-unsent-refusal-uncounted' \
    '    (void)reset_unserved(h, id, GHTTP_H2_INTERNAL_ERROR, counted);
  } else if (!ended && ghttp_h2_conn_stream_is_active(h->codec, id)) {' \
    '    (void)reset_unserved(h, id, GHTTP_H2_INTERNAL_ERROR, 0);
  } else if (!ended && ghttp_h2_conn_stream_is_active(h->codec, id)) {'

plant h2-part-counted-twice src/engine/h2.c testH2_engine \
  'H2Clocks.AFrameInPartsCountsItsContentOnce @ h2-part-counted-twice' \
    'note_body(h, s, got - s->partial);' \
    'note_body(h, s, got);'

plant h2-whole-frame-counted-again src/engine/h2.c testH2_engine \
  'H2Clocks.AFrameInPartsCountsItsContentOnce @ h2-part-counted-twice' \
    'note_body(h, s, len > counted ? len - counted : 0);' \
    'note_body(h, s, len + 0 * counted);'

plant h2-empty-trailers-reported src/engine/h2.c testH2_engine \
  'H2Content.AnEmptyTrailerSectionIsNotReported @ h2-empty-trailers-reported' \
    '  if (n > 0) {
    ev->type = GHSRV_ENGINE_EVENT_TRAILERS;' \
    '  if (1) {
    ev->type = GHSRV_ENGINE_EVENT_TRAILERS;'

plant h2-cap-off-by-one src/engine/h2.c testH2_engine \
  'H2Content.ContentAtTheDeclaredCapIsTaken @ h2-cap-off-by-one' \
    'declared > h->e->limits.body_max_bytes)) {' \
    'declared >= h->e->limits.body_max_bytes)) {'

plant h2-hsts-on-421 src/engine/policy.c testH2_engine \
  'H2Head.A421CarriesNoStrictTransportSecurity @ h2-hsts-on-421' \
    'return status >= 200 && status != 421 && https;' \
    'return status >= 200 && https;'

plant h2-hsts-twice src/engine/policy.c testH2_engine \
  'H2Response.TheApplicationsStrictTransportSecurityIsTheOnlyOne @ h2-hsts-twice' \
    'if (!sts || sent) {' \
    'if (!sts) {'

plant h2-drain-only-while-open src/engine/h2.c testH2_engine \
  'H2Drain.TheDeadlineBoundsTheStagedClose @ h2-drain-only-while-open' \
    'if (h->draining && e->close_state != GHSRV_ENGINE_CLOSED) {' \
    'if (h->draining && e->close_state == GHSRV_ENGINE_OPEN) {'

plant h2-close-before-timers src/engine/h2.c testH2_engine \
  'H2Clocks.ATimerThatHasPassedActsBeforeTheClose @ h2-late-close' \
    '      (run_timers(h, now_ms) && pop_event(h, ev));' \
    '      0;'

plant h2-bytes-before-timers src/engine/h2.c testH2_engine \
  'H2Clocks.ATimerThatHasPassedActsBeforeTheBytes @ h2-late-preface' \
    '  // A timer that has passed acts before the bytes are read.
  if (run_timers(h, now_ms) && pop_event(h, ev)) {
    return GHSRV_OK;
  }
' \
    ''

plant h2-linger-kept-after-close src/engine/h2.c testH2_engine \
  'H2End.AClientsCloseEndsTheLinger @ h2-linger-kept' \
    '  } else if (e->close_state == GHSRV_ENGINE_WRITE_DONE) {
    close_now(h, GHSRV_ENGINE_CLOSED);
  }
  retime_sending(h);
  if (!reported) {' \
    '  }
  retime_sending(h);
  if (!reported) {'

plant h2-cut-output-kept src/engine/h2.c testH2_engine \
  'H2End.ACutConnectionDropsItsOutput @ h2-cut-output-kept' \
    '  if (how == GHSRV_ENGINE_ABORTED) {
    ghttp_h2_conn_output_consume(h->codec, output_waiting(h));
  }
' \
    ''

plant h2-write-deadline-no-window src/engine/h2.c testH2_engine \
  'H2Clocks.EachWriteClockIsAnnouncedAtItsOwnEnd @ h2-write-deadline' \
    '      min_u64(write_stall_allowed(h) - s->write_stall,
          s->write_grace + h->e->timeouts.write_rate_window_ms -
              s->write_spent);' \
    '      (write_stall_allowed(h) - s->write_stall);'

plant h2-write-deadline-no-stall src/engine/h2.c testH2_engine \
  'H2Clocks.EachWriteClockIsAnnouncedAtItsOwnEnd @ h2-write-deadline' \
    '      min_u64(write_stall_allowed(h) - s->write_stall,
          s->write_grace + h->e->timeouts.write_rate_window_ms -
              s->write_spent);' \
    '      (s->write_grace + h->e->timeouts.write_rate_window_ms - s->write_spent);'

plant h2-write-grace-every-window src/engine/h2.c testH2_engine \
  'H2Clocks.TheWriteGraceIsGivenOnce @ h2-write-grace-renewed' \
    '    s->write_grace = 0;
    s->write_bytes = 0;' \
    '    s->write_bytes = 0;'

plant h2-write-grace-every-shut src/engine/h2.c testH2_engine \
  'H2Clocks.TheWriteGraceIsGivenOnce @ h2-write-grace-on-reshut' \
    '  if (held && !s->write_begun) {' \
    '  if (held && !s->write_running) {'

plant h2-open-window-timed src/engine/h2.c testH2_engine \
  'H2Clocks.AWindowWithRoomForAFrameIsNotShut @ h2-open-window-timed' \
    'send < (int64_t)least_worth(h, s->write_left);' \
    'send <= (int64_t)least_worth(h, s->write_left);'

plant h2-own-window-blamed src/engine/h2.c testH2_engine \
  'H2Clocks.AStreamShutByItsOwnWindowDoesNotBlameTheConnection @ h2-own-window-blamed-on-connection' \
    'order_set(h, H2_BY_NEED, s, writing && !blocked,' \
    'order_set(h, H2_BY_NEED, s, writing,'

plant h2-idle-with-output src/engine/h2.c testH2_engine \
  'H2Clocks.AConnectionWithOutputWaitingIsNotIdle @ h2-idle-with-output' \
    'if (h->idle && output_waiting(h) == 0 && !h->announced && !h->final_sent) {' \
    'if (h->idle && !h->announced && !h->final_sent) {'

plant h2-third-goaway src/engine/h2.c testH2_engine \
  'H2Drain.ADrainIsTwoGoawaysAndNoThird @ h2-third-goaway' \
    '  if (h->final_sent) {
    staged_close(h);' \
    '  if (0) {
    staged_close(h);'

plant h2-closed-client-awaited src/engine/h2.c testH2_engine \
  'H2End.AClosedClientsConnectionWindowIsNotWaitedFor @ h2-closed-client-awaited' \
    '  while (h->peer_eof && any_connection_shut(h)) {' \
    '  while (h->peer_eof && 0) {'

plant h2-ack-awaited-after-close src/engine/h2.c testH2_engine \
  'H2End.AClosedClientIsNotWaitedOnForItsAcknowledgement @ h2-ack-awaited-after-close' \
    'if (!h->peer_eof && !h->settings_acked) {' \
    'if (!h->settings_acked) {'

plant h2-ping-past-the-deadline src/engine/h2.c testH2_engine \
  'H2Drain.ASoonerDeadlineStopsTheWaitForThePing @ h2-ping-past-deadline' \
    '  h->ping_deadline = min_u64(h->ping_deadline, h->drain_deadline);
' \
    ''

plant h2-timeouts-uncounted src/engine/h2.c testH2_engine \
  'H2Abuse.TimedOutStreamsAreCounted_CVE_2025_8671 @ h2-timeouts-uncounted' \
    '(void)ghttp_h2_conn_refuse_stream(h->codec, s->id, o->code);' \
    '(void)ghttp_h2_conn_reset_stream(h->codec, s->id, o->code);'

plant h2-codec-stream-bound src/engine/h2.c testH2_engine \
  'H2Refusals.MoreStreamsThanTheCodecsDefaultAreTaken @ h2-codec-stream-bound' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams;
' \
    ''

plant h2-codec-body-cap src/engine/h2.c testH2_engine \
  'H2Content.ContentPastTheCodecsDefaultCapIsTaken @ h2-codec-body-cap' \
    '  cl->max_body_bytes = UINT64_MAX;
' \
    ''

plant h2-no-control-room src/engine/h2.c testH2_engine \
  'H2Send.ControlFramesHaveRoomPastAWideOutputBound @ h2-no-slack' \
    '      : output + H2_OUTPUT_SLACK;' \
    '      : output;'

plant h2-connect-scheme-checked src/engine/h2.c testH2_engine \
  'H2Head.AConnectOverTlsIsDispatched @ h2-connect-scheme-checked' \
    'if (cause == 0 && h->e->head_check == NULL && !connect &&' \
    'if (cause == 0 && h->e->head_check == NULL &&'

plant h2-held-past-the-bound src/engine/h2.c testH2_engine \
  'H2Response.HeldHeadsGoOneAtATimeUnderTheBound @ h2-held-past-bound' \
    'while (h->e->close_state == GHSRV_ENGINE_OPEN && output_has_room(h) &&' \
    'while (h->e->close_state == GHSRV_ENGINE_OPEN &&'

plant h2-interim-replaced src/engine/h2.c testH2_engine \
  'H2Response.ALaterInterimDoesNotReplaceTheWaitingOne @ h2-interim-replaced' \
    'if (s->held_interim != NULL && head->status != 100) {
    return GHSRV_OK;
  }
' \
    ''

plant h2-interim-dated src/engine/h2.c testH2_engine \
  'H2Response.AnInterimAndA205AreHeldToTheirRules @ h2-interim-date' \
    'if (ok && status >= 200) {' \
    'if (ok) {'

plant h2-interim-declares-length src/engine/h2.c testH2_engine \
  'H2Response.AnInterimAndA205AreHeldToTheirRules @ h2-interim-length' \
    'if (status == 100 || head->declares_length) {' \
    'if (status == 100) {'

plant h2-205-length src/engine/h2.c testH2_engine \
  'H2Response.AnInterimAndA205AreHeldToTheirRules @ h2-205-length' \
    '(status == 204 || (status == 205 && head->content_length > 0))) {' \
    '(status == 204)) {'

plant h2-205-content src/engine/h2.c testH2_engine \
  'H2Response.AnInterimAndA205AreHeldToTheirRules @ h2-205-content' \
    's->no_data = rule == GHSRV_CONTENT_NONE || status == 205;' \
    's->no_data = rule == GHSRV_CONTENT_NONE;'

plant h2-answered-expectation-untimed src/engine/h2.c testH2_engine \
  'H2Clocks.ContentIsTimedOnceAResponseStandsInForThe100 @ h2-answered-expectation-untimed' \
    '!s->st.content_received &&
      !s->responded) {' \
    '!s->st.content_received) {'

plant h2-held-head-end-lost src/engine/h2.c testH2_engine \
  'H2Response.AHeldHeadTakesAnEmptyTrailerSection @ h2-held-head-end-lost' \
    '  if (s->held_final != NULL ||
      (trailers != NULL' \
    '  if ((0 && s->held_final != NULL) ||
      (trailers != NULL'

plant h2-credit-back-at-the-cap src/engine/h2.c testH2_engine \
  'H2Content.TheConnectionsCreditStopsAtTheCap @ h2-credit-back-at-the-cap' \
    'h->unread >= h->e->limits.h2_max_connection_buffered_bytes) {' \
    'h->unread > h->e->limits.h2_max_connection_buffered_bytes) {'

plant h2-credit-at-the-cap src/engine/h2.c testH2_engine \
  'H2Content.TheConnectionsCreditStopsAtTheCap @ h2-credit-at-the-cap' \
    'if (h->unread < h->e->limits.h2_max_connection_buffered_bytes) {' \
    'if (h->unread <= h->e->limits.h2_max_connection_buffered_bytes) {'

plant h2-unknown-flood src/engine/h2.c testH2_engine \
  'H2Abuse.AFloodOfUnknownFramesEndsTheConnection @ h2-unknown-flood' \
    '  cl->max_body_bytes = UINT64_MAX;
' \
    '  cl->max_body_bytes = UINT64_MAX;
  cl->max_extension_per_interval = UINT32_MAX;
'

plant h2-closed-stream-flood src/engine/h2.c testH2_engine \
  'H2Abuse.AFloodOfFramesForClosedStreamsEndsTheConnection_CVE_2025_8671 @ h2-closed-window-update-flood' \
    '  cl->max_body_bytes = UINT64_MAX;
' \
    '  cl->max_body_bytes = UINT64_MAX;
  cl->max_ignored_window_updates_per_interval = UINT32_MAX;
'

plant h2-counts-never-renewed src/engine/h2.c testH2_engine \
  'H2Abuse.WhatEachIntervalAllowsIsAllowedAgain @ h2-honest-rate-ended' \
    '  ghttp_h2_conn_tick(h->codec, now);
' \
    '  (void)h;
  (void)now;
'

plant h2-bomb-time-renewed src/engine/h2.c testH2_engine \
  'H2Abuse.ManyFieldsAndAHeldWindowTogetherCostABoundedTime_CVE_2026_49975 @ h2-bomb-streams-kept' \
    '    s->write_stall = 0;
  }
  s->write_pending' \
    '    s->write_stall = 0;
    s->write_spent = 0;
  }
  s->write_pending'

plant h2-trailer-fields-lost src/engine/h2.c testH2_engine \
  'H2Parity.ARequestIsReportedAsHttp1ReportsIt @ h2-trailers-told' \
    '    ev->fields = h->fields;
    ev->field_count = n;
' \
    '    ev->fields = h->fields;
    ev->field_count = 0;
'

plant fuzz-h2-cancel-untold src/engine/h2.c fuzz-replay \
  'an exchange with neither an end nor a cancel' \
    '  s->cancel_pending = 1;
  restate(h, s);
}' \
    '  restate(h, s);
}'

plant h2-renegotiation-after-the-end src/engine/h2.c testH2_engine \
    'H2End.ARenegotiationAfterTheEndWritesNothing @ h2-renegotiation-after-the-end' \
    '  if (engine->close_state == GHSRV_ENGINE_OPEN) {
    ghsrv_engine_note_end(engine, GHSRV_CONNECTION_RENEGOTIATION);
    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);' \
    '  if (engine != NULL) {
    ghsrv_engine_note_end(engine, GHSRV_CONNECTION_RENEGOTIATION);
    end_connection(h, GHTTP_H2_PROTOCOL_ERROR);'

plant h2-held-write-failure-unnoticed src/engine/h2.c testH2_engine \
    'H2End.AFailureWhileAHeldHeadIsWrittenEndsTheConnectionAtOnce @ h2-held-write-failure-unnoticed' \
    '    flush_held(h);
    if (codec_failed(h)) {
      codec_ended(h);
    }
' \
    '    flush_held(h);
'

# The HTTP/1.1 WebSocket carrier and the session around it.

plant ws-postframe-parsed src/session/session_ws.c testWs_session \
  'WsSession.OctetsAfterTheRequestAreTheWebSocketsAndNeverTheParsers @ postframe-parsed' \
    '  s->ws_upgraded = ghsrv_h1_is_upgraded(s->engine);' \
    '  s->ws_upgraded = 0;'

plant ws-ws-before-101 src/session/session.c testWs_session \
  'WsSession.OctetsAfterTheRequestAreTheWebSocketsAndNeverTheParsers @ ws-before-101' \
    '  const uint8_t * out = ghsrv_engine_output(s->engine, &n);
  if (n == 0) {
    // The switch is written before' \
    '  const uint8_t * out = ghsrv_sessws_output(s, &n);
  if (n == 0) {
    out = ghsrv_engine_output(s->engine, &n);
  }
  if (0) {
    // The switch is written before' \
    '  if (engine_len == 0 && ws_len > 0) {' \
    '  if (ws_len > 0) {'

plant ws-101-before-100 src/engine/h1.c testWs_session \
  'WsSession.The100IsWrittenBeforeThe101WithAndWithoutContent @ 101-before-100' \
    '    if (ghsrv_message_expects_continue(&info) && !h->x.st.continue_sent) {
      ok = out_str(h, "HTTP/1.1 100 Continue\r\n\r\n");
    }
    ok = ok && put_status_line(h, 101) && put_fields(h, fields, count) &&
        out_str(h, "\r\n");' \
    '    ok = ok && put_status_line(h, 101) && put_fields(h, fields, count) &&
        out_str(h, "\r\n");
    if (ghsrv_message_expects_continue(&info) && !h->x.st.continue_sent) {
      ok = ok && out_str(h, "HTTP/1.1 100 Continue\r\n\r\n");
    }'

plant ws-100-omitted src/engine/h1.c testWs_session \
  'WsSession.The100IsWrittenBeforeThe101WithAndWithoutContent @ 100-omitted' \
    '    if (ghsrv_message_expects_continue(&info) && !h->x.st.continue_sent) {
      ok = out_str(h, "HTTP/1.1 100' \
    '    if (0) {
      ok = out_str(h, "HTTP/1.1 100'

plant ws-body-unread src/session/session_ws.c testWs_session \
  'WsSession.TheRequestContentIsReadAndDiscardedBeforeTheSwitch @ body-unread' \
    '(!wc->h2 && !r->content_end)) {' \
    '(!wc->h2 && 0)) {'

plant ws-body-count-chunked src/session/session_ws.c testWs_session \
  'WsSession.ContentOverTheCapIs413AndTheConnectionCloses @ body-count-chunked' \
    'wc->body_seen > s->engine->limits.ws_max_upgrade_body_bytes) {' \
    'wc->body_seen > SIZE_MAX) {'

plant ws-upgrade-body-413-kept src/engine/h1.c testWs_session \
  'WsSession.ContentOverTheCapIs413AndTheConnectionCloses @ body-413-kept' \
    '              : "Connection: close\r\n\r\n");' \
    '              : "\r\n");'

plant ws-peer-fin-ignored src/session/session_ws.c testWs_session \
  'WsSession.APeerThatClosesTcpFirstEndsTheWebSocketWith1006 @ peer-eof-ignored' \
    '!wc->input_end_sent && ghsrv_ws_wants_read(ws)) {' \
    '0 && ghsrv_ws_wants_read(ws)) {'

plant ws-reset-not-fin src/session/session_ws.c testWs_session \
  'WsSession.TheCloseHandshakeEndsWithTheServersFinFirst @ reset-not-fin' \
    '      phase == GHSRV_WS_ABORTED && !s->input_ended, s->input_ended);' \
    '      phase == GHSRV_WS_DONE || (phase == GHSRV_WS_ABORTED && !s->input_ended),
      s->input_ended);'

plant ws-close-not-awaited src/session/session_ws.c testWs_session \
  'WsSession.TheCloseHandshakeEndsWithTheServersFinFirst @ waits-for-peer-close' \
    '      phase == GHSRV_WS_ABORTED && !s->input_ended, s->input_ended);' \
    '      phase == GHSRV_WS_ABORTED && !s->input_ended, 1);'

plant ws-close-no-letgo src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.TheTunnelEndsWithEndStreamAndTheConnectionIsNeverClosed @ close-no-letgo' \
    '    if (let_go && !wc->carrier_reset) {
      ghsrv_sess_let_go(s, r);
    }' \
    '    (void)let_go;'

plant ws-release-no-close src/session/session_ws.c testWs_session \
  'WsSession.ReleasingTheHandleWithoutClosingIs1011 @ release-no-close' \
    '  if (ghsrv_ws_phase(wc->ws) == GHSRV_WS_OPEN) {
    if (!wc->h2) {' \
    '  if (0) {
    if (!wc->h2) {'

plant ws-drain-no-1001-session src/session/session.c testWs_session \
  'WsSession.AStopSendsClose1001ToAnOpenWebSocket @ drain-session-1001' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
  if (s->ws_upgraded) {' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
  if (0) {'

plant ws-accept-after-drain src/session/session_ws.c testWs_session \
  'WsSession.AnAcceptAfterAStopIs503 @ accept-after-drain' \
    '  if (s->shutting) {
    refuse_plain(wc, 503);
    return GHSRV_OK;' \
    '  if (0) {
    refuse_plain(wc, 503);
    return GHSRV_OK;'

plant ws-upgrade-pressed src/session/session_ws.c testWs_session \
  'WsSession.AnUpgradeThatTheBudgetPressedBeforeThe101IsRefused503 @ upgrade-pressed' \
    '      (s->config.pressed != NULL &&
          s->config.pressed(s->config.pressed_user))) {' \
    '      0) {'

plant ws-session-deflate-pressed src/session/session_ws.c testWs_session \
  'WsSession.ABudgetPressedAtTheAcceptOffersNoDeflate @ deflate-pressed-accept' \
    '  ho.pressed = s->config.pressed != NULL &&
      s->config.pressed(s->config.pressed_user);' \
    '  ho.pressed = 0;'

plant ws-http-timers-run src/engine/h1.c testWs_session \
  'WsSession.MessagesGoBothWaysAndTheHttpTimersDoNotRunOnAnOpenWebSocket @ http-timers-run' \
    '    h->rd = H1_READ_STOPPED;
    h->body_on = 0;
    h->upgraded = 1;' \
    '    h->rd = H1_READ_IDLE;
    h->idle_start = now_ms;
    h->body_on = 0;
    h->upgraded = 1;'

plant ws-upgrade-http10-session src/message/ws_message.c testWs_session \
  'WsSession.AnUpgradeInHttp10IsAnOrdinaryRequest_Rfc9110_7_8 @ http10-hooked' \
    '  if (kind != GHSRV_ENGINE_HTTP1 || version_minor < 1) {' \
    '  (void)version_minor;
  if (kind != GHSRV_ENGINE_HTTP1) {'

plant ws-a8-fin-dropped src/session/session_ws.c testWs_session \
  'WsSession.ACloseAndTheFinTogetherInTheBufferAreNotDropped @ a8-fin-dropped' \
    'if (!s->early_window && s->ws_upgraded && s->input_ended &&
        s->in_len == 0 &&
        !wc->input_end_sent && ghsrv_ws_wants_read(ws)) {' \
    'if (s->ws_upgraded && s->input_ended && !wc->input_end_sent) {'

plant ws-answer-incomplete src/engine/h1.c testWs_session \
  'WsSession.TheEngineWritesNoSwitchForARequestThatIsNotComplete @ answer-incomplete' \
    'if (status != 101 || !h->x.st.content_complete || h->x.version_minor < 1 ||' \
    'if (status != 101 || h->x.version_minor < 1 ||'

# The same carrier over real sockets.

plant ws-socket-echo-lost src/session/session_ws.c testWs_server \
  'WsServer.AnEchoOverHttp11EndsWithTheServersFinAfterBothCloses @ ws-socket-echo' \
    '  s->ws_upgraded = ghsrv_h1_is_upgraded(s->engine);' \
    '  s->ws_upgraded = 0;'

plant ws-socket-reset-not-fin src/session/session_ws.c testWs_server \
  'WsServer.AnEchoOverHttp11EndsWithTheServersFinAfterBothCloses @ ws-socket-fin' \
    '      phase == GHSRV_WS_ABORTED && !s->input_ended, s->input_ended);' \
    '      phase == GHSRV_WS_DONE || (phase == GHSRV_WS_ABORTED && !s->input_ended),
      s->input_ended);'

plant ws-socket-tcp-closed src/session/session_ws.c testWs_server \
  'WsServer.AClientThatClosesTcpFirstIsA1006AndTheServerCloses @ ws-socket-tcp-closed' \
    '!wc->input_end_sent && ghsrv_ws_wants_read(ws)) {' \
    '0 && ghsrv_ws_wants_read(ws)) {'

plant ws-drain-no-1001-socket src/session/session.c testWs_server \
  'WsServer.AStopTellsAnOpenWebSocket1001AndTheCloseEndsItBeforeTheDeadline @ drain-socket-1001' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
  if (s->ws_upgraded) {' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
  if (0) {'

plant ws-socket-tls-reset src/session/session_ws.c testWs_server \
  'WsServer.AnEchoOverTlsEndsWithACloseNotify @ ws-tls-clean-close' \
    '      phase == GHSRV_WS_ABORTED && !s->input_ended, s->input_ended);' \
    '      phase == GHSRV_WS_DONE || (phase == GHSRV_WS_ABORTED && !s->input_ended),
      s->input_ended);'

plant ws-socket-misdirected src/driver/driver.c testWs_server \
  'WsServer.AReloadChangesWhatANewUpgradeIsAnsweredAndNotAnOpenOne @ ws-421' \
    '  if (!ghsrv_authority_served(
          &origin,' \
    '  if (0 && !ghsrv_authority_served(
          &origin,'

# The HTTP/2 carrier (RFC 8441) on a session.

plant ws-setting-no-handler src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.TheSettingIsSentOnlyWhereAHandlerIsRegistered @ setting-no-handler' \
    'cl->enable_connect_protocol = e->ws_enabled != 0;' \
    'cl->enable_connect_protocol = 1;'

plant ws-protocol-501 src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.AProtocolOtherThanWebsocketIs501AndNeverReachesAHandler @ protocol-501' \
    '    if (!h->e->ws_enabled ||
        !bytes_are(head->protocol, head->protocol_len, "websocket")) {' \
    '    if (!h->e->ws_enabled) {'

plant ws-tunnel-ends-with-head src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.AnAcceptedTunnelIsA200WithNoEndAndMessagesGoBothWays @ tunnel-200' \
    'h->codec, s->id, r, !accept));' \
    'h->codec, s->id, r, 1));'

plant ws-credit-before-consume src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.OctetsBeforeThe200AreHeldAndTheirCreditComesBackAsTheyAreUsed @ credit-before-consume' \
    '  wc->in_len += ev->len;
  mark_dirty(wc);' \
    '  wc->in_len += ev->len;
  (void)ghsrv_engine_consume(
      s->engine, ghsrv_sess_now(s), ev->exchange, ev->len);
  mark_dirty(wc);'

plant ws-credit-never-returned src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.OctetsBeforeThe200AreHeldAndTheirCreditComesBackAsTheyAreUsed @ credit-never-returned' \
    '        (void)ghsrv_engine_consume(s->engine, t, wc->exchange, used);' \
    ''

plant ws-tunnel-end-stream-unsent src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.TheTunnelEndsWithEndStreamAndTheConnectionIsNeverClosed @ tunnel-end-stream' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);' \
    '    (void)took;'

plant ws-tunnel-connection-ended src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.TheTunnelEndsWithEndStreamAndTheConnectionIsNeverClosed @ tunnel-tcp-closed' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);
    (void)ghsrv_engine_shutdown(s->engine, t, t + 60000);'

plant ws-end-wait-reset-missing src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.ThePeersEndIsWaitedForAndThenTheStreamIsResetCancel @ end-wait-reset' \
    '      (void)ghttp_h2_conn_reset_stream(h->codec, w->id, GHTTP_H2_CANCEL);
      stream_drop(h, w);' \
    '      stream_drop(h, w);'

plant ws-end-wait-short src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.ThePeersEndIsWaitedForAndThenTheStreamIsResetCancel @ end-wait-short' \
    's->ws_deadline = add_sat(h->e->now_ms, h->e->timeouts.ws_close_ms);' \
    's->ws_deadline = add_sat(h->e->now_ms, 1);'

plant ws-tunnel-slot-freed src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.ATunnelHoldsItsSlotUntilItsEndIsWaitedFor @ tunnel-slot-freed' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {
    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);' \
    '  size_t waiting_ = 0;
  for (size_t i_ = 0; i_ < h->stream_count; i_++) {
    waiting_ += h->streams[i_]->ws_wait;
  }
  if (h->stream_count - waiting_ >= h->e->limits.h2_max_dispatched_streams) {
    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams + 8;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams + 8;'

plant ws-tunnel-body-clock src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.NoBodyClockRunsOnATunnelAndNoBodyCapApplies @ tunnel-body-clock' \
    '      s->st.content_complete || s->is_ws) {' \
    '      s->st.content_complete) {'

plant ws-tunnel-body-cap src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.NoBodyClockRunsOnATunnelAndNoBodyCapApplies @ tunnel-body-cap' \
    'if (!s->is_ws && s->received > h->e->limits.body_max_bytes) {' \
    'if (s->received > h->e->limits.body_max_bytes) {'

plant ws-a8-h2-end-dropped src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.AFinWithTheCloseInTheBufferIsNotAOneThousandSix @ a8-h2' \
    '    if (!s->early_window && wc->peer_ended && wc->in_len == 0 &&
        !wc->input_end_sent &&
        ghsrv_ws_wants_read(ws)) {
      wc->input_end_sent = 1;' \
    '    if (wc->peer_ended && !wc->input_end_sent) {
      wc->input_end_sent = 1;'

plant ws-h2-peer-end-ignored src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.AClientThatEndsItsHalfFirstIsA1006AndTheStreamIsReset @ h2-peer-end-ignored' \
    'if (!s->early_window && wc->peer_ended && wc->in_len == 0 &&' \
    'if (0 && wc->in_len == 0 &&'

plant ws-goaway-no-1001 src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.AGoawayFromTheClientClosesTheTunnelsWith1001 @ goaway-1001' \
    'if (s->wtun_n == 0 || s->wgoaway || !ghsrv_h2_peer_goaway(s->engine)) {' \
    'if (1) {'

# The GOAWAY of a stop is written ahead of the tunnels' Closes.
plant ws-drain-goaway-first src/session/session.c testWs_session_h2 \
  'WsSessionH2.AStopTellsEveryOpenTunnel1001 @ drain-close-first' \
    '  (void)ghsrv_sessws_pump(s);
  (void)write_all(s);
  leave(s);
  GHSRV_Result r' \
    '  leave(s);
  GHSRV_Result r'

plant ws-drain-no-1001-h2 src/session/session.c testWs_session_h2 \
  'WsSessionH2.AStopTellsEveryOpenTunnel1001 @ drain-h2-1001' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
' \
    ''

plant ws-h2-upgrade-pressed src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.AnUpgradeThatTheBudgetPressedBeforeThe200IsRefused503 @ h2-upgrade-pressed' \
    '      (s->config.pressed != NULL &&
          s->config.pressed(s->config.pressed_user))) {' \
    '      0) {'

plant ws-visits-per-frame src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.OneTunnelsFramesAreNotAVisitToTheOthers @ visits-per-frame' \
    '  wc->in_len += ev->len;
  mark_dirty(wc);' \
    '  wc->in_len += ev->len;
  for (size_t i = 0; i < s->wtun_n; i++) {
    mark_dirty(s->wtun[i]);
  }'




# The carriers and the server over real sockets.

plant ws-sock-h2-setting-withheld src/engine/h2.c testWs_server_h2 \
  'WsH2.ATunnelEchoes @ h2-sock-setting-present' \
    'cl->enable_connect_protocol = e->ws_enabled != 0;' \
    'cl->enable_connect_protocol = 0;'

plant ws-sock-h2-setting-no-handler src/engine/h2.c testWs_server_h2 \
  'WsH2.TheSettingIsAdvertisedOnlyWhereAHandlerIsRegistered @ h2-sock-setting-absent' \
    'cl->enable_connect_protocol = e->ws_enabled != 0;' \
    'cl->enable_connect_protocol = 1;'

plant ws-sock-h2-200-ends src/engine/h2.c testWs_server_h2 \
  'WsH2.ATunnelEchoes @ h2-sock-200-open' \
    'h->codec, s->id, r, !accept));' \
    'h->codec, s->id, r, 1));'

plant ws-sock-h2-echo-lost src/session/session_ws.c testWs_server_h2 \
  'WsH2.ATunnelEchoes @ h2-sock-echo' \
    '  wc->in_len += ev->len;
  mark_dirty(wc);' \
    '  mark_dirty(wc);'

plant ws-sock-h2-end-stream-unsent src/session/session_ws.c testWs_server_h2 \
  'WsH2.ATunnelEchoes @ h2-sock-end-stream' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);' \
    '    (void)took;'

plant ws-sock-h2-tunnel-connection-ended src/session/session_ws.c testWs_server_h2 \
  'WsH2.ATunnelEchoes @ h2-sock-connection-kept' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);' \
    '    (void)ghsrv_engine_send_body(
        s->engine, t, wc->exchange, &kNone, 0, 1, &took);
    (void)ghsrv_engine_shutdown(s->engine, t, t + 60000);'

plant ws-sock-h2-tunnels-cross src/session/session_ws.c testWs_server_h2 \
  'WsH2.ATunnelServesItsOwnOctets @ h2-sock-tunnels-isolated' \
    '  GHSRV_WsConn * wc = find_tunnel(s, exchange);
  if (wc == NULL) {
    return 1;
  }
  uint64_t t = ghsrv_sess_now(s);
  size_t n = 0;' \
    '  GHSRV_WsConn * wc = s->wtun_n > 0 ? s->wtun[0] : NULL;
  if (wc == NULL) {
    return 1;
  }
  uint64_t t = ghsrv_sess_now(s);
  size_t n = 0;'

plant ws-sock-h2-end-wait-reset-missing src/engine/h2.c testWs_server_h2 \
  'WsH2.ThePeersEndIsWaitedFor @ h2-sock-end-wait-reset' \
    '      (void)ghttp_h2_conn_reset_stream(h->codec, w->id, GHTTP_H2_CANCEL);
      stream_drop(h, w);' \
    '      stream_drop(h, w);'

plant ws-sock-h2-peer-end-ignored src/session/session_ws.c testWs_server_h2 \
  'WsH2.AClientThatEndsItsHalfFirst @ h2-sock-peer-end-first' \
    'if (!s->early_window && wc->peer_ended && wc->in_len == 0 &&' \
    'if (0 && wc->in_len == 0 &&'

plant ws-sock-h2-goaway-no-1001 src/session/session_ws.c testWs_server_h2 \
  'WsH2.AGoawayFromTheClient @ h2-sock-goaway-1001' \
    'if (s->wtun_n == 0 || s->wgoaway || !ghsrv_h2_peer_goaway(s->engine)) {' \
    'if (1) {'

plant ws-sock-h2-drain-no-1001 src/session/session.c testWs_server_h2 \
  'WsH2.AStopTellsEveryTunnel @ h2-sock-stop-1001' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
' \
    ''

plant ws-sock-h2-credit-never-returned src/session/session_ws.c testWs_server_h2 \
  'WsH2.AMessageLargerThanTheWindows @ h2-sock-credit-returned' \
    '        (void)ghsrv_engine_consume(s->engine, t, wc->exchange, used);' \
    ''

plant ws-sock-h2-credit-before-consume src/session/session_ws.c testWs_server_h2 \
  'WsH2.AnApplicationThatDoesNotRead @ h2-sock-credit-held-back' \
    '  wc->in_len += ev->len;
  mark_dirty(wc);' \
    '  wc->in_len += ev->len;
  (void)ghsrv_engine_consume(
      s->engine, ghsrv_sess_now(s), ev->exchange, ev->len);
  mark_dirty(wc);'

plant ws-sock-h2-output-over-consumed src/session/session_ws.c testWs_server_h2 \
  'WsH2.AMessageLargerThanTheWindows @ h2-sock-small-window-intact' \
    '    (void)ghsrv_ws_output_consume(wc->ws, t, took);
    mark_dirty(wc);' \
    '    (void)ghsrv_ws_output_consume(wc->ws, t, took > 1 ? took - 1 : took);
    mark_dirty(wc);'

plant ws-sock-h2-write-clock-off src/engine/h2.c testWs_server_h2 \
  'WsH2.ATunnelHeldByItsWindow @ h2-sock-tunnel-write-clock' \
    '  const int held = open && h->out_total >= s->sent_end && blocked;' \
    '  const int held = open && h->out_total >= s->sent_end && blocked && !s->is_ws;'

plant ws-sock-h2-body-clock src/engine/h2.c testWs_server_h2 \
  'WsH2.NoRequestClock @ h2-sock-tunnel-no-body-clock' \
    '      s->st.content_complete || s->is_ws) {' \
    '      s->st.content_complete) {'

plant ws-sock-h2-idle-timer src/engine/h2.c testWs_server_h2 \
  'WsH2.NoRequestClock @ h2-sock-tunnel-idle-timer' \
    '  const int busy = h->live > 0;
  if (!busy && !h->idle) {' \
    '  const int busy = 0;
  if (!busy && !h->idle) {'

plant ws-sock-h2-upgrade-pressed src/session/session_ws.c testWs_server_h2 \
  'WsH2.AnUpgradeThatTheBudget @ h2-sock-upgrade-pressed' \
    '      (s->config.pressed != NULL &&
          s->config.pressed(s->config.pressed_user))) {' \
    '      0) {'

plant ws-sock-origin-absent-refused src/message/ws_message.c testWs_combos \
  'WsOrigin.AnAbsentOriginIsAccepted @ ws-sock-origin-absent' \
    '  if (sr.accepted && sr.has_origin
' \
    '  if (sr.accepted
'

plant ws-sock-origin-hook-for-same src/message/ws_message.c testWs_combos \
  'WsOrigin.ASameOriginIsAcceptedAndTheHookIsNotAsked @ ws-sock-origin-hook-for-same' \
    '      && !ghsrv_origin_same(sr.origin, sr.origin_len, options->https,
          options->authority ? options->authority : "",
          options->authority ? options->authority_len : 0)
' \
    '      && 1
'

plant ws-sock-origin-open src/message/ws_message.c testWs_combos \
  'WsOrigin.ACrossOriginIsRefused403 @ ws-sock-origin-cross-403' \
    '      && !(options->origin_allowed
           && options->origin_allowed(options->origin_ctx, sr.origin, sr.origin_len))) {' \
    '      && 0) {'

plant ws-sock-origin-hook-ignored-yes src/session/session_ws.c testWs_combos \
  'WsOrigin.TheHooksAnswerDecides @ ws-sock-origin-hook-yes' \
    '          o->r, origin, len, o->s->config.ws_user) != 0;' \
    '          o->r, origin, len, o->s->config.ws_user) != 0 && 0;'

plant ws-sock-origin-hook-ignored-no src/session/session_ws.c testWs_combos \
  'WsOrigin.TheHooksAnswerDecides @ ws-sock-origin-hook-no' \
    '      o->s->config.ws_origin_allowed(
          o->r, origin, len, o->s->config.ws_user) != 0;' \
    '      (o->s->config.ws_origin_allowed(
          o->r, origin, len, o->s->config.ws_user) != 0 || 1);'

plant ws-sock-origin-listener-scheme src/session/session_ws.c testWs_combos \
  'WsOrigin.BehindATrustedTlsProxy @ ws-sock-origin-forwarded-scheme' \
    '  ho.https = r->scheme != NULL && strcmp(r->scheme, "https") == 0;' \
    '  ho.https = s->config.scheme != NULL && strcmp(s->config.scheme, "https") == 0;'

plant ws-sock-origin-forwarded-unlisted src/driver/driver.c testWs_combos \
  'WsOrigin.AnUnlistedPeers @ ws-sock-origin-forwarded-unlisted' \
    '    d->from_proxy = l != NULL &&
        gnio_prefix_match(
            l->trust.proxies, l->trust.proxy_count, &d->info.socket_peer);' \
    '    d->from_proxy = l != NULL;'

plant ws-sock-proxy-peer src/driver/driver.c testWs_combos \
  'WsCombos.BehindAProxyHeader @ ws-sock-proxy-client' \
    '    sc.peer = &d->info.peer;' \
    '    sc.peer = &d->info.socket_peer;'

plant ws-sock-wss-scheme src/session/session_ws.c testWs_combos \
  'WsCombos.ProxyTlsAndAWebSocket @ ws-sock-wss-origin-https' \
    '  ho.https = r->scheme != NULL && strcmp(r->scheme, "https") == 0;' \
    '  ho.https = 0;'

plant ws-sock-upgrade-pressed-h1 src/session/session_ws.c testWs_combos \
  'WsCombos.AnUpgradePressed @ ws-sock-upgrade-pressed-h1' \
    '      (s->config.pressed != NULL &&
          s->config.pressed(s->config.pressed_user))) {' \
    '      0) {'

plant ws-sock-h1-request-clocks-run src/engine/h1.c testWs_combos \
  'WsCombos.NoRequestClockRuns @ ws-sock-h1-no-request-clocks' \
    '    h->rd = H1_READ_STOPPED;
    h->body_on = 0;
    h->upgraded = 1;' \
    '    h->rd = H1_READ_IDLE;
    h->body_on = 0;
    h->upgraded = 1;'

plant ws-sock-h1-write-clock-off src/engine/ws.c testWs_combos \
  'WsCombos.AClientThatDoesNotRead @ ws-sock-h1-write-stall' \
    '    ghsrv_rate_open_window(&ws->wr, ws->now);
    ws->wr_on = 1;' \
    '    ghsrv_rate_open_window(&ws->wr, ws->now);'

plant ws-sock-h1-rate-floor-off src/engine/ws.c testWs_combos \
  'WsCombos.AClientThatReadsBelow @ ws-sock-h1-rate-floor' \
    '    ghsrv_rate_roll(&ws->wr, now, ws->t.write_rate_window_ms,
        ws->t.write_min_bytes_per_second);' \
    '    ghsrv_rate_roll(&ws->wr, now, ws->t.write_rate_window_ms, 0);'

plant ws-sock-h2-misdirected src/driver/driver.c testWs_combos \
  'WsCombos.AReloadThatDropsAName @ ws-sock-h2-reload-421' \
    '  if (!ghsrv_authority_served(
          &origin,' \
    '  if (0 && !ghsrv_authority_served(
          &origin,'

plant ws-sock-stop-h1-no-1001 src/session/session_ws.c testWs_combos \
  'WsCombos.AStopWithARequest @ ws-sock-stop-mixed-h1' \
    '  if (wc != NULL && wc->ws != NULL) {
    ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_DRAIN);
    ghsrv_ws_shutdown(wc->ws, ghsrv_sess_now(s), deadline_ms);
  }' \
    '  (void)wc;
  (void)deadline_ms;'

plant ws-sock-stop-h2-no-1001 src/session/session.c testWs_combos \
  'WsCombos.AStopWithARequest @ ws-sock-stop-mixed-h2' \
    '  ghsrv_sessws_shutdown_tunnels(s, deadline_ms);
' \
    ''

plant ws-sock-h2-tunnel-limit-off src/engine/h2.c testWs_server_h2 \
  'WsH2.TheHundredAndFirstTunnel @ h2-sock-streams-advertised' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {
    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);' \
    '  if (0 && h->stream_count >= h->e->limits.h2_max_dispatched_streams) {
    refuse(h, id, GHSRV_REFUSE_OVER_BUDGET, ended, https);' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams + 8;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams + 8;'

plant ws-autobahn-close-code-lost src/engine/ws.c testWs_engine_autobahn \
  'WsEngineAutobahn.EveryRuleHolds @ autobahn-deliveries' \
    '    event->code = ws->final_code;' \
    '    event->code = 1006;'

plant ws-autobahn-output-hidden src/engine/ws.c testWs_engine_autobahn \
  'WsEngineAutobahn.EveryRuleHolds @ autobahn-output' \
    '  return ghttp_ws_conn_output(ws->c, len);
}

size_t ghsrv_ws_output_size' \
    '  *len = 0;
  return NULL;
}

size_t ghsrv_ws_output_size'

plant ws-autobahn-lone-octet-dropped src/engine/ws.c testWs_engine_autobahn \
  'WsEngineAutobahn.EveryRuleHolds @ autobahn-pieces' \
    '  run_timers(ws);
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);' \
    '  run_timers(ws);
  if (len == 1) {
    *consumed = 1;
    return GHSRV_OK;
  }
  feed_inner(ws, data ? data : (const uint8_t *)"", len, consumed);'

plant ws-sock-cap-raised src/engine/ws.c testWs_memory \
  'WsMemory.AMessageOverTheCap @ ws-sock-over-cap-memory' \
    '  cl.max_frame_payload = frame;
  cl.max_message_bytes = msg;' \
    '  cl.max_frame_payload = frame * 8;
  cl.max_message_bytes = msg * 8;'

plant ws-sock-deflate-takeover-default src/request/request.c testWs_memory \
  'WsMemory.ManyIdleConnections @ ws-sock-idle-state' \
    '  options->deflate.enabled = true;' \
    '  options->deflate.enabled = true;
  options->deflate.server_takeover = true;
  options->deflate.client_takeover = true;'

plant echo-ws-binary-as-text examples/echo_ws.h testEcho_ws \
  'EchoWs.EchoSends @ echo-ws-binary' \
    '    (void)ghsrv_ws_send(request, event->binary, event->data,' \
    '    (void)ghsrv_ws_send(request, 0, event->data,'

plant echo-ws-protocol-unserved examples/echo_ws.h testEcho_ws \
  'EchoWs.TheProtocolQuery @ echo-ws-protocol' \
    '    options.subprotocol_count = 1;' \
    '    options.subprotocol_count = 0;'

plant echo-ws-deflate-query-ignored examples/echo_ws.h testEcho_ws \
  'EchoWs.TheDeflateQuery @ echo-ws-deflate-off' \
    '    options.deflate.enabled = false;' \
    '    options.deflate.enabled = true;'

plant echo-ws-stream-ignored examples/echo_ws.h testEcho_ws \
  'EchoWs.TheStreamQuery @ echo-ws-stream' \
    '    options.streaming = true;' \
    '    options.streaming = false;'

plant echo-ws-info-always-h1 examples/echo_ws.h testEcho_ws \
  'EchoWs.Info @ echo-ws-info-h2' \
    'major >= 2 ? "h2" : "h1"' \
    '0 ? "h2" : "h1"'

plant echo-ws-close-code-fixed examples/echo_ws.h testEcho_ws \
  'EchoWs.CloseWithACode @ echo-ws-close-code' \
    '(uint16_t)c->code, NULL, 0, NULL);' \
    '1000, NULL, 0, NULL);'

plant echo-ws-push-once examples/echo_ws.h testEcho_ws \
  'EchoWs.Push @ echo-ws-push' \
    '    for (unsigned i = 0; i < count; i++) {
      char text[32];' \
    '    for (unsigned i = 0; i < 1; i++) {
      char text[32];'

plant echo-ws-slow-whole examples/echo_ws.h testEcho_ws \
  'EchoWs.Slow @ echo-ws-slow-fin' \
    '&octet, 1, i + 1 == count, NULL)' \
    '&octet, 1, 1, NULL)'

plant echo-ws-hold-reads examples/echo_ws.h testEcho_ws \
  'EchoWs.HoldNeverReads @ echo-ws-hold-reads' \
    '    if (echo_ws_start_helper(c)) {
      // Never reads' \
    '    if (echo_ws_start_helper(c) && 0) {
      // Never reads'

plant echo-ws-origin-any-route examples/echo_ws.h testEcho_ws \
  'EchoWs.OriginAllows @ echo-ws-origin-route' \
    '      !echo_ws_path_is(head, "/ws/origin")) {
    return false;' \
    '      0) {
    return false;'

plant echo-ws-count-opened examples/echo_ws.h testEcho_ws \
  'EchoWs.Count @ echo-ws-count-closed' \
    '        (unsigned long long)st.websockets,' \
    '        (unsigned long long)st.websockets_accepted,'

plant echo-ws-404-not examples/echo_ws.h testEcho_ws \
  'EchoWs.ARouteThatIsNotOne @ echo-ws-404' \
    '    h.status = 404;' \
    '    h.status = 403;'

plant echo-ws-h2-setting-withheld src/engine/h2.c testEcho_ws \
  'EchoWs.AnHttp2Tunnel @ echo-ws-h2' \
    'cl->enable_connect_protocol = e->ws_enabled != 0;' \
    'cl->enable_connect_protocol = 0;'

plant ws-sock-engine-bloat src/engine/ws.c testWs_memory \
  'WsMemory.OneConnectionAtItsWorstCase @ ws-sock-worst-case' \
    '  GHSRV_Ws * ws = gcu_allocator_malloc(a, sizeof(*ws));' \
    '  GHSRV_Ws * ws = gcu_allocator_malloc(a, sizeof(*ws) + (2u << 20));'

# The public interface (websocket.h).
plant ws-registration-ignored src/server/server.c testWs_public \
  'WsPublic.AHandshakeReachesTheRegisteredHandler @ ws-registered' \
    '    s->ws = *config->websocket;' \
    '    s->ws.user = config->websocket->user;'

plant ws-setting-withheld src/session/session.c testWs_public \
  'WsPublic.TheSettingIsSent @ ws-setting-withheld' \
    'config->ws_upgrade != NULL, &s->engine);' \
    '0, &s->engine);'

plant ws-empty-registration src/server/server.c testWs_public \
  'WsPublic.AHandlerWithNoUpgrade @ ws-empty-registration' \
    '      (config->websocket != NULL && config->websocket->upgrade == NULL)) {' \
    '      0) {'

plant ws-agreed-early src/request/request.c testWs_public \
  'WsPublic.TheAgreement @ ws-agreed-early' \
    'out == NULL || request->ws_subprotocol == NULL) {' \
    'out == NULL) {'

plant ws-agreed-subprotocol src/session/session_ws.c testWs_public \
  'WsPublic.TheAgreement @ ws-agreed-subprotocol' \
    '    memcpy(r->ws_subprotocol, n->subprotocol, len);' \
    '    memset(r->ws_subprotocol, 0, len);'

plant ws-agreed-deflate src/session/session_ws.c testWs_public \
  'WsPublic.TheAgreement @ ws-agreed-deflate' \
    'r->ws_deflate.enabled = true;' \
    'r->ws_deflate.enabled = false;'

plant ws-agreed-takeover src/session/session_ws.c testWs_public \
  'WsPublic.TheAgreement @ ws-agreed-takeover' \
    'r->ws_deflate.server_takeover = !d->server_no_context_takeover;' \
    'r->ws_deflate.server_takeover = true;'

plant ws-agreed-bits src/session/session_ws.c testWs_public \
  'WsPublic.TheAgreement @ ws-agreed-bits' \
    'd->server_max_window_bits != 0 ? d->server_max_window_bits : 15;' \
    'd->server_max_window_bits;'

plant ws-takeover-not-asked src/session/session_ws.c testWs_public \
  'WsPublic.KeptWindows @ ws-takeover-asked' \
    'ho.deflate_params.server_no_context_takeover = !o->deflate.server_takeover;' \
    'ho.deflate_params.server_no_context_takeover = 1;'

plant ws-server-bits-not-asked src/session/session_ws.c testWs_public \
  'WsPublic.KeptWindows @ ws-server-bits-asked' \
    '(uint8_t)o->deflate.server_max_window_bits;' \
    '0;'

plant ws-client-bits-not-asked src/session/session_ws.c testWs_public \
  'WsPublic.KeptWindows @ ws-client-bits-asked' \
    '(uint8_t)o->deflate.client_max_window_bits;' \
    '0;'

plant ws-window-range-unchecked src/session/session_ws.c testWs_public \
  'WsPublic.AWindowOutOfRange @ ws-window-range' \
    '  if (!window_bits_ok(o->deflate.server_max_window_bits) ||
      !window_bits_ok(o->deflate.client_max_window_bits)) {' \
    '  if (!window_bits_ok(0)) {'

plant ws-stats-open-unreported src/server/server.c testWs_public \
  'WsPublic.TheServerCounts @ ws-stats-open' \
    'st.websockets = gcu_atomic_size_load(&server->ws_open);' \
    'st.websockets = 0;'

plant ws-stats-accepted-unreported src/server/server.c testWs_public \
  'WsPublic.TheServerCounts @ ws-stats-accepted' \
    'st.websockets_accepted = gcu_atomic_size_load(&server->ws_accepted);' \
    'st.websockets_accepted = 0;'

plant ws-stats-h1-kept src/session/session_ws.c testWs_public \
  'WsPublic.AClosedWebSocketIsNotCounted @ ws-stats-h1-closed' \
    '  uncount(wc);
  // A peer' \
    '  // A peer'

plant ws-stats-h2-kept src/session/session_ws.c testWs_public \
  'WsPublic.AClosedWebSocketIsNotCounted @ ws-stats-h2-closed' \
    '  uncount(wc);
  uint64_t t = ghsrv_sess_now(s);' \
    '  uint64_t t = ghsrv_sess_now(s);'

plant ws-stats-gone-kept src/session/session_ws.c testWs_session \
  'WsSession.ADestroyedSessionLeavesNoWebSocketCounted @ ws-stats-destroyed' \
    '  uncount(wc);
  ghsrv_ws_destroy(wc->ws);' \
    '  ghsrv_ws_destroy(wc->ws);'

plant ws-held-tunnel-credited src/session/session_ws.c testWs_public \
  'WsPublic.AHundredTunnels @ ws-100-held-window' \
    '  memcpy(wc->in + end, ev->data, ev->len);' \
    '  (void)ghsrv_engine_consume(
      s->engine, ghsrv_sess_now(s), ev->exchange, ev->len);
  memcpy(wc->in + end, ev->data, ev->len);'

plant ws-handover-kept src/request/request.c testWs_public \
  'WsPublic.ContentHandedOver @ ws-handover-released' \
    '    c->release = release;
    c->release_user = release_user;
  }
  c->len = len;
  c->end = end;' \
    '    c->release = len == 0 ? release : NULL;
    c->release_user = release_user;
  }
  c->len = len;
  c->end = end;'

plant ws-ping-dropped src/session/session_ws.c testWs_public \
  'WsPublic.APingAndACloseWithAReason @ ws-public-ping' \
    'res = ghsrv_ws_engine_ping(ws, t, c->data, c->len);' \
    'res = GHSRV_OK;'

plant ws-close-reason-dropped src/session/session_ws.c testWs_public \
  'WsPublic.APingAndACloseWithAReason @ ws-public-reason' \
    'res = ghsrv_ws_engine_close(ws, t, c->ws_code, c->data, c->len);' \
    'res = ghsrv_ws_engine_close(ws, t, c->ws_code, c->data, 0);'

plant echo-ws-info-subprotocol examples/echo_ws.h testEcho_ws \
  'EchoWs.InfoSaysWhatWasAgreed @ echo-ws-info-agreed' \
    '        (int)head->authority_len, head->authority, agreed.subprotocol,' \
    '        (int)head->authority_len, head->authority, "",'

plant echo-ws-info-origin examples/echo_ws.h testEcho_ws \
  'EchoWs.InfoSaysWhatWasAgreed @ echo-ws-info-agreed' \
    '        echo_ws_has_origin(head) ? "same" : "none",' \
    '        "none",'

plant echo-ws-takeover-ignored examples/echo_ws.h testEcho_ws \
  'EchoWs.TheTakeoverQuery @ echo-ws-takeover' \
    '    options.deflate.server_takeover = true;' \
    '    options.deflate.server_takeover = false;'

# A tunnel's end by every path that can remove it.

plant ws-reset-keeps-tunnel src/session/session.c testWs_session_h2 \
  'WsSessionH2Ends.AClientResetFreesATunnelWhoseCloseCouldNotLeave @ reset-leaks-tunnel' \
    '    if (ghsrv_sessws_carrier_gone(s, ev->exchange)) {
      break;
    }
' \
    ''

plant ws-reset-loses-close src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AResetWithNoReadWaitingKeepsTheCloseForTheNextRead @ reset-loses-close' \
    '  return wc->r != NULL;
}' \
    '  return 0;
}'

plant ws-reset-release-keeps-slot src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AResetTunnelReleasedUnreadGivesItsPlaceBack @ reset-unread-keeps-slot' \
    '    ghsrv_request_cancelled(r);
    return 0;
  }' \
    '    ghsrv_request_cancelled(r);
  }'

plant ws-reset-release-leaks src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AResetWithNoReadWaitingKeepsTheCloseForTheNextRead @ reset-release-leaks' \
    '    // Ended already, its request only now let go: the next look frees it.
    mark_dirty(wc);' \
    '    // Ended already.'

plant ws-ended-tunnels-unbounded src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AnApplicationThatNeverReadsCannotPileUpEndedTunnels @ unread-ends-pile-up' \
    '  return !is_http1(s) &&' \
    '  return 0 &&'

plant ws-lost-release-fails-tunnel src/session/session.c testWs_session_h2 \
  'WsSessionH2Ends.AReleaseWhoseNoticeIsLostStillClosesTheWebSocket @ lost-release-fails-the-tunnel' \
    'if (r->ws == NULL || !ghsrv_sessws_released(s, r)) {
        fail_exchange(s, r);' \
    'if (1) {
        fail_exchange(s, r);'

plant ws-call-read-after-done src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Calls.ACallWithNoCompletionIsNotReadAfterItIsDone @ h2-null-done-loop' \
    '  *complete = 1;
  return GHSRV_OK;' \
    '  (void)complete;
  ghsrv_call_complete(c, GHSRV_OK);
  return GHSRV_OK;' \
    '  GHSRV_Result res = perform_inner(s, c, &complete);' \
    '  GHSRV_Result res = perform_inner(s, c, &complete);
  if (c->request->ws == NULL) {
    return res;
  }'

plant ws-accept-over-a-read src/session/session_ws.c testWs_session \
  'WsSessionContent.AnAcceptWithAReadWaitingIsRefusedAndTheReadStillAnswers @ h1-accept-over-read' \
    ' ||
        r->read != NULL) {' \
    ') {'

plant ws-candidate-end-swallowed src/session/session_ws.c testWs_session \
  'WsSessionContent.AReadBeforeTheAcceptHearsTheEndOfTheContent @ h1-candidate-read-unfinished' \
    '  if (wc->state == WSC_CANDIDATE) {
    return 0;
  }
  progress(wc);' \
    '  progress(wc);'

plant ws-h2-candidate-read-waits src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Content.AReadOfAHandshakeEndsAtOnceAndTheAcceptFollows @ h2-candidate-read-unfinished' \
    '    r->content_end = 1;
' \
    ''

plant ws-quiet-output-stuck src/session/session.c testWs_session_h2 \
  'WsSessionH2Quiet.TheTimersPingIsWrittenByTheTickThatAsksIt @ quiet-timer-ping' \
    '    moved |= ghsrv_sessws_pump(s);
    moved |= write_all(s);' \
    '    moved |= write_all(s);
    moved |= ghsrv_sessws_pump(s);'

plant ws-end-stream-keeps-slot src/engine/h2.c testWs_session_h2 \
  'WsSessionH2.ThePeersEndWithinTheTimeLeavesNothingToReset @ end-stream-slot-held' \
    '  if (s->ws_wait) {
    // The END_STREAM' \
    '  if (0) {
    // The END_STREAM'

plant ws-declined-body-stuck src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Decline.AStreamedRefusalIsWrittenInFull @ declined-body-stuck' \
    '  return wc != NULL && wc->ws != NULL;' \
    '  return wc != NULL;'

plant ws-goaway-then-accept src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Decline.AnAcceptAfterTheClientsGoawayIsRefused @ goaway-then-accept' \
    '      (wc->h2 && ghsrv_h2_peer_goaway(s->engine)) ||' \
    '      0 ||'

plant ws-no-room-for-lists src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Room.EveryTunnelHasItsPlaceFromTheStart @ dirty-room' \
    '        !grow_list(s, &s->wdirty, &s->wdirty_cap, s->wtun_n + 1) ||' \
    '        !grow_list(s, &s->wdirty, &s->wdirty_cap, 1) ||'

plant ws-backlog-moved-per-delivery src/session/session_private.h testWs_session_h2 \
  'WsSessionH2Cost.ManySmallMessagesAreNotMovedOncePerDelivery @ h2-backlog-moved' \
    '  if (*at > 0 && *at >= len) {' \
    '  if (*at > 0) {'

plant ws-refusal-upgrade-unnamed src/engine/h1.c testWs_session \
  'WsSessionWire.ARefusalThatNamesAnUpgradeSaysSoInConnection @ refusal-upgrade-unnamed' \
    '      out_str(h, offers_upgrade(fields, count)' \
    '      out_str(h, offers_upgrade(fields, 0)'

plant ws-expect-list src/message/message.c testWs_session \
  'WsSessionWire.AListOfExpectationsStillGetsItsHundred @ expect-list-101-alone' \
    '  return expects_of(request) == EXPECTS_CONTINUE;' \
    '  for (size_t i = 0; i < request->field_count; i++) {
    const GHSRV_Field * f = &request->fields[i];
    if (name_is(f->name, f->name_len, "expect") &&
        name_is(f->value, f->value_len, "100-continue")) {
      return 1;
    }
  }
  return 0;'

plant ws-h2-half-close-reset src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.AClientThatEndsItsHalfFirstIsA1006AndSoIsOursEnded @ h2-half-close-reset' \
    '      ghsrv_ws_peer_half_closed(ws, t);' \
    '      ghsrv_ws_input_ended(ws, t);'

plant ws-unsent-answer-clean src/engine/ws.c testWs_session_h2 \
  'WsSessionH2Ends.ACloseWhoseAnswerNeverLeftIsNotClean @ unsent-answer-clean' \
    '    ws->held.clean = 0;' \
    '    ws->held.clean = 1;'

plant ws-ended-call-invalid src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AfterACleanCloseNobodyReadTheCallsSayItIsOver @ ended-send-invalid' \
    '      (wc->carrier_ended || ghsrv_ws_phase(ws) == GHSRV_WS_ABORTED)) {' \
    '      ghsrv_ws_phase(ws) == GHSRV_WS_ABORTED) {'

# A message's reader answers ahead of what arrived with the message.

plant ws-reader-not-waited-for src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Hold.AMessageAheadOfABadFrameIsEchoedBeforeTheClose @ h2-echo-lost-to-next-frame' \
    '    ghsrv_ws_hold(ws);
' \
    ''

plant ws-reader-not-waited-for-h1 src/engine/ws.c testWs_session \
  'WsSessionHold.AMessageAheadOfABadFrameOrACloseIsEchoedFirst @ h1-echo-lost' \
    '    ws->held_app = 1;' \
    '    ws->held_app = 0;'

plant ws-lost-return-holds src/session/session.c testWs_session_h2 \
  'WsSessionH2Hold.AReadersReturnThatCannotBePostedIsFoundLater @ h2-lost-return-holds' \
    '      ghsrv_sessws_owed(s, r);' \
    '      (void)0;'

plant ws-lost-delivery-silent src/request/request.c testWs_session_h2 \
  'WsSessionH2Hold.ADeliveryThatCannotBePostedFailsTheWebSocket @ h2-lost-delivery-silent' \
    '    owe_ws(call->request, GHSRV_WS_OWED_FAILURE);
  }
  call_free(call);' \
    '    owe_ws(call->request, GHSRV_WS_OWED_RESUME);
  }
  call_free(call);'

# A failed post recovers with nothing further arriving.

plant ws-lost-delivery-waits src/session/session.c testWs_session \
  'WsSessionHold.ADeliveryThatCannotBePostedIsFoundAtOnce @ h1-lost-delivery-waits' \
    '    moved |= look_unseen(s);' \
    ''

plant ws-no-recheck-h1 src/session/session_ws.c testWs_session \
  'WsSessionHold.AReleaseLostWhileADeliveryIsHeldIsFoundByATick @ h1-recheck' \
    '    uint64_t w = conn_deadline(wc);' \
    '    uint64_t w = ghsrv_ws_next_deadline(wc->ws);'

plant ws-no-recheck-h2 src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Hold.AReturnLostAfterTheNextReadWasAskedForIsFoundByATick @ h2-lost-return-loop' \
    '      ? conn_deadline(wc)' \
    '      ? ghsrv_ws_next_deadline(wc->ws)'

# A reply larger than the output bound goes whole ahead of the peer's Close.

plant ws-reply-cut-by-close src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Hold.AReplyOverTheOutputBoundGoesWholeAheadOfACloseOrAFailure @ reply-cut' \
    '  if (wc->sends_in != wc->sends_at_hold && wc->sends_out < wc->sends_in) {' \
    '  if (0) {'

plant ws-reply-cut-by-close-h1 src/session/session_ws.c testWs_session \
  'WsSessionHold.AReplyOverTheOutputBoundGoesWholeAheadOfTheClose @ h1-reply-cut' \
    '  if (wc->sends_in != wc->sends_at_hold && wc->sends_out < wc->sends_in) {' \
    '  if (0) {'

# The hold's documented cost: the peer's clocks stand still during it.

plant ws-hold-runs-clocks src/engine/ws.c testWs_session_h2 \
  'WsSessionH2Hold.WhileTheReaderRunsAPingWaitsAndNoPeerClockRuns @ h2-hold-stops-clocks' \
    '    ws->held_app = 1;
    freeze(ws);' \
    '    ws->held_app = 1;'

plant ws-hold-keeps-the-peers-close src/engine/ws.c testWs_session_h2 \
  'WsSessionH2Hold.ACloseSentWhileAReaderIsAwaySeesThePeersAnswer @ h2-hold-keeps-the-peers-close' \
    '    if (discarding(ws) && ws->held_app) {' \
    '    if (0) {'

plant ws-session-oom-leaks-conn src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Memory.TheFirstTunnelsAllocationFailureLeavesNothing @ oom-first-tunnel-leak' \
    '      gcu_allocator_free(s->allocator, wc);
      return 0;' \
    '      return 0;'

plant ws-tunnel-oom-kills-connection src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Memory.ATunnelThatCannotHoldItsOctetsEndsAlone @ oom-tunnel-ends-alone-other' \
    '        ghsrv_ws_out_of_memory(wc->ws, ghsrv_sess_now(s));
        mark_dirty(wc);
      } else {' \
    '        (void)ghsrv_h2_renegotiation(s->engine, ghsrv_sess_now(s));
      } else {'

plant ws-attach-oom-keeps-request src/session/session.c testWs_session_h2 \
  'WsSessionH2Memory.EveryAllocationOfAWebSocketsLifeFailsInTurn @ oom-leak' \
    '      // The hook never had it: the application'"'"'s reference is dropped here.
      ghsrv_request_release(r);' \
    '      // The hook never had it: the application'"'"'s reference is dropped here.'

plant ws-abort-noop src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Abort.AnAbortResetsItsStreamAndNoOther @ h2-abort-resets' \
    '  ghsrv_ws_abort(wc->ws, ghsrv_sess_now(s));
  mark_dirty(wc);
  return 1;' \
    '  (void)s;
  mark_dirty(wc);
  return 1;'

plant ws-abort-noop-h1 src/session/session_ws.c testWs_session \
  'WsSessionAbort.AnAbortResetsTheConnectionAndTellsTheReader @ h1-abort-resets' \
    '  ghsrv_ws_abort(wc->ws, ghsrv_sess_now(s));
  mark_dirty(wc);
  return 1;' \
    '  (void)s;
  mark_dirty(wc);
  return 1;'

plant ws-accept-fields-dropped src/session/session_ws.c testWs_session \
  'WsSessionOptions.TheApplicationsFieldsAreInTheSwitch @ h1-accept-fields' \
    '    f[k++] = o->fields[i];' \
    '    (void)o->fields;'

plant ws-accept-fields-dropped-h2 src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Options.TheApplicationsFieldsAreInThe200 @ h2-accept-fields' \
    '    f[k++] = o->fields[i];' \
    '    (void)o->fields;'

plant ws-accept-message-cap-ignored src/session/session_ws.c testWs_session \
  'WsSessionOptions.AMessageCapOfItsOwnIsKept @ accept-message-cap' \
    '  wc->max_message = o->max_message_bytes;' \
    '  wc->max_message = 0;'

plant ws-accept-frame-cap-ignored src/session/session_ws.c testWs_session \
  'WsSessionOptions.AFrameCapOfItsOwnIsKept @ accept-frame-cap' \
    '  wc->max_frame = o->max_frame_payload;' \
    '  wc->max_frame = 0;'

plant ws-accept-sec-field src/session/session_ws.c testWs_session \
  'WsSessionOptions.AFieldTheLibraryOwnsIsRefused @ h1-accept-sec-field' \
    '    if (name_has_prefix(&o->fields[i], "sec-websocket-")) {' \
    '    if (0 && name_has_prefix(&o->fields[i], "sec-websocket-")) {'

plant ws-accept-framing-field src/session/session_ws.c testWs_session \
  'WsSessionOptions.AFieldTheLibraryOwnsIsRefused @ h1-accept-framing-field' \
    '  if (ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {' \
    '  if (0 && ghsrv_message_check_fields(GHSRV_ROLE_SERVER, &info) != GHSRV_OK) {'

plant ws-second-read-accepted src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Calls.ASecondReadIsRefusedAndTheFirstIsStillAnswered @ h2-second-read' \
    '    if (r->read != NULL) {
      return GHSRV_ERR_INVALID;
    }
    r->read = c;' \
    '    r->read = c;'

plant ws-second-read-accepted-h1 src/session/session_ws.c testWs_session \
  'WsSessionCalls.ASecondReadIsRefusedAndTheFirstIsStillAnswered @ h1-second-read' \
    '    if (r->read != NULL) {
      return GHSRV_ERR_INVALID;
    }
    r->read = c;' \
    '    r->read = c;'

plant ws-501-counted-not src/engine/h2.c testWs_session_h2 \
  'WsSessionH2Calls.A501ForAnotherProtocolIsCounted @ ws-501-counted-not' \
    '      refuse(h, id, GHSRV_REFUSE_CONNECT_PROTOCOL, ended, h->e->secure);' \
    '      (void)refuse_as(h, id, GHSRV_REFUSE_CONNECT_PROTOCOL, ended,
          h->e->secure, 0);'

plant ws-refusal-fields-dropped src/session/session_ws.c testWs_session \
  'WsSessionWire.ARefusalThatNamesAnUpgradeSaysSoInConnection @ h1-refusal-fields' \
    '  refuse(wc, wc->hs.status, f, n);' \
    '  (void)n;
  refuse(wc, wc->hs.status, f, 0);'

plant ws-refusal-fields-dropped-h2 src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Calls.ARefusedVersionSaysWhichIsServed @ h2-refusal-fields' \
    '  refuse(wc, wc->hs.status, f, n);' \
    '  (void)n;
  refuse(wc, wc->hs.status, f, 0);'

plant ws-h2-deflate-pressed src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Calls.ABudgetPressedAtTheAcceptOffersNoDeflate @ h2-pressed-deflate' \
    '  ho.pressed = s->config.pressed != NULL &&
      s->config.pressed(s->config.pressed_user);' \
    '  ho.pressed = s->config.pressed != NULL &&
      s->config.pressed(s->config.pressed_user) && !wc->h2;'

plant ws-over-cap-completion-ok src/session/session_ws.c testWs_session \
  'WsSessionCalls.AMessageOverTheCapIsReportedByTheCompletion @ h1-over-cap-completion' \
    '    ghsrv_call_complete(c, res);
    moved = 1;' \
    '    ghsrv_call_complete(c, res == GHSRV_ERR_LIMIT ? GHSRV_OK : res);
    moved = 1;'

plant ws-unqueued-call-ok src/request/request.c testWs_session \
  'WsSessionCalls.ACallThatCannotBeQueuedSaysSo @ h1-unqueued-call' \
    '    call_free(call);
    return GHSRV_ERR_IO;' \
    '    call_free(call);
    return GHSRV_OK;'

plant ws-offthread-read-ignores-loop src/request/request.c testWs_session_h2 \
  'WsSessionH2Threads.AnAcceptAndAReadMayNameALoopOfTheirOwn @ ws-offthread-read-ignores-loop' \
    '  gcu_loop_op_init(&call->op, on_ws_read_complete, call);' \
    '  call->read_loop = NULL;
  gcu_loop_op_init(&call->op, on_ws_read_complete, call);'

plant ws-offthread-accept-ignores-loop src/request/request.c testWs_session_h2 \
  'WsSessionH2Threads.AnAcceptAndAReadMayNameALoopOfTheirOwn @ offthread-accept-loop' \
    '  gcu_loop_op_init(&call->op, on_accept_complete, call);
  GCU_Loop * loop = call->read_loop != NULL ? call->read_loop : call->request->loop;' \
    '  gcu_loop_op_init(&call->op, on_accept_complete, call);
  GCU_Loop * loop = call->request->loop;'

plant ws-send-after-end-reaches-codec src/request/request.c testWs_session_h2 \
  'WsSessionH2Threads.EveryCallRacesTheEndInEitherOrder @ offthread-send-after-end' \
    '    return r->cancelled ? GHSRV_ERR_CANCELLED : GHSRV_ERR_INVALID;
  }
  return ghsrv_session_perform' \
    '    return GHSRV_ERR_INVALID;
  }
  return ghsrv_session_perform'

plant ws-h2-released-deaf src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AReleasedTunnelStillHearsThePeersClose @ released-tunnel-deaf' \
    '    tunnel_octets(s, wc, ev);
  } else {
    wc->peer_ended = 1;' \
    '    (void)0;
  } else {
    wc->peer_ended = 1;'

plant ws-drain-one-tunnel src/session/session_ws.c testWs_combos \
  'WsCombos.AStopEndsTenThousandIdleWebSocketsWithinTheDrain @ stop-tells-them-all' \
    '      ghsrv_ws_shutdown(wc->ws, t, deadline_ms);
      mark_dirty(wc);' \
    '      if (i == 0) {
        ghsrv_ws_shutdown(wc->ws, t, deadline_ms);
      }
      mark_dirty(wc);'

plant ws-destroy-under-a-websocket src/server/server.c testWs_combos \
  'WsCombos.AServerIsNotDestroyedUnderAHeldWebSocket @ destroy-under-a-websocket' \
    '  if (n > 0) {
    keep(server);' \
    '  if (n > 0 && 0) {
    keep(server);' \
    '  if (r == GNIO_ERR_REFUSED) {
    // Something took' \
    '  if (r == GNIO_ERR_REFUSED && 0) {
    // Something took'

plant ws-client-record-lost src/driver/tls_info.c testWs_combos \
  'WsCombos.AClientCertificateIsOnAWebSocketsRecord @ websocket-client-record' \
    '  info->client_auth = auth;' \
    '  info->client_auth = GTLS_CLIENT_AUTH_NOT_REQUESTED;
  (void)auth;'

plant ws-resumed-tunnel-served src/driver/driver.c testWs_combos \
  'WsCombos.ATunnelOnAResumedSessionIsHeldToItsCertificate @ resumed-tunnel-421' \
    '  if (!ghsrv_authority_served(
          &origin,' \
    '  if (0 && !ghsrv_authority_served(
          &origin,'

plant ws-session-close-timer-off src/engine/ws.c testWs_session \
  'WsSession.AClientThatNeverAnswersTheCloseIsNotWaitedFor @ h1-close-unanswered' \
    '  if (ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {' \
    '  if (0 && ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {'

plant ws-session-close-timer-off-h2 src/engine/ws.c testWs_session_h2 \
  'WsSessionH2Ends.AClientThatNeverAnswersTheCloseIsReset @ h2-close-unanswered' \
    '  if (ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {' \
    '  if (0 && ws->close_timer_on && ws->phase == GHSRV_WS_CLOSING && now >= ws->close_at) {'

plant ws-session-write-clock-h1 src/engine/ws.c testWs_session \
  'WsSession.APingFloodFromAClientThatDoesNotReadIsEnded @ h1-flood-write-clock' \
    '    if (ws->wr.failed || now >= ghsrv_rate_stall_at(&ws->wr, ws->t.write_stall_ms)) {' \
    '    if (ws->wr.failed) {'

plant ws-renegotiation-ignored src/session/session.c testWs_session_h2 \
  'WsSessionH2Ends.ARenegotiationEndsEveryTunnel @ renegotiation-tunnels' \
    '  GHSRV_Result r = ghsrv_h2_renegotiation(s->engine, now(s));' \
    '  GHSRV_Result r = GHSRV_OK;'

plant ws-accept-behind-reset-ok src/session/session.c testWs_session_h2 \
  'WsSessionH2Threads.AnAcceptThatArrivesBehindAResetIsCanceled @ accept-behind-reset-canceled' \
    '    // Kept for its place in the engine only.
    return GHSRV_ERR_CANCELLED;' \
    '    // Kept for its place in the engine only.
    return GHSRV_ERR_INVALID;'

plant ws-origin-null-allowed src/message/ws_message.c testWs_combos \
  'WsOrigin.TheMatrixInClearText @ origin-matrix' \
    '  if (sr.accepted && sr.has_origin
      && !ghsrv_origin_same(' \
    '  if (sr.accepted && sr.has_origin
      && !(sr.origin_len == 4 && memcmp(sr.origin, "null", 4) == 0)
      && !ghsrv_origin_same('

plant ws-origin-twice src/message/ws_message.c testWs_combos \
  'WsOrigin.TheMatrixInClearText @ origin-matrix' \
    '  int have_host = 0;
' \
    '  int have_host = 0;
  int have_origin = 0;
' \
    '    const GHSRV_Field * f = &head->fields[i];
    char * name' \
    '    const GHSRV_Field * f = &head->fields[i];
    if (equals_ci(f->name, f->name_len, "origin") && have_origin++ > 0) {
      continue;
    }
    char * name'

plant ws-origin-h2-skipped src/message/ws_message.c testWs_combos \
  'WsOrigin.TheMatrixInClearText @ origin-matrix' \
    '  if (sr.accepted && sr.has_origin
      && !ghsrv_origin_same(' \
    '  if (sr.accepted && sr.has_origin && kind == GHSRV_ENGINE_HTTP1
      && !ghsrv_origin_same('

plant ws-tunnel-early-data-lost src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2.OctetsBeforeThe200AreHeldAndTheirCreditComesBackAsTheyAreUsed @ tunnel-early-data-lost' \
    '  memcpy(wc->in + end, ev->data, ev->len);
  wc->in_len += ev->len;
  mark_dirty(wc);' \
    '  memcpy(wc->in + end, ev->data, ev->len);
  wc->in_len += wc->state == WSC_OPEN ? ev->len : 0;
  mark_dirty(wc);'

plant ws-close-twice src/engine/ws.c testWs_engine \
  'WsEngine.ThePeersCloseIsDeliveredOnceAndAnsweredWithItsCode @ close-twice' \
    '    if (event->type == GHSRV_WS_EV_CLOSE) {
      ws->final_delivered = 1;
    }
' \
    '    if (event->type == GHSRV_WS_EV_CLOSE) {
      ws->held_set = !ws->final_delivered;
      ws->final_delivered = 1;
    }
'

plant ws-release-1000 src/session/session_ws.c testWs_session_h2 \
  'WsSessionH2Ends.AReleasedTunnelStillHearsThePeersClose @ released-says-1011' \
    '    (void)ghsrv_ws_engine_close(wc->ws, ghsrv_sess_now(s), 1011, NULL, 0);' \
    '    (void)ghsrv_ws_engine_close(wc->ws, ghsrv_sess_now(s), 1000, NULL, 0);'

plant ws-handover-release-twice src/request/request.c testWs_public \
  'WsPublic.ContentHandedOverIsReleasedOnceAndARefusedCallKeepsIt @ ws-handover-released' \
    '    release((void *)call->data, call->release_user);
  }
  call->result = result;' \
    '    release((void *)call->data, call->release_user);
    release((void *)call->data, call->release_user);
  }
  call->result = result;'

plant ws-tcp-closed-by-peer src/engine/h1.c testWs_session \
  'WsSession.TheCloseHandshakeEndsWithTheServersFinFirst @ waits-for-peer-close' \
    '    // The server'"'"'s FIN first (RFC 6455 section 7.1.1), then a bounded wait.
    staged_close(h);' \
    '    // The server'"'"'s FIN first (RFC 6455 section 7.1.1), then a bounded wait.'

# The URL reader judges every octet before it reads a field.
# A control character is refused by the octet check, and again by the host
# check and the path check; the plant removes all three, because removing one
# changes nothing anyone can see.
plant url-control-accepted src/fetch/url.c testFetch_url \
  'FetchUrl.ControlCharactersNeverReachTheRequest @ url-control-accepted' \
    '    if (c < 0x21 || c > 0x7E ||' \
    '    if (c > 0x7E ||' \
    '  return is_unreserved(c) || is_sub_delim(c);' \
    '  (void)c;
  return 1;' \
    '  if (!path_and_query_are_valid(url + auth_end, len - auth_end)) {' \
    '  if (0) {'

# The scheme compared by its first letter only.
plant url-scheme-open src/fetch/url.c testFetch_url \
  'FetchUrl.TheSchemeIsHttpInAnyCase @ url-scheme-open' \
    '    if (c != scheme[i]) {' \
    '    if (i > 0 && c != scheme[i]) {'

# Every octet of "http://" compared, not the first letter only.
plant url-scheme-letter src/fetch/url.c testFetch_url \
  'FetchUrl.EveryOctetOfTheSchemeIsCompared @ url-scheme-letter' \
    '  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i];' \
    '  for (size_t i = 0; i < sizeof scheme - 3; i++) {
    char c = url[i];'

# The whole URL bounded at the spec's 2,048 octets.
plant url-length-bound src/fetch/fetch_internal.h testFetch_url \
  'FetchUrl.TheWholeUrlIsBounded @ url-length-bound' \
    '#define GHSRV_FETCH_URL_MAX 2048u' \
    '#define GHSRV_FETCH_URL_MAX 2049u'

# A percent-encoded octet in a host let through.
plant url-host-pct src/fetch/url.c testFetch_url \
  'FetchUrl.AHostIsNeverPercentEncoded @ url-host-pct' \
    '  return is_unreserved(c) || is_sub_delim(c);' \
    "  return is_unreserved(c) || is_sub_delim(c) || c == '%';"

# 127.1, 2130706433 and 0x7f.1 let through as names.
plant url-numeric-host src/fetch/url.c testFetch_url \
  'FetchUrl.ANumericHostIsADottedQuadOrNothing @ url-numeric-host' \
    '  if (last_label_is_number(s, n)) {' \
    '  if (0) {'

# An IPv6 literal judged by its length, not by its grammar.
plant url-ipv6-grammar src/fetch/url.c testFetch_url \
  'FetchUrl.AnIpv6AddressIsReadByTheGrammarNotByTheCharacters @ url-ipv6-grammar' \
    '    if (!ghsrv_fetch_parse_ipv6(r.host, host_len, v6)) {' \
    '    if ((void)v6, host_len < 2) {'

# A path and a query carried as written, whatever they hold.
plant url-path-syntax src/fetch/url.c testFetch_url \
  'FetchUrl.ThePathAndQueryAreRfc3986 @ url-path-syntax' \
    '  if (!path_and_query_are_valid(url + auth_end, len - auth_end)) {' \
    '  if (0) {'

plant url-path-pct src/fetch/url.c testFetch_url \
  'FetchUrl.ThePathAndQueryAreRfc3986 @ url-path-syntax' \
    '      if (n - i < 3 || !is_hex(s[i + 1]) || !is_hex(s[i + 2])) {' \
    '      if (0) {'

# The Host field without the port the URL gave, when it is 80.
plant fetch-host-port-dropped src/fetch/request.c testFetch_request \
  'FetchRequest.TheAuthorityIsTheDialedHost @ fetch-host-port-dropped' \
    '  out->authority_len = u->authority_len;' \
    '  out->authority_len = u->authority_len;
  if (u->authority_len > 3 && memcmp(u->authority + u->authority_len - 3, ":80", 3) == 0) {
    out->authority_len -= 3;
    out->authority[out->authority_len] = 0;
  }'

# The address policy (src/fetch/addr.c).
plant addr-private-172 src/fetch/addr.c testFetch_addr \
  'FetchAddr.EveryClassOfIpv4 @ addr-v4-ranges' \
    '(a[0] == 172 && (a[1] & 0xf0) == 16)' \
    '(a[0] == 172 && (a[1] & 0xe0) == 0)'

plant addr-unspecified-slash-8 src/fetch/addr.c testFetch_addr \
  'FetchAddr.EveryClassOfIpv4 @ addr-v4-ranges' \
    '  if (a[0] == 0) {' \
    '  if (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0) {'

plant addr-metadata-unnamed src/fetch/addr.c testFetch_addr \
  'FetchAddr.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate @ addr-metadata' \
    '  if (is_v4(a, 169, 254, 169, 254) || is_v4(a, 169, 254, 170, 2) ||' \
    '  if (is_v4(a, 169, 254, 169, 1) || is_v4(a, 169, 254, 170, 2) ||'

plant addr-metadata-is-link-local src/fetch/addr.c testFetch_addr \
  'FetchAddr.ACloudMetadataAddressIsNeitherLinkLocalNorPrivate @ addr-metadata-distinct' \
    '  return (ghsrv_fetch_addr_classify(family, addr) & ~allow) == 0;' \
    '  unsigned c = ghsrv_fetch_addr_classify(family, addr);
  if (c == GHSRV_ADDR_METADATA) {
    c = GHSRV_ADDR_LINK_LOCAL;
  }
  return (c & ~allow) == 0;'

plant addr-v6-link-local-wide src/fetch/addr.c testFetch_addr \
  'FetchAddr.EveryClassOfIpv6 @ addr-v6-ranges' \
    '  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {' \
    '  if (a[0] == 0xfe && (a[1] & 0x80) == 0x80) {'

plant addr-mapped-unwrapped src/fetch/addr.c testFetch_addr \
  'FetchAddr.AnAddressInsideAnotherIsJudgedAsTheOneItCarries @ addr-embedded' \
    '  if (all_zero(a, 10) && a[10] == 0xff && a[11] == 0xff) {' \
    '  if (0) {'

plant addr-nat64-unwrapped src/fetch/addr.c testFetch_addr \
  'FetchAddr.AnAddressInsideAnotherIsJudgedAsTheOneItCarries @ addr-embedded' \
    '    if (all_zero(a + 4, 8)) {
      return classify_v4(a + 12);' \
    '    if (all_zero(a + 4, 8)) {
      return 0;'

plant addr-6to4-unwrapped src/fetch/addr.c testFetch_addr \
  'FetchAddr.AnAddressInsideAnotherIsJudgedAsTheOneItCarries @ addr-embedded' \
    '  if (a[0] == 0x20 && a[1] == 0x02) {
    return classify_v4(a + 2);' \
    '  if (a[0] == 0x20 && a[1] == 0x02) {
    return 0;'

plant addr-policy-null-allows src/fetch/addr.c testFetch_addr \
  'FetchAddr.AZeroPolicyAllowsOnlyAPublicAddress @ addr-policy-default-denies' \
    '  const unsigned allow = policy != NULL ? policy->allow : 0;' \
    '  const unsigned allow = policy != NULL ? policy->allow : GHSRV_ADDR_ALL;'

plant addr-policy-one-bit-allows-all src/fetch/addr.c testFetch_addr \
  'FetchAddr.EachBitAllowsItsOwnClassOnly @ addr-policy-bits' \
    '  return (ghsrv_fetch_addr_classify(family, addr) & ~allow) == 0;' \
    '  return ghsrv_fetch_addr_classify(family, addr) == 0 || allow != 0;'

# An OCSP request that fits a GET sent as a POST (RFC 5019 section 5).
plant fetch-post-short src/fetch/request.c testFetch_request \
  'FetchRequest.AShortOcspRequestIsAGet @ fetch-post-short' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX &&' \
    '    if (cr == GCERT_OK && n <= 0 &&'

# One that does not fit sent as a GET.
plant fetch-get-long src/fetch/request.c testFetch_request \
  'FetchRequest.ALongOcspRequestIsAPostOfTheRequestAsItWas @ fetch-get-long' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX &&' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_URL_MAX &&'

# base64url, where the standard alphabet is the one a responder reads.
plant fetch-base64url src/fetch/request.c testFetch_request \
  'FetchRequest.TheEncodingIsStandardBase64WithThreeCharactersEscaped @ fetch-base64url' \
    '    GHSRV_FetchUrl g;
' \
    '    GHSRV_FetchUrl g;
    for (size_t i = 0; cr == GCERT_OK && i + 2 < n; i++) {
      if (get[i] == '"'%'"' && get[i + 1] == '"'2'"' && get[i + 2] == '"'B'"') {
        get[i] = '"'-'"';
        memmove(get + i + 1, get + i + 3, n - i - 3);
        n -= 2;
      }
    }
'

# A second request on the same connection taken, as a pooled connection would.
plant fetch-pooled src/engine/h1_client.c testH1_client \
  'H1Client.OneExchangeAndNoSecond @ fetch-pooled' \
    '  if (h->shutting || h->phase != C_IDLE) {' \
    '  if (h->shutting) {'

# A body that ends short of its length reported as the whole answer.
plant fetch-short-body-complete src/engine/h1_client.c testH1_client \
  'H1Client.ATruncatedBodyIsNeverAShortAnswer @ fetch-short-body-complete' \
    '  // Closed before a whole response: never a complete one.
  cut(h, out_event);' \
    '  // Closed before a whole response: never a complete one.
  out_event->type = GHSRV_ENGINE_EVENT_END;
  out_event->exchange = 1;
  end_exchange(h, GHSRV_ENGINE_CLOSED);'

# The content cap not given to the parser.
plant fetch-body-past-bound src/engine/h1_client.c testH1_client \
  'H1Client.TheContentIsBoundedByTheLimit @ fetch-body-past-bound' \
    '  cl.max_body_bytes = e->limits.body_max_bytes;' \
    '  cl.max_body_bytes = UINT64_MAX;
  cl.max_chunk_size = UINT64_MAX;' \
    '  cl.max_chunk_size = e->limits.body_max_bytes;' \
    '  (void)cl.max_chunk_size;'

# The head cap not given to the parser.
plant fetch-head-unbounded src/engine/h1_client.c testH1_client \
  'H1Client.TheHeadIsBoundedByItsOwnLimit @ fetch-head-unbounded' \
    '  cl.max_head_bytes = e->limits.revocation_max_response_head_bytes;
  if (cl.max_line_length > cl.max_head_bytes) {
    cl.max_line_length = cl.max_head_bytes;
  }' \
    '  cl.max_head_bytes = 1u << 24;
  cl.max_line_length = 1u << 24;'

# The fetcher's core (src/fetch/fetch.c).
plant fetch-sharing-never src/fetch/fetch.c testFetch_core \
  'FetchCore.OneFetchServesEveryWaiter @ fetch-sharing-never' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (0 && !f->nonce && !f->done && f->kind == kind && f->bound == bound &&'

plant fetch-nonce-shared src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantWithANonceIsNeverShared @ fetch-nonce-shared' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (!f->done && f->kind == kind && f->bound == bound &&' \
    '  if (t->nonce_len != 0) {
    return NULL;' \
    '  if (0) {
    return NULL;'

plant fetch-cap-unenforced src/fetch/fetch.c testFetch_core \
  'FetchCore.TheCapAndTheQueue @ fetch-cap-unenforced' \
    '  if (c->nfetch >= c->cfg.limits.revocation_max_fetches_per_loop || pressed ||' \
    '  if (pressed ||'

plant fetch-no-cancel-at-zero src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLastWaiterGoingTakesTheFetchWithIt @ fetch-no-cancel-at-zero' \
    '  if (f->waiter_count == 0 && !f->delivering) {' \
    '  if (0) {'

plant fetch-urls-uncapped src/fetch/fetch.c testFetch_core \
  'FetchCore.EveryUrlButTheEighthIsNeverTried @ fetch-urls-uncapped' \
    '         w->tried < GHSRV_FETCH_URLS_MAX) {' \
    '         1) {'

plant fetch-bytes-uncounted src/fetch/fetch.c testFetch_core \
  'FetchCore.TheBytesInFlightAreChargedAndBounded @ fetch-bytes-uncounted' \
    '      c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {' \
    '      0) {'

plant fetch-bounds-unapplied src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-bounds-unapplied' \
    '    if (w == NULL || w->uclock > now_ms) {' \
    '    if (w == NULL || 1) {'

plant fetch-queue-outlives src/fetch/fetch.c testFetch_core \
  'FetchCore.AQueuedWantExpiresWithItsSuspension @ fetch-queue-outlives' \
    '    if (late == NULL || late->deadline > now_ms) {' \
    '    if (late == NULL || 1) {'

plant fetch-resume-want-open src/fetch/fetch.c testFetch_core \
  'FetchCore.TheHandshakeResumesOnlyWhenEveryWantIsClosed @ fetch-resume-want-open' \
    '  for (size_t i = 0; i < s->count; i++) {
    if (s->wants[i].state != W_CLOSED) {' \
    '  for (size_t i = 0; i < 1 && i < s->count; i++) {
    if (s->wants[i].state != W_CLOSED) {'

plant fetch-oom-left-open src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAllocationThatFailsLeavesNoWantOpen @ fetch-oom-left-open' \
    '      if (wants[i].state == GTLS_FETCH_NONE) {
        c->st.asked++;
        host->unavailable(host->ctx, i);
        c->st.unavailable++;
      }' \
    '      (void)i;'

plant fetch-answer-judged src/fetch/fetch.c testFetch_core \
  'FetchCore.AFetchIsDialedWrittenReadAndHandedBack @ fetch-answer-judged' \
    '    if (f->status_ok && f->len > 0) {' \
    '    if (f->status_ok && f->len > 3 && f->buf[0] == 0x30) {'

plant fetch-status-unjudged src/fetch/fetch.c testFetch_core \
  'FetchCore.OnlyA200IsAnAnswer @ fetch-status-unjudged' \
    '    if (st != 200 || !head_codings_are_plain(ev->response)) {' \
    '    if (!head_codings_are_plain(ev->response)) {'

plant fetch-nonfetchable src/fetch/fetch.c testFetch_core \
  'FetchCore.ANotFetchableUrlIsNeverDialed @ fetch-nonfetchable' \
    '    if (!u->fetchable || ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {' \
    '    if (ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {'

# Where a fetch may go: the allow callback and the address policy.
plant fetch-allow-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheAllowCallbackIsGivenTheParsedHostAndPort @ fetch-allow-ignored' \
    '    if (s->host.allow != NULL &&' \
    '    if (0 && s->host.allow != NULL &&'

plant fetch-allow-url-text src/fetch/fetch.c testFetch_core \
  'FetchCore.TheAllowCallbackIsGivenTheParsedHostAndPort @ fetch-allow-url-text' \
    '        !s->host.allow(s->host.ctx, parsed.host, parsed.host_len, parsed.port)) {' \
    '        !s->host.allow(s->host.ctx, u->url, u->len, parsed.port)) {'

plant fetch-literal-unchecked src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAddressLiteralTheDefaultPolicyRefusesIsNeverDialed @ fetch-literal-unchecked' \
    '    if (family != 0 &&' \
    '    if (0 && family != 0 &&'

plant fetch-policy-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.ThePolicyTheCoreWasMadeWithIsTheOneApplied @ fetch-policy-ignored' \
    '        !ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, literal)) {' \
    '        !ghsrv_fetch_addr_allowed(&(GHSRV_FetchAddrPolicy){0}, family, literal)) {'

plant fetch-address-check-open src/fetch/fetch.c testFetch_core \
  'FetchCore.TheAddressCheckAnswersFromTheCoresPolicy @ fetch-address-check-open' \
    '  return c != NULL && ghsrv_fetch_addr_allowed(&c->cfg.address_policy, family, addr);' \
    '  return c != NULL && (family == 4 || family == 6 || addr != NULL);'

# Time, cancel, and the order things happen in.
plant fetch-cancel-clock-zero src/fetch/fetch.c testFetch_core \
  'FetchCore.ACancelAdmitsWhatWaitedOnTheCallersClock @ fetch-cancel-clock-zero' \
    '  now_ms = mono(c, now_ms);
  GHSRV_FetchSusp * s = *slot;' \
    '  now_ms = 0;
  GHSRV_FetchSusp * s = *slot;'

plant fetch-clock-backward src/fetch/fetch.c testFetch_core \
  'FetchCore.TimeNeverRunsBackward @ fetch-clock-backward' \
    '  if (now < c->clock) {' \
    '  if (0) {'

plant fetch-cancel-admits-own src/fetch/fetch.c testFetch_core \
  'FetchCore.ACancelNeverAdmitsOrAnswersTheSuspensionItEnds @ fetch-cancel-admits-own' \
    '    if (f != NULL && fetch_drop_if_unwanted(f)) {' \
    '    if (f != NULL && (fetch_release_if_unwanted(f, now_ms), 0)) {'

plant fetch-waiter-freed src/fetch/fetch.c testFetch_core \
  'FetchCore.ADeliveryWhoseWaitersAreAllCanceledIsNotFreedUnderIt @ fetch-waiter-freed' \
    '  if (f->waiter_count == 0 && !f->delivering) {
    fetch_unlink(f);' \
    '  if (f->waiter_count == 0) {
    fetch_unlink(f);'

plant fetch-open-failed src/fetch/fetch.c testFetch_core \
  'FetchCore.AFailureReportedInsideOpenIsNotAUseAfterFree @ fetch-open-failed' \
    '    f->pend_failed = 1;' \
    '    f->pend_failed = 0;'

plant fetch-open-connected src/fetch/fetch.c testFetch_core \
  'FetchCore.AConnectReportedInsideOpenSendsTheRequestWhenOpenReturns @ fetch-open-connected' \
    '    f->pend_connected = 1;' \
    '    f->pend_connected = 0;'

plant fetch-open-bytes src/fetch/fetch.c testFetch_core \
  'FetchCore.BytesReportedInsideOpenFailTheUrl @ fetch-open-bytes' \
    '  if (r != GHSRV_OK || f->pend_failed || f->pend_bad ||' \
    '  if (r != GHSRV_OK || f->pend_failed ||'

plant fetch-conn-id-reused src/fetch/fetch.c testFetch_core \
  'FetchCore.AnEventForAConnectionThatIsGoneIsIgnored @ fetch-conn-id-reused' \
    '  f->id = ++c->next_id;' \
    '  f->id = 1; (void)c->next_id;'

plant fetch-url-clock-shared src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantThatJoinsHasItsOwnUrlClock @ fetch-url-clock-shared' \
    '  w->uclock = now + c->cfg.timeouts.revocation_url_ms;' \
    '  w->uclock = w->f->waiter_count > 1 ? w->f->waiters->wnext->uclock : now + c->cfg.timeouts.revocation_url_ms;'

plant fetch-pressed-no-retry src/fetch/fetch.c testFetch_core \
  'FetchCore.APressedBudgetIsRetriedOnTheClock @ fetch-pressed-no-retry' \
    '  if (c->retry && c->nqueue > 0 && c->retry_at < d) {' \
    '  if (0 && c->retry && c->nqueue > 0 && c->retry_at < d) {'

plant fetch-susp-share-unbounded src/fetch/fetch.c testFetch_core \
  'FetchCore.OneSuspensionCannotTakeEveryDial @ fetch-susp-share-unbounded' \
    '  if (w->s->active >= GHSRV_FETCH_PER_SUSPENSION_MAX) {' \
    '  if (0 && w->s->active >= GHSRV_FETCH_PER_SUSPENSION_MAX) {'

# What a response may be.
plant fetch-interim-once src/fetch/fetch.c testFetch_core \
  'FetchCore.InterimResponsesAreSkippedUpToABound @ fetch-interim-once' \
    '      if (f->interim < GHSRV_FETCH_INTERIM_MAX) {' \
    '      if (st == 100 && f->interim < 1) {'

plant fetch-interim-unbounded src/fetch/fetch.c testFetch_core \
  'FetchCore.InterimResponsesAreSkippedUpToABound @ fetch-interim-unbounded' \
    '      if (f->interim < GHSRV_FETCH_INTERIM_MAX) {' \
    '      if (1) {'

plant fetch-coding-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.ACodedResponseIsNotAnAnswer @ fetch-coding-ignored' \
    '    if (st != 200 || !head_codings_are_plain(ev->response)) {' \
    '    if (st != 200) {'

plant fetch-chunked-cut src/fetch/fetch.c testFetch_core \
  'FetchCore.WhatAConnectionEndedBodyTells @ fetch-chunked-cut' \
    '  case GHSRV_ENGINE_EVENT_CANCELLED:
    fetch_fail(f, now);
    return 1;' \
    '  case GHSRV_ENGINE_EVENT_CANCELLED:
    return 1;'

# The library's own limits, the ports that can refuse, and what is fetched.
plant fetch-bytes-limit-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLibraryLimitOnBytesInFlightIsCrossed @ fetch-bytes-limit-ignored' \
    '  if (c->bytes + add > c->cfg.limits.revocation_max_bytes_in_flight ||
      c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {' \
    '  if (c->cfg.ports.charge(c->cfg.ports.ctx, add) != 0) {'

plant fetch-bytes-admit-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AWantIsNotAdmittedWhileTheLimitOnBytesIsReached @ fetch-bytes-admit-ignored' \
    '      c->bytes >= c->cfg.limits.revocation_max_bytes_in_flight) {' \
    '      0) {'

plant fetch-length-bound-off-by-one src/fetch/fetch.c testFetch_core \
  'FetchCore.AContentLengthAtTheBoundIsAnAnswerAndOnePastIsNot @ fetch-length-bound-off-by-one' \
    '    if (ev->response->declares_length && ev->response->content_length > f->bound) {' \
    '    if (ev->response->declares_length && ev->response->content_length >= f->bound) {'

plant fetch-write-failure-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AWriteThatFailsFailsTheUrlAtOnce @ fetch-write-failure-ignored' \
    '  if (n > 0 && c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n) != GHSRV_OK) {' \
    '  if (n > 0 && c->cfg.ports.write(c->cfg.ports.ctx, f->handle, out, n) == 12345) {'

plant fetch-answer-oom-final src/fetch/fetch.c testFetch_core \
  'FetchCore.AnAnswerRefusedForMemoryGoesOnToTheNextUrl @ fetch-answer-oom-final' \
    '      } else if (r == GHSRV_ERR_OOM) {' \
    '      } else if (0) {'

plant fetch-ocsp-depth-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.AnOcspUrlOfAWantAboveTheLeafIsNotFetched @ fetch-ocsp-depth-ignored' \
    '      if (t->request == NULL || t->request_len == 0 || t->depth != 0) {' \
    '      if (t->request == NULL || t->request_len == 0) {'

plant fetch-delta-skipped src/fetch/fetch.c testFetch_core \
  'FetchCore.ADeltaCrlUrlIsFetchedAsACrl @ fetch-delta-skipped' \
    '    } else if (u->kind == GCERT_URL_CRL || u->kind == GCERT_URL_DELTA_CRL) {' \
    '    } else if (u->kind == GCERT_URL_CRL) {'

plant fetch-crl-cap-ignored src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLibraryCapOnACrlBoundsTheWantsOwn @ fetch-crl-cap-ignored' \
    '  if (b > w->s->core->cfg.limits.revocation_max_crl_bytes) {' \
    '  if (0) {'

plant fetch-bound-unkeyed src/fetch/fetch.c testFetch_core \
  'FetchCore.TheBoundIsPartOfWhatIsShared @ fetch-bound-unkeyed' \
    '    if (!f->nonce && !f->done && f->kind == kind && f->bound == bound &&' \
    '    if (!f->nonce && !f->done && f->kind == kind && (f->bound == bound || 1) &&'

plant fetch-queue-lifo src/fetch/fetch.c testFetch_core \
  'FetchCore.TheQueueIsServedInTheOrderItWasJoined @ fetch-queue-lifo' \
    '    for (Want * w = c->qhead; w != NULL; w = w->qnext) {' \
    '    for (Want * w = c->qtail; w != NULL; w = w->qprev) {'

plant fetch-queue-jumped src/fetch/fetch.c testFetch_core \
  'FetchCore.ANewWantNeverJumpsAQueueThatWaits @ fetch-queue-jumped' \
    '    enqueue(w);
    drain_queue(c, now);
    return;' \
    '    {
      const Admit direct = admit(w, now);
      if (direct == ADMIT_ATTACHED) {
        return;
      }
    }
    enqueue(w);
    drain_queue(c, now);
    return;'

plant fetch-redirect-followed src/fetch/fetch.c testFetch_core \
  'FetchCore.Cve2026_118766_AndCve2026_70667_ARedirectIsNeverFollowed @ fetch-redirect-followed' \
    '    if (st != 200 || !head_codings_are_plain(ev->response)) {' \
    '    if (st >= 300 && st < 400) {
      void * other = NULL;
      GHSRV_FetchConn none = {0};
      (void)f->core->cfg.ports.open(f->core->cfg.ports.ctx, "third.test", 10, 0, 80, none, &other);
    }
    if (st != 200 || !head_codings_are_plain(ev->response)) {'

# The fetch harness: what it asserts is seen to fail.
plant fuzz-fetch-port-zero src/fetch/url.c fuzz-replay \
  'port zero read' \
    '  r.port = 80;' \
    '  r.port = 0;'

plant fuzz-fetch-get-boundary-low src/fetch/request.c fuzz-replay \
  'a request that is a GET past 255 octets or a POST within them' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX &&' \
    '    if (cr == GCERT_OK && n < GHSRV_FETCH_GET_URL_MAX &&'

plant fuzz-fetch-get-boundary-high src/fetch/request.c fuzz-replay \
  'a request that is a GET past 255 octets or a POST within them' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX &&' \
    '    if (cr == GCERT_OK && n <= GHSRV_FETCH_GET_URL_MAX + 1 &&'

plant fuzz-fetch-body-past-bound src/engine/h1_client.c fuzz-replay \
  'content past its bound' \
    '  cl.max_body_bytes = e->limits.body_max_bytes;' \
    '  cl.max_body_bytes = UINT64_MAX;
  cl.max_chunk_size = UINT64_MAX;' \
    '  cl.max_chunk_size = e->limits.body_max_bytes;' \
    '  (void)cl.max_chunk_size;'

plant fuzz-fetch-short-body src/engine/h1_client.c fuzz-replay \
  'an end before the declared length' \
    '  // Closed before a whole response: never a complete one.
  cut(h, out_event);' \
    '  // Closed before a whole response: never a complete one.
  out_event->type = GHSRV_ENGINE_EVENT_END;
  out_event->exchange = 1;
  end_exchange(h, GHSRV_ENGINE_CLOSED);'

plant fuzz-core-resume-open src/fetch/fetch.c fuzz-replay \
  'a handshake resumed with a want open' \
    '    if (s->wants[i].state != W_CLOSED) {
      return;' \
    '    if (0) {
      return;'

plant fuzz-core-bytes src/fetch/fetch.c fuzz-replay \
  'what the core holds is not what the budget was charged' \
    '    c->bytes -= f->cap;
    c->cfg.ports.release' \
    '    c->cfg.ports.release'

plant fuzz-core-cap src/fetch/fetch.c fuzz-replay \
  'more fetches running than the cap' \
    '  if (c->nfetch >= c->cfg.limits.revocation_max_fetches_per_loop || pressed ||' \
    '  if (c->nfetch > c->cfg.limits.revocation_max_fetches_per_loop || pressed ||'

plant fuzz-core-due-left src/fetch/fetch.c fuzz-replay \
  'something left due at the time of a tick' \
    '    if (w == NULL || w->uclock > now_ms) {' \
    '    if (w == NULL || 1) {'

# Roles the fetcher does not play: no proxy from the environment, no TLS.
plant fetch-proxy-env src/fetch/fetch.c testFetch_core \
  'FetchCore.TheEnvironmentIsNeverConsulted @ fetch-proxy-env' \
    '#include <string.h>' \
    '#include <stdlib.h>
#include <string.h>' \
    '  r = c->cfg.ports.open(c->cfg.ports.ctx, parsed.host, parsed.host_len,' \
    '  r = c->cfg.ports.open(c->cfg.ports.ctx,
          getenv("http_proxy") ? "proxy.test" : parsed.host,
          getenv("http_proxy") ? 10 : parsed.host_len,'

plant fetch-tls-offered src/fetch/url.c testFetch_core \
  'FetchCore.NoTlsIsOffered @ fetch-tls-offered' \
    '  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i];' \
    '  const int tls = len > 8 && (url[4] == 115 || url[4] == 83);
  for (size_t i = 0; i < sizeof scheme - 1; i++) {
    char c = url[i + (i >= 4 && tls ? 1 : 0)];' \
    '  size_t pos = sizeof scheme - 1;' \
    '  size_t pos = sizeof scheme - 1 + (tls ? 1 : 0);'

# S7b: the server's revocation fetching (src/server/revocation*.c).
plant fetch-addr-unchecked src/server/revocation_resolve.c testRevocation_resolve \
  'RevocationResolve.LoopbackIsRefusedByTheZeroPolicy @ fetch-addr-unchecked' \
    '  return family != 0 && ghsrv_fetch_addr_allowed(r->policy, family, a->bytes);' \
    '  return family != 0 || ghsrv_fetch_addr_allowed(r->policy, family, a->bytes);'

plant fetch-addr-mixed src/server/revocation_resolve.c testRevocation_resolve \
  'RevocationResolve.AMixedNameIsRefusedWhole @ fetch-addr-mixed' \
    '        if (!address_ok(l->resolve, &copy[i])) {' \
    '        if (i == 0 && !address_ok(l->resolve, &copy[i])) {'

plant fetch-addr-families src/server/revocation_resolve.c testRevocation_resolve \
  'RevocationResolve.AnAddressInTheOtherFamilyRefusesTheNameToo @ fetch-addr-families' \
    '        if (!address_ok(l->resolve, &copy[i])) {' \
    '        if (f == V4 && !address_ok(l->resolve, &copy[i])) {'

plant fetch-allow-wired src/server/revocation.c testRevocation_server \
  'RevocationServer.TheAllowCallbackSeesTheHostAndPortAndCanRefuse @ fetch-allow-wired' \
    '  host.allow = rev->policy.allow != NULL ? host_allow : NULL;' \
    '  host.allow = NULL;'

plant fetch-fetcher-supplied src/server/listener.c testRevocation_server \
  'RevocationServer.ACallerSuppliedFetcherIsRefused @ fetch-fetcher-supplied' \
    '  if (s->fetcher != NULL) {' \
    '  if (0 && s->fetcher != NULL) {'

plant fetch-bounds-wired src/server/revocation.c testRevocation_server \
  'RevocationServer.AnAnswererThatNeverAnswersEndsAtTheClocks @ fetch-bounds-wired' \
    '  fc.timeouts = rev->timeouts;' \
    '  ghsrv_timeouts_default(&fc.timeouts);'

plant fetch-sharing-wired src/server/revocation.c testRevocation_server \
  'RevocationServer.TwoClientsAtOnceShareOneFetch @ fetch-sharing-wired' \
    '  LoopFetch * lf = lf_find(rev, loop);
  if (lf == NULL) {
    lf = lf_make(rev, loop);
  } else {
    lf_refresh(lf);
  }' \
    '  LoopFetch * lf = lf_make(rev, loop);'

plant fetch-store-unused src/server/listener.c testRevocation_server \
  'RevocationServer.TheSameClientTwiceIsFetchedForOnce @ fetch-store-unused' \
    '      ec.revocation_store = config->revocation_store;' \
    '      ec.revocation_store = NULL;'

# S7b: post-handshake authentication, the session's half.
plant pha-no-wait src/session/session.c testPha_session \
  'PhaSession.NothingIsParsedAheadOfTheAnswer @ pha-no-wait' \
    '    if (s->pha_pending || s->pha_failed) {
      break;
    }
    GHSRV_EngineEvent ev;' \
    '    GHSRV_EngineEvent ev;'

plant pha-read-past-bound src/session/session.c testPha_session \
  'PhaSession.ReadingContinuesToTheBoundAndStopsAtIt @ pha-read-past-bound' \
    '        s->in_len < s->engine->limits.pha_max_buffered_bytes;' \
    '        s->in_len <= s->engine->limits.pha_max_buffered_bytes;'

plant pha-buffer-unbounded src/session/session.c testPha_session \
  'PhaSession.OctetsPastTheBoundEndTheConnection @ pha-buffer-unbounded' \
    '  if (s->pha_pending && s->in_len > s->engine->limits.pha_max_buffered_bytes) {' \
    '  if (0 && s->pha_pending && s->in_len > s->engine->limits.pha_max_buffered_bytes) {'

plant pha-deadline-not-reported src/session/session.c testPha_session \
  'PhaSession.TheClockCancelsTheCallAndEndsTheConnection @ pha-deadline-not-reported' \
    '  if (s->pha_pending && s->pha_deadline < d) {' \
    '  if (0 && s->pha_pending && s->pha_deadline < d) {'

plant pha-clock-ignored src/session/pha.c testPha_session \
  'PhaSession.TheClockCancelsTheCallAndEndsTheConnection @ pha-clock-ignored' \
    '  if (!s->pha_pending || ghsrv_sess_now(s) < s->pha_deadline) {' \
    '  if (1 || !s->pha_pending || ghsrv_sess_now(s) < s->pha_deadline) {'

plant pha-one-at-a-time src/session/pha.c testPha_session \
  'PhaSession.OneQuestionAtATime @ pha-one-at-a-time' \
    '  if (r->head_sent || r->response_ended || s->pha_pending || s->shutting) {' \
    '  if (r->head_sent || r->response_ended || s->shutting) {'

plant pha-after-head src/session/pha.c testPha_session \
  'PhaSession.NotAfterTheFinalHeadHasBeenSent @ pha-after-head' \
    '  if (r->head_sent || r->response_ended || s->pha_pending || s->shutting) {' \
    '  if (r->response_ended || s->pha_pending || s->shutting) {'

plant pha-refused-reads-on src/session/pha.c testPha_session \
  'PhaSession.ARefusalCancelsTheCallAndReadsNothingMore @ pha-refused-reads-on' \
    '    s->pha_pending = 1;
    if (c != NULL) {' \
    '    if (c != NULL) {'

plant pha-gone-ends-wait src/session/pha.c testPha_session \
  'PhaSession.ARequestThatEndsBeforeTheAnswerLeavesTheWaitStanding @ pha-gone-ends-wait' \
    '  r->pha = NULL;
  s->pha_request = NULL;' \
    '  r->pha = NULL;
  s->pha_pending = 0;
  s->pha_request = NULL;'

# S7b: post-handshake authentication over HTTP/2.
plant pha-h2-no-reset src/session/pha.c testPha_h2 \
  'PhaH2.TheStreamIsResetHttp11RequiredAndTlsIsNotAsked @ pha-h2-no-reset' \
    '    if (ghsrv_h2_http11_required(s->engine, ghsrv_sess_now(s), r->exchange) ==
        GHSRV_OK) {' \
    '    if (0 && ghsrv_h2_http11_required(s->engine, ghsrv_sess_now(s), r->exchange) ==
        GHSRV_OK) {'

plant pha-h2-asks-tls src/session/pha.c testPha_h2 \
  'PhaH2.TheStreamIsResetHttp11RequiredAndTlsIsNotAsked @ pha-h2-asks-tls' \
    '  if (s->engine->kind == GHSRV_ENGINE_HTTP2) {' \
    '  if (0 && s->engine->kind == GHSRV_ENGINE_HTTP2) {'

plant pha-h2-counted-as-peer src/engine/h2.c testPha_h2 \
  'PhaH2.TheResetIsNotCountedAgainstThePeer @ pha-h2-counted-as-peer' \
    '  return end_short(engine, now_ms, exchange, GHTTP_H2_HTTP_1_1_REQUIRED);' \
    '  (void)ghttp_h2_conn_count_refusal(state_of(engine)->codec);
  return end_short(engine, now_ms, exchange, GHTTP_H2_HTTP_1_1_REQUIRED);'

# S7b: post-handshake authentication, over TLS.
plant pha-refused-again src/server/listener.c testListener \
  'ListenerConfig.PostHandshakeAuthIsAccepted @ pha-refused' \
    '  if (c->max_early_data != 0 || c->anti_replay != NULL) {' \
    '  if (c->post_handshake_auth != 0) {
    *why = "post-handshake authentication is not built yet";
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (c->max_early_data != 0 || c->anti_replay != NULL) {'

plant pha-record-stale src/session/pha.c testPha \
  'Pha.AnAnswerAuthenticatesTheClientAndTheAskingRequestReadsIt @ pha-record-stale' \
    '    GHSRV_TlsRecord * fresh = ghsrv_tls_record_retain(record);
    GHSRV_TlsRecord * old = gcu_atomic_ptr_exchange(&r->tls, fresh);
    ghsrv_tls_record_release(old);' \
    '    (void)record;'

plant pha-pipelined-old-identity src/driver/driver.c testPha \
  'Pha.ARequestPipelinedBehindIsJudgedUnderTheNewIdentity @ pha-pipelined-old-identity' \
    '    hold_tls(d, fresh);
  }' \
    '  }'

plant pha-refused-served src/session/pha.c testPha \
  'Pha.ARequiredAnswerWithNoCertificateRefusesTheConnection @ pha-require-accepts-empty' \
    '  if (status == GTLS_CLIENT_AUTH_REFUSED) {
    // The connection ends' \
    '  if (status == (GTLS_ClientAuthStatus)99) {
    // The connection ends'

plant pha-closed-no-close-notify src/driver/driver.c testPha \
  'Pha.AnAnswerThatNeverComesClosesTheConnectionWithACloseNotify @ pha-closed-no-close-notify' \
    '    if (queued == 0) {
      close_in_stages(d);
    }
    return;
  }
  size_t pending = 0;' \
    '    if (queued == 0) {
      close_truncated(d);
    }
    return;
  }
  size_t pending = 0;'

plant pha-asks-the-authenticated src/driver/driver.c testPha \
  'Pha.AnAuthenticatedClientIsNotAskedAgain @ pha-asks-the-authenticated' \
    '      status == GTLS_CLIENT_AUTH_AUTHENTICATED) {
    // `tls` says the same' \
    '      status == (GTLS_ClientAuthStatus)99) {
    // `tls` says the same'

# S7b: a URL a real certificate carries, refused by the reader.
plant url-corpus-refused src/fetch/url.c testFetch_url_corpus \
  'FetchUrlCorpus.EveryHttpUrlACertificateCarriesIsRead @ url-corpus-refused' \
    "strchr(\"!\$&'()*+,;=\", c)" \
    "strchr(\"!\$&'*+,;=\", c)"

# S7b: what `tls` says about a client that cannot be asked (it did not offer
# it, or the connection is TLS 1.2) reaches the handler as unsupported.
plant pha-unsupported-mapped src/driver/driver.c testPha \
  'Pha.AClientThatDidNotOfferItCannotBeAsked @ pha-unsupported-mapped' \
    '  case GTLS_ERR_UNSUPPORTED:
  case GTLS_ERR_INVALID:
    // The client did not offer it' \
    '  case GTLS_ERR_INVALID:
    // The client did not offer it'

# S7b: a reload with a post-handshake question open.
plant pha-reload-not-swapped src/server/listener.c testPha \
  'Pha.AReloadWithAnAnswerPendingLeavesTheOpenConnectionAlone @ pha-reload-not-swapped' \
    '  result = from_net(gnio_tls_endpoint_swap(record->endpoint, &b->settings));' \
    '  result = GHSRV_OK;'

# S7b review: the HTTP/2 refusal of a post-handshake ask changes what the
# connection owes the peer, so the driver is woken for it.
plant pha-h2-reset-unwoken src/session/session.c testPha_h2 \
  'PhaH2.AnAskMadeOutsideTheHandlerWakesTheDriverForTheReset @ pha-h2-reset-unwoken' \
    '        settle(s);
        *changed = 1;' \
    '        settle(s);
        *changed = 0;'

# S7b review: a suspended handshake is found on the loop its connection runs
# on, not on the loop the thread last started a fetch for.
plant fetch-cancel-own-loop src/server/revocation.c testRevocation_server \
  'RevocationServer.ACancelFindsTheLoopTheConnectionRunsOnNotTheThreads @ fetch-cancel-own-loop' \
    '// The loop a connection runs on, read off the connection itself: never from' \
    'static GCU_Loop * last_loop;
// The loop a connection runs on, read off the connection itself: never from' \
    '  GCU_Loop * loop = conn_loop(conn);
  if (loop == NULL) {' \
    '  GCU_Loop * loop = conn_loop(conn);
  last_loop = loop;
  if (loop == NULL) {' \
    '  GCU_Loop * loop = conn_loop(conn);
  LoopFetch * lf = loop == NULL ? NULL : lf_find(rev, loop);' \
    '  GCU_Loop * loop = last_loop;
  LoopFetch * lf = loop == NULL ? NULL : lf_find(rev, loop);'

# S7b review: the wiring of the fetcher to its dialer, budget and timer.
plant fetch-pressed-held src/server/revocation.c testRevocation_server \
  'RevocationServer.APressedBudgetHoldsAFetchAndTheRetryMovesTheTimer @ fetch-pressed-held' \
    '  return gnio_budget_pressed(lf->rev->budget) ? 1 : 0;' \
    '  return gnio_budget_pressed(lf->rev->budget) ? 0 : 0;'

plant fetch-timer-rearmed src/server/revocation.c testRevocation_server \
  'RevocationServer.APressedBudgetHoldsAFetchAndTheRetryMovesTheTimer @ fetch-timer-rearmed' \
    '  if (lf->timer_at > next && !lf->timer_cancel_asked) {' \
    '  if (0 && lf->timer_at > next && !lf->timer_cancel_asked) {'

plant fetch-bytes-bound src/server/revocation.c testRevocation_server \
  'RevocationServer.TheServerWideBoundOnAnswerBytesHoldsAcrossLoops @ fetch-bytes-bound' \
    '  if (before > cap || bytes > cap - before) {' \
    '  if (before > cap) {'

plant fetch-cancel-reaches-core src/server/revocation.c testRevocation_server \
  'RevocationServer.AClientThatLeavesMidDialTakesItsFetchWithIt @ fetch-cancel-reaches-core' \
    '  ghsrv_fetch_cancel(lf->core, now_ms(), &s->slot);
  gcu_allocator_free(rev->budget_alloc, s);' \
    '  (void)now_ms();'

plant fetch-close-cancels-dial src/server/revocation.c testRevocation_server \
  'RevocationServer.AClientThatLeavesMidDialTakesItsFetchWithIt @ fetch-close-cancels-dial' \
    '  if (d->dial != NULL) {
    GNIO_Dial * dial = d->dial;' \
    '  if (0 && d->dial != NULL) {
    GNIO_Dial * dial = d->dial;'

plant fetch-cancel-closes-connection src/server/revocation.c testRevocation_server \
  'RevocationServer.AClientThatLeavesMidAnswerClosesTheFetchsConnection @ fetch-cancel-closes-connection' \
    '  if (d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);' \
    '  if (0 && d->conn != NULL) {
    (void)gnio_conn_close(d->conn, GNIO_END_LOCAL);'

plant fetch-totals-kept src/server/revocation.c testRevocation_server \
  'RevocationServer.TheTotalsOutliveTheLoopsFetcher @ fetch-totals-kept' \
    '  rev->totals.answered += st.answered;' \
    '  rev->totals.answered += 0 * st.answered;'

plant fetch-reload-keeps-fetcher src/server/server.c testRevocation_server \
  'RevocationServer.AReloadedListenerStillFetches @ fetch-reload-keeps-fetcher' \
    '        r, settings, ghsrv_revocation_fetcher(server->revocation));' \
    '        r, settings, NULL);'

# The two the wiring tests name: a URL that is not fetched is
# skipped, and a certificate with none that is fetched follows the policy.
plant fetch-skip-ldap src/fetch/fetch.c testRevocation_server \
  'RevocationServer.NonHttpUrlsAreSkippedAndTheHttpUrlIsUsed @ fetch-skip-ldap' \
    '    if (!u->fetchable || ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {
      continue;
    }' \
    '    if (!u->fetchable || ghsrv_fetch_url_parse(u->url, u->len, &parsed) != GHSRV_OK) {
      break;
    }'

plant fetch-ldap-only-hard src/server/revocation.c testRevocation_server \
  'RevocationServer.AnLdapOnlyCertificateFollowsThePolicyAndDialsNothing @ fetch-ldap-only-hard' \
    '  Susp * s = ctx;
  (void)gtls_conn_revocation_unavailable(s->tls, index);' \
    '  Susp * s = ctx;
  (void)s;
  (void)index;'

# A dial canceled before it connected is reported by nothing, so its record
# is freed by the cancel (and the loop's fetcher with it).
plant fetch-canceled-dial-freed src/server/revocation.c testRevocation_server \
  'RevocationServer.ABlackholedAddressEndsAtTheUrlClock @ fetch-canceled-dial-freed' \
    '  d->guard--;
  dial_settle(d);
}' \
    '  d->guard--;
}'

# The dialer's own clock: a dial ends at the URL clock of the fetch that made
# it, so a client that joined it late does not extend it.
plant fetch-dial-unbounded src/server/revocation.c testRevocation_server \
  'RevocationServer.ADialIsEndedByTheClockOfTheFetchThatMadeIt @ fetch-dial-unbounded' \
    '  o.dial_ms = lf->url_ms;' \
    '  o.dial_ms = 3600000;'

# S7b review: the PHA wait stops the clocks of a request body in progress.
plant pha-body-clock-runs src/session/pha.c testPha_session \
  'PhaSession.ARequestBodyInProgressIsNotFailedByTheWait @ pha-body-clock-runs' \
    '  ghsrv_engine_hold_input(s->engine, t, 1);' \
    '  (void)t;'

# S7b review: every answer of `net` and `tls` to a post-handshake question is
# mapped as D-S7-9 says.
plant pha-map-limit src/driver/driver.c testPha \
  'Pha.AQuestionPastTheConnectionsCountIsALimit @ pha-limit-mapped' \
    '  case GTLS_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
  case GTLS_ERR_FAILED:' \
    '  case GTLS_ERR_LIMIT:
    return GHSRV_ERR_IO;
  case GTLS_ERR_FAILED:'

plant pha-map-limit-table src/driver/driver.c testPha \
  'PhaResult.EveryAnswerIsMapped @ pha-map-limit' \
    '  case GTLS_ERR_LIMIT:
    return GHSRV_ERR_LIMIT;
  case GTLS_ERR_FAILED:' \
    '  case GTLS_ERR_LIMIT:
    return GHSRV_ERR_INVALID;
  case GTLS_ERR_FAILED:'

plant pha-map-closed src/driver/driver.c testPha \
  'PhaResult.EveryAnswerIsMapped @ pha-map-closed' \
    '  case GTLS_ERR_FAILED:
  case GTLS_ERR_CLOSED:
    return GHSRV_ERR_CANCELLED;' \
    '  case GTLS_ERR_FAILED:
    return GHSRV_ERR_CANCELLED;
  case GTLS_ERR_CLOSED:
    return GHSRV_ERR_IO;'

plant pha-map-oom src/driver/driver.c testPha \
  'PhaResult.EveryAnswerIsMapped @ pha-map-oom' \
    '  case GTLS_ERR_OOM:
    return GHSRV_ERR_OOM;
  default:' \
    '  case GTLS_ERR_OOM:
    return GHSRV_ERR_IO;
  default:'

plant pha-map-net-io src/driver/driver.c testPha \
  'PhaResult.EveryAnswerIsMapped @ pha-map-net-io' \
    '  if (nr != GNIO_OK) {
    return GHSRV_ERR_IO;
  }' \
    '  if (nr != GNIO_OK) {
    return GHSRV_ERR_INVALID;
  }'

# S7b review: the OOM arms of the fetcher's wiring give back what they took.
plant fetch-oom-nothing-held-dial src/server/revocation.c testRevocation_server \
  'RevocationServer.MemoryRefusedAtEveryPointOfAFetchLeavesNothingHeld @ fetch-oom-nothing-held' \
    '    dial_unlink(d);
    gcu_allocator_free(lf->rev->budget_alloc, d);
    return r == GNIO_ERR_OOM' \
    '    dial_unlink(d);
    return r == GNIO_ERR_OOM'

plant fetch-oom-nothing-held-loop src/server/revocation.c testRevocation_server \
  'RevocationServer.MemoryRefusedAtEveryPointOfAFetchLeavesNothingHeld @ fetch-oom-nothing-held' \
    '  if (ghsrv_fetch_create(&fc, &lf->core) != GHSRV_OK) {
    gcu_allocator_free(rev->budget_alloc, lf);
    return NULL;' \
    '  if (ghsrv_fetch_create(&fc, &lf->core) != GHSRV_OK) {
    return NULL;'

# S7b review: the allocation sweep's accounting sees a record that is not given
# back (the answer's new record holds the one it replaces).
plant pha-record-leaked src/driver/driver.c testPha \
  'Pha.MemoryRefusedAtEveryPointOfAQuestionLeavesNothingHeld @ pha-oom-nothing-held' \
    '    ghsrv_tls_record_chain(fresh, d->tls);
    hold_tls(d, fresh);' \
    '    hold_tls(d, fresh);'

# S7b review: the default bound on what is held behind a question reaches the session.
plant pha-default-bound-wired src/core/settings.c testPha \
  'Pha.MoreThanTheDefaultBoundBehindTheQuestionEndsTheConnection @ pha-default-bound-wired' \
    'X(7, pha_max_buffered_bytes, GHSRV_DEFAULT_PHA_MAX_BUFFERED_BYTES)' \
    'X(7, pha_max_buffered_bytes, ((size_t)1 << 20))'

# ---- TLS early data ----------------------------------------------------------------

# A store larger than 2^24 entries accepted.
plant early-store-cap src/core/settings.c testLimits \
  'Limits.ValidateBoundsTheEarlyStore @ early-store-cap' \
    'limits->early_store_max_entries > GHSRV_EARLY_STORE_MAX' \
    'limits->early_store_max_entries > SIZE_MAX'

# A ticket taken twice.
plant early-ticket-twice src/early/store.c testEarly_store \
  'EarlyStore.ATicketIsTakenOnce @ early-ticket-once' \
    '  } else if (holds(store, id)) {' \
    '  } else if (holds(store, id) && 0) {'

# A new store that takes early data at once.
plant early-startup-accepts src/early/store.c testEarly_store \
  'EarlyStore.ANewStoreTakesNothingForRSeconds @ early-startup-refused' \
    '  s->forgotten = now;
' \
    '  s->forgotten = INT64_MIN;
'

# An entry kept one window, not two.
plant early-window-short src/early/store.c testEarly_store \
  'EarlyStore.AnEntryIsKeptTwiceTheWindowAndTwoSeconds @ early-retention' \
    '  return 2 * (uint64_t)s->window_s + 2;' \
    '  return (uint64_t)s->window_s + 2;'

# An entry kept as long as a ticket lives.
plant early-window-lifetime src/early/store.c testEarly_store \
  'EarlyStore.AnEntryIsKeptTwiceTheWindowAndTwoSeconds @ early-retention-ends' \
    '  while (s->count > 0 && !within(s, s->entries[s->heap[0]].first, now)) {' \
    '  while (s->count > 0 && !within(s, s->entries[s->heap[0]].first, now) &&
      now - s->entries[s->heap[0]].first >= (int64_t)GTLS_TICKET_LIFETIME_MAX) {'

# A later, narrower window lowers the retention.
plant early-window-lowered-on-reload src/early/store.c testEarly_store \
  'EarlyStore.TheWindowIsNeverLowered @ early-window-kept' \
    '  if (window_of(window_s) > store->window_s) {' \
    '  if (window_of(window_s) != store->window_s) {'

# A full store makes room by forgetting.
plant early-store-evicts src/early/store.c testEarly_store \
  'EarlyStore.AFullStoreRefusesAndForgetsNothing @ early-full' \
    '  expire(store, now);
' \
    '  expire(store, store->count >= store->max ? INT64_MAX : now);
'

# No memory for an entry, and the offer taken unrecorded.
plant early-full-oom-accepts src/early/store.c testEarly_store \
  'EarlyStore.MemoryRefusedAtAnyPointRefusesTheOffer @ early-oom-refused' \
    '    verdict = GHSRV_EARLY_STORE_FULL;
' \
    '    verdict = GHSRV_EARLY_STORE_ACCEPTED;
'

# What has expired keeps its place.
plant early-expired-live src/early/store.c testEarly_store \
  'EarlyStore.AFullStoreRefusesAndForgetsNothing @ early-expired-is-room' \
    '  while (s->count > 0 && !within(' \
    '  while (0 && !within('

# A clock set back replays what was forgotten.
plant early-store-clock-back src/early/store.c testEarly_store \
  'EarlyStore.AClockSetBackDoesNotReplayAForgottenTicket @ early-clock-back' \
    '  if (within(store, store->forgotten, now)) {' \
    '  if (store->forgotten == store->created &&
      within(store, store->forgotten, now)) {'

# Forgetting leaves no trace, so a wider window replays.
plant early-window-raised-accepts src/early/store.c testEarly_store \
  'EarlyStore.AWiderWindowDoesNotMakeAForgottenTicketNew @ early-forgotten-refused' \
    '      s->forgotten = e->first;
' \
    '      s->forgotten = s->created;
'

# Only the first thing forgotten is remembered.
plant early-forgotten-latest src/early/store.c testEarly_store \
  'EarlyStore.NeverTakesATicketAgainWhileItsClientHelloIsFresh @ early-model' \
    '    if (e->first > s->forgotten) {' \
    '    if (e->first > s->forgotten && s->forgotten == s->created) {'

# A clock that jumped ahead refuses for as long as it jumped.
plant early-jump-refused src/early/store.c testEarly_store \
  'EarlyStore.AClockThatJumpedAheadAndBackIsNotRefusedForTheJump @ early-jump-recovers' \
    '      s->forgotten = e->first;
' \
    '      s->forgotten = now;
'

# Entries aged by the system clock, not by the time offered.
plant early-store-clock-realtime src/early/store.c testEarly_store \
  'EarlyStore.AnEntryIsKeptTwiceTheWindowAndTwoSeconds @ early-retention-ends' \
    '#include <string.h>
' \
    '#include <string.h>
#include <time.h>
' \
    '  e->first = now;
' \
    '  e->first = (int64_t)time(NULL) + 0 * now;
'

# The heap not ordered as entries arrive.
plant early-heap-push src/early/store.c testEarly_store \
  'EarlyStore.ExpiryTakesTheEarliestFirstUseWhateverTheOrder @ early-heap-order' \
    '  while (at > 0 && earlier(s, at, (at - 1) / 2)) {' \
    '  while (0 && earlier(s, at, (at - 1) / 2)) {'

# The heap not ordered as entries leave.
plant early-heap-pop src/early/store.c testEarly_store \
  'EarlyStore.ExpiryTakesTheEarliestFirstUseWhateverTheOrder @ early-heap-order' \
    '    if (a < left && earlier(s, a, least)) {' \
    '    if (0 && earlier(s, a, least)) {'

# An `Early-Data` of 0 believed to mean not early.
plant early-field-zero-believed-not-early src/early/policy.c testEarly_policy \
  'EarlyPolicy.AnyInstanceOfTheFieldCountsAndNothingElseDoes @ early-field-counts' \
    '    if (at == f->name_len) {' \
    '    if (at == f->name_len && f->value_len == 1 && f->value[0] == '\''1'\'') {'

# Two instances of `Early-Data` cancelling.
plant early-field-instances src/early/policy.c testEarly_policy \
  'EarlyPolicy.AnyInstanceOfTheFieldCountsAndNothingElseDoes @ early-field-counts' \
    '    if (at == f->name_len) {
      return 1;
    }
  }
  return 0;' \
    '    if (at == f->name_len) {
      seen ^= 1;
    }
  }
  return seen;' \
    '  static const char name[] = "early-data";
' \
    '  static const char name[] = "early-data";
  int seen = 0;
'

# The field's name matched by its case.
plant early-field-case src/early/policy.c testEarly_policy \
  'EarlyPolicy.AnyInstanceOfTheFieldCountsAndNothingElseDoes @ early-field-counts' \
    '(c >= '\''A'\'' && c <= '\''Z'\'' ? ' \
    '(0 ? '

# A `Connection` token read as the field.
plant early-field-via-connection src/early/policy.c testEarly_policy \
  'EarlyPolicy.AnyInstanceOfTheFieldCountsAndNothingElseDoes @ early-field-only' \
    '    if (f->name_len != sizeof name - 1) {' \
    '    if (f->name_len == 10 && f->value_len == 10) {
      return 1;
    }
    if (f->name_len != sizeof name - 1) {'

# Every request classified, early or not.
plant early-classify-all src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-asked' \
    '  if (!forwarded && !by_transport) {
    return d;' \
    '  if (!forwarded && !by_transport) {
    if (classify != NULL) {
      (void)classify(user, head);
    }
    return d;'

# A request that has waited already classified.
plant early-classify-after-wait src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-asked' \
    '  if (!forwarded && handshake_complete) {' \
    '  if (!forwarded && handshake_complete && classify == NULL) {'

# A request classified twice.
plant early-classify-twice src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-asked' \
    '  const GHSRV_EarlyClass cls =
      classify != NULL ? classify(user, head) : GHSRV_EARLY_DEFER;' \
    '  if (classify != NULL) {
    (void)classify(user, head);
  }
  const GHSRV_EarlyClass cls =
      classify != NULL ? classify(user, head) : GHSRV_EARLY_DEFER;'

# A safe method taken for a safe resource.
plant early-safe-by-method src/early/policy.c testEarly_policy \
  'EarlyPolicy.WithoutAClassifierNothingRunsEarly @ early-default-defer' \
    '  const GHSRV_EarlyClass cls =
      classify != NULL ? classify(user, head) : GHSRV_EARLY_DEFER;' \
    '  const GHSRV_EarlyClass cls = classify != NULL ? classify(user, head)
      : head->method[0] == '\''G'\'' ? GHSRV_EARLY_SAFE
                               : GHSRV_EARLY_DEFER;'

# A refused resource held instead of answered 425.
plant early-refuse-not-425 src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-table' \
    '  } else if (forwarded || cls == GHSRV_EARLY_REFUSE) {' \
    '  } else if (forwarded) {'

# A forwarded early request held until the handshake.
plant early-field-defer-waits src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-table' \
    '  } else if (forwarded || cls == GHSRV_EARLY_REFUSE) {' \
    '  } else if (cls == GHSRV_EARLY_REFUSE) {'

# 425 for a request that was not early.
plant early-425-outside src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-table' \
    '  if (!forwarded && !by_transport) {
    return d;' \
    '  if (!forwarded && !by_transport) {
    if (classify != NULL && classify(user, head) == GHSRV_EARLY_REFUSE) {
      d.action = GHSRV_EARLY_TOO_EARLY;
    }
    return d;'

# A forwarded request told it ran before the handshake.
plant early-mark-forwarded src/early/policy.c testEarly_policy \
  'EarlyPolicy.EveryRowOfTheTable @ early-mark' \
    '    d.mark = forwarded ? GHSRV_EARLY_FORWARDED : GHSRV_EARLY_BEFORE_HANDSHAKE;' \
    '    d.mark = GHSRV_EARLY_BEFORE_HANDSHAKE;'

# A 425 a cache could keep.
plant early-425-cacheable src/engine/h1.c testH1_engine \
  'H1TooEarly.ARequestIsAnswered425AndTheConnectionKept @ early-425-response' \
    '      out_str(h, "Content-Length: 0\r\n") &&
      (!closing' \
    '      out_str(h, "Cache-Control: max-age=60\r\nContent-Length: 0\r\n") &&
      (!closing'

# A 425 that closes a connection it could keep.
plant early-425-drops-connection src/engine/h1.c testH1_engine \
  'H1TooEarly.ARequestIsAnswered425AndTheConnectionKept @ early-425-keeps' \
    '  const int closing = h->x.request_close' \
    '  const int closing = 1 || h->x.request_close'

# A 425 without the listener's policy.
plant early-425-no-hsts src/engine/h1.c testH1_engine \
  'H1TooEarly.ItCarriesThePolicyAsOtherResponsesDo @ early-425-hsts' \
    'put_date(h) && put_sts(h, 425) &&' \
    'put_date(h) &&'

# Content discarded no longer, and read as what follows.
plant early-425-no-drain src/engine/h1.c testH1_engine \
  'H1TooEarly.ContentStillToComeIsDiscarded @ early-425-drains' \
    '  h->x.closing = closing;
  // Which also times' \
    '  h->x.closing = closing;
  h->x.st.content_complete = 1;
  // Which also times'

# A connection kept that cannot be.
plant early-425-never-closes src/engine/h1.c testH1_engine \
  'H1TooEarly.ARequestThatCannotBeKeptClosesAfterIt @ early-425-closes' \
    '      expect == GHSRV_EXPECT_CLOSE_AFTER || must_close_for_body(h);
  const size_t before' \
    '      0;
  (void)expect;
  const size_t before'

# A 425 that needs memory.
plant early-425-needs-memory src/engine/h1.c testH1_engine \
  'H1TooEarly.The425IsWrittenWithNoMemory @ early-425-no-memory' \
    '  h->own_write = 1;
  const int ok = put_status_line(h, 425)' \
    '  h->own_write = 0;
  const int ok = put_status_line(h, 425)'

# A 425 after the response's head.
plant early-425-after-head src/engine/h1.c testH1_engine \
  'H1TooEarly.RefusesWhatIsNotAnUnansweredExchange @ early-425-after-head' \
    'h->x.cancelled ||
      h->x.wr != H1_WRITE_NONE) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  ghsrv_engine_count_refusal(engine, GHSRV_REFUSE_TOO_EARLY);
  GHSRV_MessageInfo request;' \
    'h->x.cancelled) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  ghsrv_engine_count_refusal(engine, GHSRV_REFUSE_TOO_EARLY);
  GHSRV_MessageInfo request;'

# A 425 counted against the peer.
plant early-425-counted src/engine/h2.c testH2_engine \
  'H2TooEarly.ManyOfThemDoNotEndTheConnection @ early-425-h2-counted' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        1);'

# A 425 under this end's bound on its refusals.
plant early-425-pressure src/engine/h2.c testH2_engine \
  'H2TooEarly.ManyOfThemDoNotEndTheConnection @ early-425-h2-counted' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);
    pressure_refused(h);'

# A request still arriving left open after its 425.
plant early-425-h2-open src/engine/h2.c testH2_engine \
  'H2TooEarly.ARequestIsAnswered425OnItsStreamAlone @ early-425-h2-incomplete-open' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);' \
    '    (void)answer(h, s->id, 425, 1, s->https, 0);'

# A 425 that leaves an event behind.
plant early-425-h2-event src/engine/h2.c testH2_engine \
  'H2TooEarly.ARequestIsAnswered425OnItsStreamAlone @ early-425-h2-event' \
    '  stream_drop(h, s);
  return settled(h, exchange, GHSRV_OK);
}

static GHSRV_Result h2_respond(' \
    '  stream_cancel(h, s, GHSRV_CANCEL_REFUSED);
  return settled(h, exchange, GHSRV_OK);
}

static GHSRV_Result h2_respond('

# A 425 after an HTTP/2 response's head.
plant early-425-h2-after-head src/engine/h2.c testH2_engine \
  'H2TooEarly.ARequestIsAnswered425OnItsStreamAlone @ early-425-h2-after-head' \
    '  if (s == NULL || s->cancelled || s->responded) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // RFC 8470' \
    '  if (s == NULL || s->cancelled) {
    return GHSRV_ERR_INVALID;
  }
  engine->now_ms = now_ms;
  tell_time(h, now_ms);
  if (ghttp_h2_conn_stream_is_active(h->codec, s->id)) {
    // RFC 8470'

# An unsafe request run before the handshake.
plant early-unsafe-before-handshake src/session/session.c testEarly_session \
  'EarlySession.AnUnsafeRequestWaitsForTheHandshake @ early-held-before' \
    '  if (r->held) {
    // Nothing is said' \
    '  if (r->held && early.mark == GHSRV_EARLY_NONE) {
    // Nothing is said'

# A held request the server does not count.
plant early-held-uncounted src/session/session.c testEarly_session \
  'EarlySession.AnUnsafeRequestWaitsForTheHandshake @ early-held-counted' \
    '  if (s->config.requests_live != NULL) {
    r->live_count' \
    '  if (!r->held && s->config.requests_live != NULL) {
    r->live_count'

# A held request never handed over.
plant early-held-never-released src/session/session.c testEarly_session \
  'EarlySession.AnUnsafeRequestWaitsForTheHandshake @ early-held-released' \
    '  r->held = 0;
  // Attaching' \
    '  if (r->held) {
    return;
  }
  // Attaching'

# A held request handed over at every completion.
plant early-held-dispatched-twice src/session/session.c testEarly_session \
  'EarlySession.AnUnsafeRequestWaitsForTheHandshake @ early-held-twice' \
    '  if (s == NULL || !s->early_window) {
    return;' \
    '  if (s == NULL) {
    return;' \
    '  r->held = 0;
  // Attaching' \
    '  // Attaching'

# A held request handed over by a connection that failed.
plant early-held-dispatched-on-fail src/session/session.c testEarly_session \
  'EarlySession.AHandshakeThatFailsDispatchesNothingHeld @ early-held-failed' \
    '    // No handler was given the other reference.
    ghsrv_request_release(r);' \
    '    s->config.handler(r, s->config.handler_user);'

# A dropped held request never freed.
plant early-held-leaked src/session/session.c testEarly_session \
  'EarlySession.AHandshakeThatFailsDispatchesNothingHeld @ early-held-leak' \
    '    // No handler was given the other reference.
    ghsrv_request_release(r);' \
    '    // No handler was given the other reference.'

# Held requests handed over newest first.
plant early-held-out-of-order src/session/session.c testEarly_session \
  'EarlySession.HeldStreamsAreReleasedInArrivalOrder @ early-held-order' \
    '  for (size_t i = live_index(s, after + 1); i < s->live_count; i++) {
    if (s->live[i]->held) {' \
    '  for (size_t i = s->live_count; i-- > 0;) {
    if (s->live[i]->held && s->live[i]->exchange != after) {'

# A held request told to send its content.
plant early-held-100 src/session/session.c testEarly_session \
  'EarlySession.AHeldRequestIsNotToldToContinue @ early-held-no-100' \
    '    count(s->config.early_deferred);
    return;' \
    '    count(s->config.early_deferred);
    (void)ghsrv_engine_consume(s->engine, now(s), ev->exchange, 0);
    return;'

# A request refused too early is not counted.
plant early-425-uncounted src/session/session.c testEarly_session \
  'EarlySession.ARefusedResourceIsAnswered425 @ early-held-425-count' \
    '    count(s->config.early_refused);
' \
    ''

# A request refused too early is left in place.
plant early-425-not-answered src/session/session.c testEarly_session \
  'EarlySession.ARefusedResourceIsAnswered425 @ early-held-425' \
    '  if (s->engine->ops->too_early(s->engine, now(s), exchange) != GHSRV_OK) {' \
    '  if (s->engine->ops->out_of_memory(s->engine, now(s), exchange) != GHSRV_OK) {'

# Nothing forwarded is refused without a window.
plant early-held-forwarded src/session/session.c testEarly_session \
  'EarlySession.AForwardedEarlyRequestIsNeverHeld @ early-held-forwarded' \
    '  const GHSRV_EarlyDecision early = ghsrv_early_policy(&r->head,' \
    '  const GHSRV_EarlyDecision early = !s->early_window && !s->engine->head_early
      ? (GHSRV_EarlyDecision){GHSRV_EARLY_DISPATCH, GHSRV_EARLY_NONE}
      : ghsrv_early_policy(&r->head,'

# The application asked before the budget has refused.
plant early-classify-before-refusals src/session/session.c testEarly_session \
  'EarlySession.TheBudgetRefusesBeforeTheClassifierIsAsked @ early-held-pressed-unasked' \
    'static void on_head(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
' \
    'static void on_head(GHSRV_Session * s, const GHSRV_EngineEvent * ev) {
  if (s->config.early_classify != NULL) {
    (void)s->config.early_classify(s->config.early_user, ev->request);
  }
'

# Only a head that began early is early over HTTP/1.1.
plant early-partial-unmarked src/engine/h1.c testEarly_session \
  'EarlySession.AHeadWithAnyOctetEarlyIsEarly @ early-mark-partial' \
    '  h->e->head_early = h->head_early;
' \
    '  h->e->head_early = h->head_early && h->e->input_early;
'

# A field block that began early forgotten.
plant early-partial-unmarked-h2 src/engine/h2.c testEarly_session \
  'EarlySession.AnH2FieldBlockWithAnyOctetEarlyIsEarly @ early-mark-h2-partial' \
    'h->e->input_early || h->early_unit;' \
    'h->e->input_early;'

# Every request after an early one marked.
plant early-mark-sticky src/session/session.c testEarly_session \
  'EarlySession.ARequestAfterTheEarlyOnesIsNotMarked @ early-mark-after' \
    '    s->engine->input_early = early;
' \
    '    s->engine->input_early |= early;
'

# Early and later octets fed to the engine together.
plant early-mark-mixed src/session/session.c testEarly_session \
  'EarlySession.WhatFollowsDiscardedEarlyContentIsNotEarly @ early-mark-mixed' \
    '    const size_t offered = early ? s->early_left : s->in_len;' \
    '    const size_t offered = s->in_len;'

# Early octets taken after ordinary ones.
plant early-mark-order src/session/session.c testEarly_session \
  'EarlySession.EarlyOctetsCannotFollowOthers @ early-mark-order' \
    '  s->past_early |= len > 0;
' \
    ''

# The client asked before the handshake is done.
plant early-pha-in-window src/session/pha.c testEarly_session \
  'EarlySession.AskingTheClientWaitsForTheHandshake @ early-pha-early' \
    '  if (!s->early_window) {
    GHSRV_Result k' \
    '  {
    GHSRV_Result k'

# A question held for the handshake never put.
plant early-pha-never-asked src/session/session.c testEarly_session \
  'EarlySession.AskingTheClientWaitsForTheHandshake @ early-pha-asked' \
    '    ghsrv_sess_pha_start_deferred(s);
' \
    ''

# The client's time running from the request.
plant early-pha-clock src/session/pha.c testEarly_session \
  'EarlySession.AskingTheClientWaitsForTheHandshake @ early-pha-deadline' \
    '  s->pha_deferred = 0;
  s->pha_deadline = answer_by(s, ghsrv_sess_now(s));' \
    '  s->pha_deferred = 0;
  s->pha_deadline = answer_by(s, 0);'

# A question that could not be put left waiting.
plant early-pha-refusal-lost src/session/pha.c testEarly_session \
  'EarlySession.AQuestionThatCannotBeAskedIsReported @ early-pha-refused' \
    '    if (c != NULL) {
      ghsrv_call_complete(c, k);
    }
    return;
  }
  s->pha_deferred' \
    '    (void)c;
    return;
  }
  s->pha_deferred'

# A question put for a request that is gone.
plant early-pha-gone src/session/pha.c testEarly_session \
  'EarlySession.AQuestionNeverPutIsNotWaitedFor @ early-pha-gone' \
    '    // Never put to the client, so there is no answer to wait for.
    (void)clear(s);
' \
    ''

# A held WebSocket handshake's end read as the tunnel's.
plant early-held-ws-ended src/session/session.c testEarly_session \
  'EarlySession.AHeldTunnelKeepsWhatItsStreamCarried @ early-held-tunnel-open' \
    '  const int ended = r->content_end;
  hand_over(s, r);' \
    '  hand_over(s, r);
  r = find(s, exchange);
  const int ended = r != NULL && r->content_end;'

# What a held tunnel's stream carried dropped.
plant early-held-tunnel-lost src/session/session.c testEarly_session \
  'EarlySession.AHeldTunnelKeepsWhatItsStreamCarried @ early-held-tunnel-octets' \
    '    const int taken = ghsrv_sessws_on_body(s, r, &ev);' \
    '    const int taken = 1;'

# The tunnel bound not asked again at release.
plant early-held-ws-full src/session/session.c testEarly_session \
  'EarlySession.AHeldTunnelIsRefusedWhenTheyAreFullAtRelease @ early-held-ws-full' \
    '  if (ws && ghsrv_sessws_full(s)) {' \
    '  if (0) {'

# Early data the driver does not take.
plant early-driver-no-member src/driver/driver.c testEarly_driver \
  'EarlyDriver.ASafeRequestRunsInTheWindowAndItsResponseWaits @ early-driver-runs' \
    '  h.on_early_data = on_early_data;
' \
    ''

# No session made for the first early bytes.
plant early-no-session-input src/driver/driver.c testEarly_driver \
  'EarlyDriver.ASafeRequestRunsInTheWindowAndItsResponseWaits @ early-driver-runs' \
    '  if (d->session != NULL && !d->ended) {
    if (ghsrv_session_early_input' \
    '  if (d->session != NULL && !d->ended && !d->early_window) {
    if (ghsrv_session_early_input'

# A write tried in the window.
plant early-output-in-window src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheSessionsClockStandsStillInTheWindow @ early-output-ticks' \
    '  if (d->ended || s == NULL || d->staged || d->early_window) {' \
    '  if (d->ended || s == NULL || d->staged) {'

# A session that does not know it is in a window.
plant early-driver-no-window src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnUnsafeRequestIsHandedOverAtTheHandshakesEnd @ early-driver-held' \
    '  if (d->early_window) {
    ghsrv_session_early_window(d->session);
  }
' \
    ''

# A second session made at on_open.
plant early-open-restarts src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnUnsafeRequestIsHandedOverAtTheHandshakesEnd @ early-driver-released' \
    '  if (d->early_window) {
    // Early data made the session already.' \
    '  if (d->early_window && d->session == NULL) {
    // Early data made the session already.'

# The held requests never handed over.
plant early-driver-not-released src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnUnsafeRequestIsHandedOverAtTheHandshakesEnd @ early-driver-released' \
    '  ghsrv_session_handshake_done(d->session, fresh);
' \
    ''

# The record of the first flight kept.
plant early-record-not-remade src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheTlsRecordIsMadeAgainAtTheHandshakesEnd @ early-driver-record' \
    '  ghsrv_session_handshake_done(d->session, fresh);
' \
    '  ghsrv_session_handshake_done(d->session, NULL);
'

# The handshake counted by the session's timers.
plant early-clock-not-frozen src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheSessionsClockStandsStillInTheWindow @ early-clock-frozen' \
    '  return ghsrv_driver_session_ms(
      real_ms(d), d->early_window, d->window_start_ms, d->frozen_ms);' \
    '  return real_ms(d);'

# The window's time given back at its end.
plant early-clock-jumps-after src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheSessionsClockStandsStillInTheWindow @ early-clock-frozen' \
    '  d->frozen_ms += real_ms(d) - d->window_start_ms;
' \
    ''

# The clock still standing after the window.
plant early-clock-frozen-after src/driver/driver.c testEarly_driver \
  'EarlyDriver.ATimerRunsOnAfterTheWindow @ early-clock-runs-on' \
    'real_ms(d), d->early_window, d->window_start_ms, d->frozen_ms);' \
    'real_ms(d), d->window_start_ms != 0, d->window_start_ms, d->frozen_ms);'

# A session deadline set on the connection's clock as it is.
plant early-clock-deadline-unshifted src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheSessionsClockStandsStillInTheWindow @ early-clock-deadline' \
    '    at = at > GNIO_NEVER - d->frozen_ms ? GNIO_NEVER : at + d->frozen_ms;' \
    '    at = at + 0;'

# A stop lost in the window.
plant early-stop-lost-in-window src/driver/driver.c testEarly_driver \
  'EarlyDriver.AStopInTheWindowClosesAfterTheAnswer @ early-stop-in-window' \
    '  apply_stop(d);
  ghsrv_session_handshake_done' \
    '  ghsrv_session_handshake_done'

# The drain deadline put off by the window.
plant early-stop-deadline-unshifted src/driver/driver.c testEarly_driver \
  'EarlyDriver.TheDrainDeadlineIsKeptAcrossTheWindow @ early-stop-deadline' \
    '  const uint64_t deadline = at > d->frozen_ms ? at - d->frozen_ms : 0;' \
    '  const uint64_t deadline = at;'

# Early bytes that waited fed as ordinary ones.
plant early-late-unmarked src/driver/driver.c testEarly_driver \
  'EarlyDriver.EarlyDataHeldByAPauseIsStillEarly @ early-late-marked' \
    '    if (ghsrv_session_early_input(d->session, data, len) != GHSRV_OK) {' \
    '    if ((d->early_window ? ghsrv_session_early_input(d->session, data, len)
                         : ghsrv_session_input(d->session, data, len)) !=
        GHSRV_OK) {'

# A hook given early bytes as ordinary ones.
plant early-driver-hook-early src/driver/driver.c testEarly_driver \
  'EarlyDriver.AHookWithoutTheMemberIsClosedRatherThanGivenEarlyBytes @ early-hook-unmarked' \
    '      // Through `on_data` the protocol would take them for ordinary bytes.
      (void)gone(d, gnio_conn_close(conn, GNIO_END_LOCAL));' \
    '      d->hook.on_data(conn, d->hook_ctx, data, len);'

# A hook's own member passed over.
plant early-hook-not-forwarded src/driver/driver.c testEarly_driver \
  'EarlyDriver.AHookWithTheMemberIsGivenThem @ early-hook-forwarded' \
    '    if (d->hook.on_early_data != NULL) {' \
    '    if (0) {'

# A hook's connection served as HTTP before it is open.
plant early-hook-before-open src/driver/driver.c testEarly_driver \
  'EarlyDriver.AHookWithoutTheMemberIsClosedRatherThanGivenEarlyBytes @ early-hook-no-http' \
    '    if (chosen != GHSRV_DISPATCH_H1 && chosen != GHSRV_DISPATCH_H2) {' \
    '    if (chosen != GHSRV_DISPATCH_H1 && chosen != GHSRV_DISPATCH_H2 &&
        chosen != GHSRV_DISPATCH_HOOK) {'

# An HTTP/2 connection begun early as HTTP/1.1.
plant early-h2-as-h1 src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnH2ConnectionBeginsInTheWindow @ early-driver-h2-runs' \
    '          chosen == GHSRV_DISPATCH_H2 ? GHSRV_ENGINE_HTTP2
                                      : GHSRV_ENGINE_HTTP1);' \
    '          GHSRV_ENGINE_HTTP1);'

# An accepted offer not counted.
plant early-stats-accepted src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnAcceptedOfferThatSentNothingIsCountedAtCompletion @ early-driver-accepted-empty' \
    '      ? d->config.hooks.early_accepted
' \
    '      ? NULL
'

# The first early octet does not count the offer, and the completion skips it.
plant early-driver-accepted-first-octet src/driver/driver.c testEarly_driver \
  'EarlyDriver.ASafeRequestRunsInTheWindowAndItsResponseWaits @ early-driver-accepted' \
    '      (void)gcu_atomic_size_fetch_add(d->config.hooks.early_accepted, 1);
    }
  }
  if (d->is_hook) {' \
    '      (void)0;
    }
  }
  if (d->is_hook) {'

# A refused offer not counted.
plant early-stats-rejected src/driver/driver.c testEarly_driver \
  'EarlyDriver.ARejectedOfferIsCountedAndNothingIsEarly @ early-driver-rejected' \
    '      : status == GTLS_EARLY_REJECTED ? d->config.hooks.early_rejected
' \
    '      : status == GTLS_EARLY_REJECTED ? NULL
'

# The classifier never given to a connection.
plant early-server-no-classifier src/server/server.c testEarly_server \
  'EarlyServer.TheClassifierDecidesAndTheCountsFollow @ early-server-classifier' \
    '  c.early_classify = s->early_classify;
' \
    ''

# Requests that are not early classified.
plant early-server-classify-all src/server/server.c testEarly_server \
  'EarlyServer.TheClassifierDecidesAndTheCountsFollow @ early-server-asked' \
    '  c.early_classify = s->early_classify;
  c.early_user = s->early_user;
' \
    '  c.early_classify = s->early_classify;
  c.early_user = s->early_user;
  c.handler_user = s->handler_user;
  if (s->early_classify != NULL) {
    GHSRV_RequestHead head;
    memset(&head, 0, sizeof head);
    head.target = "/";
    head.target_len = 1;
    (void)s->early_classify(s->early_user, &head);
  }
'

# The mark a handler is told lost.
plant early-server-mark-lost src/request/request.c testEarly_server \
  'EarlyServer.TheClassifierDecidesAndTheCountsFollow @ early-server-mark' \
    '  return request == NULL ? GHSRV_EARLY_NONE : request->early;' \
    '  return request == NULL ? GHSRV_EARLY_NONE : GHSRV_EARLY_NONE;'

# The counts left out of the server's.
plant early-stats-content src/server/server.c testEarly_server \
  'EarlyServer.TheClassifierDecidesAndTheCountsFollow @ early-stats-content' \
    '  st.early.requests_too_early = gcu_atomic_size_load(&server->early_too_early);
' \
    ''

# No default allowance.
plant early-config-default src/server/server.c testEarly_server \
  'EarlyServer.EnablingEarlyDataIsUnsupported @ early-config-default' \
    '  config->early_data.max_bytes = 16384;
' \
    ''

# HTTP/1.1 left out of what is taken early.
plant early-alpn-http11 src/early/gate.c testEarly_listener \
  'EarlyGate.OnlyHttpIsTakenEarly @ early-alpn-http11' \
    '{"h2", "http/1.1", "http/1.0"}' \
    '{"h2", "h2", "http/1.0"}'

# Any protocol taken early.
plant early-alpn-ignored src/early/gate.c testEarly_listener \
  'EarlyGate.OnlyHttpIsTakenEarly @ early-alpn-other' \
    '  if (!is_http(offer->alpn, offer->alpn_len)) {' \
    '  if (!is_http(offer->alpn, offer->alpn_len) && offer->size == 0) {'

# Memory pressure not asked.
plant early-over-budget src/early/gate.c testEarly_listener \
  'EarlyGate.APressedServerRefusesAndRecordsNothing @ early-over-budget' \
    '  if (g->pressed(g->user)) {' \
    '  if (g->pressed(g->user) && offer->size == 0) {'

# A pressed server records what it refuses.
plant early-over-budget-recorded src/early/gate.c testEarly_listener \
  'EarlyGate.APressedServerRefusesAndRecordsNothing @ early-over-budget-recorded' \
    '    count(g->pressure);
    return 0;' \
    '    count(g->pressure);
    if (g->store != NULL) {
      (void)ghsrv_early_store_accept(g->store, offer->ticket_id, offer->now);
    }
    return 0;'

# The application's check passed over.
plant early-check-unasked src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-asked' \
    '        g->replay_check(g->replay_user, offer) == 1;' \
    '        0;'

# Any answer but zero taken as yes.
plant early-check-any src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-only-one' \
    '        g->replay_check(g->replay_user, offer) == 1;' \
    '        g->replay_check(g->replay_user, offer) != 0;'

# The check deciding in the store's place, so that one server takes a ticket
# once at a listener with a check and again at one without.
plant early-check-replaces-store src/early/gate.c testEarly_listener \
  'EarlyGate.OneServerTakesATicketOnceWithAndWithoutACheck @ early-check-once' \
    '  switch (ghsrv_early_store_accept(' \
    '  if (g->replay_check != NULL) {
    return g->replay_check(g->replay_user, offer) == 1;
  }
  switch (ghsrv_early_store_accept('

# The same, seen over sockets: two listeners of one server.
plant early-server-check-replaces-store src/early/gate.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-once' \
    '  switch (ghsrv_early_store_accept(' \
    '  if (g->replay_check != NULL) {
    return g->replay_check(g->replay_user, offer) == 1;
  }
  switch (ghsrv_early_store_accept('

# The check's yes taken where the store said no: a replay admitted.
plant early-check-admits-replay src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-replayed' \
    '    count(g->replays);
    break;' \
    '    count(g->replays);
    return g->replay_check != NULL &&
        g->replay_check(g->replay_user, offer) == 1;'

# The same for a store that is new: early data taken in startup.
plant early-check-admits-startup src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-startup' \
    '    count(g->startup);
    break;' \
    '    count(g->startup);
    return g->replay_check != NULL &&
        g->replay_check(g->replay_user, offer) == 1;'

# The check asked before the store, and so about tickets already taken.
plant early-check-before-store src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-after-store' \
    '  switch (ghsrv_early_store_accept(' \
    '  if (g->replay_check != NULL &&
      g->replay_check(g->replay_user, offer) != 1) {
    return 0;
  }
  switch (ghsrv_early_store_accept('

# The check asked before the protocol is.
plant early-check-before-alpn src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-alpn' \
    '  if (!is_http(offer->alpn, offer->alpn_len)) {' \
    '  if (!is_http(offer->alpn, offer->alpn_len) && g->replay_check == NULL) {'

# The check asked before the pressure is.
plant early-check-before-pressure src/early/gate.c testEarly_listener \
  'EarlyGate.ASharedCheckCanOnlyRefuseWhatTheServerWouldTake @ early-check-pressed' \
    '  if (g->pressed(g->user)) {' \
    '  if (g->replay_check == NULL && g->pressed(g->user)) {'

# A startup refusal not counted.
plant early-check-startup-count src/early/gate.c testEarly_listener \
  'EarlyGate.EachReasonOfTheStoreIsCounted @ early-check-startup-count' \
    '    count(g->startup);
' \
    ''

# A replay not counted.
plant early-check-replay-count src/early/gate.c testEarly_listener \
  'EarlyGate.EachReasonOfTheStoreIsCounted @ early-check-replay-count' \
    '    count(g->replays);
' \
    ''

# A full store not counted.
plant early-check-full-count src/early/gate.c testEarly_listener \
  'EarlyGate.EachReasonOfTheStoreIsCounted @ early-check-full-count' \
    '    count(g->full);
' \
    ''

# A clock set back not counted.
plant early-check-clock-count src/early/gate.c testEarly_listener \
  'EarlyGate.EachReasonOfTheStoreIsCounted @ early-check-clock-count' \
    '    count(g->clock);
' \
    ''

# A fit listener refused.
plant early-config-accepted src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldCarryItIsAccepted @ early-config-accepted' \
    '  if (max_bytes == 0 || max_bytes > most) {' \
    '  if (max_bytes == 0 || max_bytes >= most) {'

# Early data taken on a cleartext listener.
plant early-config-cleartext src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-cleartext' \
    '  if (s == NULL) {
    return "early data needs TLS";' \
    '  if (s == NULL && max_bytes == 0) {
    return "early data needs TLS";' \
    '  const GTLS_ContextConfig * c = s->config;
  if (keys &&' \
    '  if (s == NULL) {
    return NULL;
  }
  const GTLS_ContextConfig * c = s->config;
  if (keys &&'

# No ticket keys asked of a new listener.
plant early-config-keys src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-keys' \
    '  if (keys && (c == NULL || c->ticket_key_count == 0)) {' \
    '  if (keys && c == NULL) {'

# A listener that sends no tickets taken.
plant early-config-tickets src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-tickets' \
    '  if (c->ticket_count == 0) {' \
    '  if (c->ticket_count > 100000u) {'

# A listener without TLS 1.3 taken.
plant early-config-versions src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-versions' \
    '  if (c->versions != 0 && (c->versions & GTLS_VERSION_TLS13) == 0) {' \
    '  if (c->versions == 0 && (c->versions & GTLS_VERSION_TLS13) == 0 && keys > 1) {'

# An allowance of nothing taken.
plant early-config-none src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-none' \
    '  if (max_bytes == 0 || max_bytes > most) {' \
    '  if (max_bytes > most) {'

# An allowance over the default limit taken.
plant early-config-over src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-over' \
    '  if (max_bytes == 0 || max_bytes > most) {' \
    '  if (max_bytes == 0 || max_bytes > most + 1) {'

# The settings' own limit passed over.
plant early-config-limit src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-limit' \
    '      ? c->limits->max_early_data_bytes
' \
    '      ? defaults.max_early_data_bytes
'

# A caller's own allowance let through.
plant early-config-caller src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-caller' \
    '  if (c->max_early_data != 0 || c->anti_replay != NULL) {' \
    '  if (c->anti_replay != NULL) {'

# A listener's window not told to the store.
plant early-listener-window src/server/listener.c testEarly_listener \
  'EarlyListener.AReloadIsCheckedAndItsWindowKept @ early-listener-window' \
    '      keep_window(r, config->tls);
' \
    ''

# A reload's window not told to the store.
plant early-reload-window src/server/listener.c testEarly_listener \
  'EarlyListener.AReloadIsCheckedAndItsWindowKept @ early-reload-window' \
    '    keep_window(record, settings);
' \
    ''

# A reload that must name the keys.
plant early-reload-keys src/server/listener.c testEarly_listener \
  'EarlyListener.AReloadIsCheckedAndItsWindowKept @ early-reload-keys' \
    '    why = early_problem(settings, record->early_max_bytes, 0);' \
    '    why = early_problem(settings, record->early_max_bytes, 1);'

# A reload not checked for early data.
plant early-reload-checked src/server/listener.c testEarly_listener \
  'EarlyListener.AReloadIsCheckedAndItsWindowKept @ early-reload-checked' \
    '    if (why != NULL) {
      return GHSRV_ERR_INVALID;
    }
    keep_window' \
    '    if (why == NULL) {
      (void)why;
    }
    keep_window'

# A new store that takes at once.
plant early-listen-startup src/early/store.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-startup' \
    '  s->forgotten = now;
  s->created = now;' \
    '  s->forgotten = 0;
  s->created = now;'

# A listener with no allowance in its tickets.
plant early-listen-accepted src/server/listener.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-accepted' \
    '      b->config.max_early_data = max_early;
      b->config.anti_replay = ghsrv_early_gate;' \
    '      b->config.anti_replay = NULL;'

# A store per listener.
plant early-store-per-listener src/server/server.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-shared' \
    '  if (server->early_store == NULL) {
    // The clock' \
    '  if (server->early_store == NULL || gate->user == server) {
    // The clock'

# A reload that drops early data.
plant early-reload-drops-early src/server/listener.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-reload' \
    '      record->hooks, record->hook_count, fetcher, &record->early,
      record->early_max_bytes, record->allocator);' \
    '      record->hooks, record->hook_count, fetcher, &record->early, 0,
      record->allocator);'

# A server that will not go while the store holds entries.
plant early-destroy-holds-store src/server/server.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-destroy' \
    '    ghsrv_early_store_quiesce(server->early_store);
' \
    ''

# Quiescing that keeps its memory.
plant early-quiesce-holds src/early/store.c testEarly_store \
  'EarlyStore.AQuiescedStoreHoldsNothingAndTakesNothingItForgot @ early-quiesce-holds' \
    '  gcu_allocator_free(store->allocator, store->heap);
  store->entries = NULL;' \
    '  store->entries = NULL;'

# Quiescing that forgets without remembering when.
plant early-quiesce-forgot src/early/store.c testEarly_store \
  'EarlyStore.AQuiescedStoreHoldsNothingAndTakesNothingItForgot @ early-quiesce-forgot' \
    '      store->forgotten = first;
    }
  }
  store->created' \
    '      (void)first;
    }
  }
  store->created'

# A replay taken over the wire.
plant early-listen-replay src/early/gate.c testEarly_listener \
  'EarlyListener.OneStoreServesEveryListenerAndReload @ early-listen-replay' \
    '  case GHSRV_EARLY_STORE_SEEN:
    count(g->replays);
    break;' \
    '  case GHSRV_EARLY_STORE_SEEN:
    return 1;'

# A request that must wait dispatched before the handshake.
plant early-fuzz-unsafe src/session/session.c fuzz-replay early-unsafe \
    '  if (r->held) {
    // Nothing is said' \
    '  if (r->held && early.mark == GHSRV_EARLY_NONE) {
    // Nothing is said'

# A request run early and not told so.
plant early-fuzz-unmarked src/session/session.c fuzz-replay early-unmarked \
    '  r->early = early.mark;' \
    '  r->early = GHSRV_EARLY_NONE;'

# Held requests handed over at every completion.
plant early-fuzz-twice src/session/session.c fuzz-replay early-twice \
    '    s->config.handler(r, s->config.handler_user);' \
    '    s->config.handler(r, s->config.handler_user);
    s->config.handler(r, s->config.handler_user);'

# A ticket taken twice.
plant early-fuzz-store-twice src/early/store.c fuzz-replay early-store-twice \
    '  } else if (holds(store, id)) {' \
    '  } else if (holds(store, id) && 0) {'

# The store grown past its capacity.
plant early-fuzz-store-cap src/early/store.c fuzz-replay early-store-cap \
    '  } else if (store->count >= store->max || !grow(store)) {' \
    '  } else if (!grow(store)) {' \
    '  if (room > s->max) {
    room = s->max;
  }
' \
    ''

# A held request never given back.
plant early-fuzz-leak src/session/session.c fuzz-replay early-leak \
    '    // No handler was given the other reference.
    ghsrv_request_release(r);' \
    '    // No handler was given the other reference.'

# A window whose requests have no TLS record.
plant early-driver-identity src/driver/driver.c testEarly_driver \
  'EarlyDriver.AResumedClientIdentityIsOnAnEarlyRequest @ early-driver-identity' \
    '    } else if (read_tls(d, conn)) {
      d->early_window = 1;' \
    '    } else if (d->has_cert == 0) {
      d->early_window = 1;'

# A held request let past the certificate check.
plant early-driver-misdirected src/driver/driver.c testEarly_driver \
  'EarlyDriver.AnEarlyRequestForAnotherNameIs421 @ early-driver-misdirected' \
    '  if (!ghsrv_authority_served(' \
    '  if (!d->early_window && !ghsrv_authority_served('

# An unsafe request run for a replayed flight.
plant early-replay-safe-only src/early/policy.c testEarly_driver \
  'EarlyDriver.AReplayedFlightRunsOnlyWhatIsSafe @ early-replay-safe-only' \
    '    d.action = GHSRV_EARLY_HOLD;' \
    '    d.action = GHSRV_EARLY_DISPATCH;'

# A refusal for pressure taken anyway.
plant early-pressed-refused src/early/gate.c testEarly_driver \
  'EarlyDriver.APressedServerRefusesAndTheResendIsServed @ early-pressed-refused' \
    '    count(g->pressure);
    return 0;' \
    '    count(g->pressure);
    return 1;'

# A held request the bound does not count.
plant early-held-bound src/engine/h2.c testEarly_session \
  'EarlySession.HeldRequestsAreWithinTheDispatchBound @ early-held-bound' \
    '  if (h->stream_count >= h->e->limits.h2_max_dispatched_streams) {' \
    '  if (h->stream_count > h->e->limits.h2_max_dispatched_streams) {' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_concurrent_streams = (uint32_t)l->h2_max_dispatched_streams + 1u;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams;' \
    '  cl->max_streams = (uint32_t)l->h2_max_dispatched_streams + 1u;'

# A 425 counted as a refusal.
plant early-425-many src/engine/h2.c testEarly_session \
  'EarlySession.ManyTooEarlyAnswersDoNotEndTheConnection @ early-425-many' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        0);' \
    '    (void)answer(h, s->id, 425, s->st.content_complete && !s->is_connect, s->https,
        1);'

# A client told nothing when its request cannot be made.
plant early-oom-outcome src/session/session.c testEarly_session \
  'EarlySession.EveryAllocationFailingEndsInAKnownWay @ early-oom-outcome' \
    '    // memory, as the engine tells it when the engine itself is.
    refuse_reported(s, ev, GHSRV_REFUSE_OUT_OF_MEMORY, answer_out_of_memory);
' \
    '    // memory, as the engine tells it when the engine itself is.
'

# A request kept when the session goes.
plant early-oom-leak src/session/session.c testEarly_session \
  'EarlySession.EveryAllocationFailingEndsInAKnownWay @ early-oom-leak' \
    '    ghsrv_request_library_release(r);
    ghsrv_request_release(r);
    count(s->config.early_refused);' \
    '    ghsrv_request_library_release(r);
    count(s->config.early_refused);'

# A ticket given more than the listener allows.
plant early-listen-allowance src/server/listener.c testEarly_listener \
  'EarlyListener.TicketsCarryTheListenersAllowance @ early-listen-allowance' \
    '      b->config.max_early_data = max_early;' \
    '      b->config.max_early_data = 16384;'

# A safe route left to wait.
plant echo-early-safe-deferred examples/echo.h testEarly_server \
  'EarlyServer.TheEchoRoutesSayWhatRanAndHow @ echo-early-safe' \
    '  if (echo_target_is(head, "/early/safe") ||
      echo_target_is(head, "/early/state")' \
    '  if (echo_target_is(head, "/early/state")'

# Every route declared safe.
plant echo-early-all-safe examples/echo.h testEarly_server \
  'EarlyServer.TheEchoRoutesSayWhatRanAndHow @ echo-early-unsafe' \
    '  return GHSRV_EARLY_DEFER;
}' \
    '  return GHSRV_EARLY_SAFE;
}'

# The state route without the TLS version.
plant echo-early-state-short examples/echo.h testEarly_server \
  'EarlyServer.TheEchoRoutesSayWhatRanAndHow @ echo-early-state' \
    '    echo_text(body, sizeof body, &n, "tls", tls == NULL ? "none" : version);
' \
    '    (void)version;
'

# A route's run counted as another's.
plant echo-early-count-mixed examples/echo.h testEarly_server \
  'EarlyServer.TheEchoRoutesSayWhatRanAndHow @ echo-early-count' \
    '    (void)gcu_atomic_size_fetch_add(&runs[ECHO_EARLY_UNSAFE], 1);' \
    '    (void)gcu_atomic_size_fetch_add(&runs[ECHO_EARLY_SAFE], 1);'

# ---- Early data: what two reviews of it found ------------------------------

# A held upgrade's content dropped at its release.
plant early-held-upgrade-content src/session/session.c testEarly_session \
  'EarlySession.AHeldUpgradeKeepsItsContent @ early-held-upgrade-content' \
    '    if (!taken && r != NULL) {' \
    '    if (!taken && r != NULL && 0) {'

# The frame the boundary cut finished in the same read as what follows it.
plant early-mark-h2-stale src/engine/h2.c testEarly_session \
  'EarlySession.AnH2RequestAfterAFrameTheBoundaryCutIsNotEarly @ early-mark-h2-stale' \
    '    const size_t most = h->early_unit && !e->input_early && used < len' \
    '    const size_t most = 0 && used < len'

# The block the boundary cut forgotten.
plant early-mark-h2-split-unmarked src/engine/h2.c testEarly_session \
  'EarlySession.AnH2RequestTheBoundaryCutsIsEarlyAndTheNextIsNot @ early-mark-h2-split' \
    'h->e->input_early || h->early_unit;' \
    'h->e->input_early;'

# An empty line taken for the request's first octet.
plant early-mark-h1-empty-line src/engine/h1.c testEarly_session \
  'EarlySession.AnEmptyLineInEarlyDataDoesNotMarkTheRequestAfterIt @ early-mark-h1-empty-line' \
    '        if (data[i] != '\''\r'\'' && data[i] != '\''\n'\'') {' \
    '        if (1) {'

# A request after an empty line never early.
plant early-mark-h1-after-line src/engine/h1.c testEarly_session \
  'EarlySession.AnEmptyLineInEarlyDataDoesNotMarkTheRequestAfterIt @ early-mark-h1-after-line' \
    '          h->head_early = e->input_early;' \
    '          h->head_early = e->input_early && i == used_total;'

# An HTTP/1.1 tunnel read in the window.
plant early-ws-held-h1 src/session/session_ws.c testEarly_session \
  'EarlySession.TunnelOctetsAreReadOnlyOnceTheHandshakeHasCompleted @ early-ws-held-h1' \
    'if (!s->early_window && s->ws_upgraded && ghsrv_ws_wants_read(ws) &&' \
    'if (s->ws_upgraded && ghsrv_ws_wants_read(ws) &&'

# An HTTP/2 tunnel read in the window.
plant early-ws-held-h2 src/session/session_ws.c testEarly_session \
  'EarlySession.TunnelOctetsAreReadOnlyOnceTheHandshakeHasCompleted @ early-ws-held-h2' \
    'if (!s->early_window && ghsrv_ws_wants_read(ws) &&' \
    'if (ghsrv_ws_wants_read(ws) &&'

# What a tunnel was given in the window never read.
plant early-ws-never-released src/session/session.c testEarly_session \
  'EarlySession.TunnelOctetsAreReadOnlyOnceTheHandshakeHasCompleted @ early-ws-released' \
    '  ghsrv_sessws_window_ended(s);
' \
    ''

# An HTTP/1.1 tunnel's end read in the window.
plant early-ws-end-h1 src/session/session_ws.c testEarly_session \
  'EarlySession.ATunnelsEndIsReadOnlyOnceTheHandshakeHasCompleted @ early-ws-end-h1' \
    'if (!s->early_window && s->ws_upgraded && s->input_ended &&' \
    'if (s->ws_upgraded && s->input_ended &&'

# An HTTP/2 tunnel's end read in the window.
plant early-ws-end-h2 src/session/session_ws.c testEarly_session \
  'EarlySession.ATunnelsEndIsReadOnlyOnceTheHandshakeHasCompleted @ early-ws-end-h2' \
    'if (!s->early_window && wc->peer_ended && wc->in_len == 0 &&' \
    'if (wc->peer_ended && wc->in_len == 0 &&'

# A handler's answer during release reading the next request.
plant early-release-reentry src/session/session.c testEarly_session \
  'EarlySession.AReleasedRequestsAnswerDoesNotReenterTheHandler @ early-release-reentry' \
    '    // As from inside the reading loop: a handler'\''s calls queue.
    s->reading = 1;' \
    '    // As from inside the reading loop: a handler'\''s calls queue.
    s->reading = 0;'

# A question kept after its request ended.
plant early-pha-ended src/session/pha.c testEarly_session \
  'EarlySession.AQuestionWhoseRequestEndedInTheWindowIsNeverPut @ early-pha-ended' \
    '  s->pha_deferred = 0;
  ghsrv_engine_hold_input' \
    '  ghsrv_engine_hold_input'

# A request begun whatever waits to be written.
plant early-h1-backpressure src/engine/h1.c testEarly_session \
  'EarlySession.PipelinedRequestsWaitForTheirAnswersToBeTaken @ early-h1-backpressure' \
    '    if (len == 0 || output_full(h)) {' \
    '    if (len == 0) {'

# An idle connection with a full output asking for more.
plant h1-output-full-read src/engine/h1.c testH1_engine \
  'H1Backpressure.NoRequestIsBegunWhileTheOutputIsFull @ h1-output-full-read' \
    '  case H1_READ_IDLE:
    return !output_full(h);' \
    '  case H1_READ_IDLE:
    return 1;'

# A request taken with the output full.
plant h1-output-full-feed src/engine/h1.c testH1_engine \
  'H1Backpressure.NoRequestIsBegunWhileTheOutputIsFull @ h1-output-full-feed' \
    '    if (len == 0 || output_full(h)) {' \
    '    if (len == 0) {'

# The codec's output left unbounded.
plant early-h2-output-bound src/engine/h2.c testEarly_session \
  'EarlySession.AnH2PeerThatReadsNothingHasTheHeadsHeld @ early-h2-output-bound' \
    '  return output_waiting(h) < h->e->limits.output_max_bytes;' \
    '  return output_waiting(h) < SIZE_MAX;'

# A WebSocket message queued however much waits.
plant early-ws-output-bound src/engine/ws.c testEarly_session \
  'EarlySession.AWebSocketPeerThatReadsNothingIsNotReadOn @ early-ws-output-bound' \
    'if (ghttp_ws_conn_output_size(ws->c) >= ws->output_max) {' \
    'if (ghttp_ws_conn_output_size(ws->c) >= SIZE_MAX) {' \
    '      && ghttp_ws_conn_output_size(ws->c) < ws->output_max;' \
    '      && ghttp_ws_conn_output_size(ws->c) < SIZE_MAX;'

# A 425 during a stop keeping the connection.
plant early-425-draining src/engine/h1.c testH1_engine \
  'H1TooEarly.ADrainingConnectionsAnswerSaysClose @ early-425-draining' \
    '  const int closing = h->x.request_close || h->draining ||
      expect == GHSRV_EXPECT_CLOSE_AFTER' \
    '  const int closing = h->x.request_close ||
      expect == GHSRV_EXPECT_CLOSE_AFTER'

# A 425 written under no write clock.
plant early-425-write-clock src/engine/h1.c testH1_engine \
  'H1TooEarly.ItsWriteIsTimedAsAnyResponses @ early-425-write-clock' \
    '  output_started(h, before);
  engine->answered = 425;
  ghsrv_engine_count_response(engine, 425);
  if (closing) {
    engine->end.status = 425;
  }
  h->x.closing = closing;
  // Which also times' \
    '  engine->answered = 425;
  ghsrv_engine_count_response(engine, 425);
  if (closing) {
    engine->end.status = 425;
  }
  h->x.closing = closing;
  // Which also times'

# An early CONNECT's 425 leaving its stream open.
plant early-425-h2-connect src/engine/h2.c testH2_engine \
  'H2TooEarly.AConnectIsReset @ early-425-h2-connect' \
    'answer(h, s->id, 425, s->st.content_complete && !s->is_connect,' \
    'answer(h, s->id, 425, s->st.content_complete,'

# A replay recorded again.
plant early-replay-storm src/early/store.c testEarly_store \
  'EarlyStore.AReplayStormTakesNoMemory @ early-replay-storm' \
    '  } else if (holds(store, id)) {' \
    '  } else if (holds(store, id) && (store->count >= store->max || !grow(store) ||
                                     (record(store, id, now), 1))) {'

# Tickets told apart by their first octets.
plant early-store-whole-id src/early/store.c testEarly_store \
  'EarlyStore.TicketsAlikeInTheirFirstOctetsAreTwoTickets @ early-store-whole-id' \
    'memcmp(s->entries[i].id, id, GHSRV_EARLY_ID_BYTES) == 0' \
    'memcmp(s->entries[i].id, id, 16) == 0'

# Pressure counted for an offer that is not HTTP's.
plant early-over-budget-counted src/early/gate.c testEarly_listener \
  'EarlyGate.APressedServerCountsOnlyWhatItWouldHaveTaken @ early-over-budget-counted' \
    '  if (!is_http(offer->alpn, offer->alpn_len)) {
    return 0;' \
    '  if (!is_http(offer->alpn, offer->alpn_len)) {
    if (g->pressed(g->user)) {
      count(g->pressure);
    }
    return 0;'

# Settings without a context taken to have ticket keys.
plant early-config-no-context src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldNotIsRefused @ early-config-no-context' \
    'if (keys && (c == NULL || c->ticket_key_count == 0)) {' \
    'if (keys && c != NULL && c->ticket_key_count == 0) {'

# The application's replay check not the gate's.
plant early-server-check src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-check' \
    '  gate->replay_check = config->early_data.replay_check;' \
    '  gate->replay_check = NULL;'

# The check given no user data.
plant early-server-check-user src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-check-user' \
    '  gate->replay_user = config->early_data.replay_user;' \
    '  gate->replay_user = NULL;'

# Accepted offers counted as rejected.
plant early-server-accepted src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-accepted' \
    '  c.hooks.early_accepted = &s->early_accepted;' \
    '  c.hooks.early_accepted = &s->early_rejected;'

# Requests run early counted as deferred.
plant early-server-run-count src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-run-count' \
    '  c.hooks.early_run = &s->early_run;' \
    '  c.hooks.early_run = &s->early_deferred;'

# Deferred requests not reported.
plant early-server-deferred-count src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-deferred-count' \
    '  st.early.requests_deferred = gcu_atomic_size_load(&server->early_deferred);' \
    '  st.early.requests_deferred = 0;'

# 425s not reported.
plant early-server-too-early-count src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-too-early-count' \
    '  st.early.requests_too_early = gcu_atomic_size_load(&server->early_too_early);' \
    '  st.early.requests_too_early = 0;'

# Rejected offers not counted.
plant early-server-rejected src/server/server.c testEarly_listener \
  'EarlyListener.TheSharedCheckAndTheRequestCountsAreTheServers @ early-server-rejected' \
    '  c.hooks.early_rejected = &s->early_rejected;' \
    '  c.hooks.early_rejected = NULL;'

# The store made at a size that is not the server's.
plant early-server-store-limit src/server/server.c testEarly_listener \
  'EarlyListener.TheServersStoreTakesItsLimitsAndCountsEachRefusal @ early-server-store-limit' \
    '        server->limits.early_store_max_entries,
' \
    '        1024,
'

# The server's gate never pressed.
plant early-server-pressed src/server/server.c testEarly_listener \
  'EarlyListener.TheServersStoreTakesItsLimitsAndCountsEachRefusal @ early-server-pressed' \
    '// What a listener with early data decides with.' \
    'static int never(void * user) {
  (void)user;
  return 0;
}

// What a listener with early data decides with.' \
    '  gate->pressed = pressed;' \
    '  gate->pressed = never;'

# Clock refusals reported from another counter.
plant early-server-clock-count src/server/server.c testEarly_listener \
  'EarlyListener.TheServersStoreTakesItsLimitsAndCountsEachRefusal @ early-server-clock-count' \
    '  st.early.clock_refusals = gcu_atomic_size_load(&server->early_clock);' \
    '  st.early.clock_refusals = gcu_atomic_size_load(&server->early_startup);'

# The store not given back with the server.
plant early-server-store-freed src/server/server.c testEarly_listener \
  'EarlyListener.TheServersStoreTakesItsLimitsAndCountsEachRefusal @ early-server-store-freed' \
    '  ghsrv_early_store_destroy(server->early_store);
' \
    ''

# Early data refused at the listener's check, as when it was not built.
plant early-enabled-refused src/server/listener.c testEarly_listener \
  'EarlyListener.AListenerWhoseTicketsCouldCarryItIsAccepted @ early-enabled-refused' \
    '  GHSRV_Result r = check_hooks(config, out_why);
  if (r == GHSRV_OK && config->early_data.enabled) {' \
    '  GHSRV_Result r = check_hooks(config, out_why);
  if (r == GHSRV_OK && config->early_data.enabled) {
    *out_why = "early data is not built yet";
    return GHSRV_ERR_UNSUPPORTED;
  }
  if (r == GHSRV_OK && config->early_data.enabled) {'

# The public call refusing early data, as when it was not built.
plant early-listen-refused src/server/server.c testEarly_listener \
  'EarlyListener.ThePublicCallListensWithEarlyData @ early-listen-refused' \
    'const ListenOn on = {address, NULL, (GCU_Socket_Native)0, address->family};
  return listen_on(server, &on, config, out_listener);' \
    'const ListenOn on = {address, NULL, (GCU_Socket_Native)0, address->family};
  if (config != NULL && config->early_data.enabled) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return listen_on(server, &on, config, out_listener);'

# An adopted socket refused early data, as when it was not built.
plant early-adopt-refused src/server/server.c testEarly_listener \
  'EarlyListener.AnAdoptedSocketTakesEarlyDataToo @ early-adopt-refused' \
    'const ListenOn on = {NULL, NULL, native, family};
  return listen_on(server, &on, config, out_listener);' \
    'const ListenOn on = {NULL, NULL, native, family};
  if (config != NULL && config->early_data.enabled) {
    return GHSRV_ERR_UNSUPPORTED;
  }
  return listen_on(server, &on, config, out_listener);'

# An adopted socket whose tickets carry no allowance.
plant early-adopt-unoffered src/server/server.c testEarly_listener \
  'EarlyListener.AnAdoptedSocketTakesEarlyDataToo @ early-adopt-allowance' \
    'const ListenOn on = {NULL, NULL, native, family};
  return listen_on(server, &on, config, out_listener);' \
    'const ListenOn on = {NULL, NULL, native, family};
  GHSRV_ListenerConfig plain;
  if (config != NULL) {
    plain = *config;
    plain.early_data.enabled = false;
    config = &plain;
  }
  return listen_on(server, &on, config, out_listener);'

# An adopted socket deciding from a store of its own, not the server's: one
# made long ago, so that its startup refuses nothing.
plant early-adopt-ungated src/server/server.c testEarly_listener \
  'EarlyListener.AnAdoptedSocketTakesEarlyDataToo @ early-adopt-gate' \
    '    if (made != GHSRV_OK) {
      return made;
    }
  }' \
    '    if (made != GHSRV_OK) {
      return made;
    }
    if (on->address == NULL) {
      (void)ghsrv_early_store_create(server->base, server->base, 16, 1, 0,
          &gate.store);
    }
  }'

# No client address in the window.
plant early-proxy-address src/driver/driver.c testEarly_listener \
  'EarlyListener.EarlyDataFollowsAProxyLine @ early-proxy-address' \
    '  if (d->has_addresses) {
    sc.peer' \
    '  if (d->has_addresses && !d->early_window) {
    sc.peer'

# A cleartext HTTP/2 connection not asking the classifier.
plant early-server-h2c src/driver/driver.c testEarly_server \
  'EarlyServer.AGatewaysEarlyDataOverCleartextH2IsJudged @ early-server-h2c' \
    '  sc.early_classify = d->config.early_classify;' \
    '  sc.early_classify = d->prefaced == GHTTP_H2_PREFACE_SIZE
      ? NULL
      : d->config.early_classify;'

# `Early-Data` read only from a listed proxy.
plant early-field-from-listed-only src/driver/driver.c testEarly_server \
  'EarlyServer.TheClassifierDecidesAndTheCountsFollow @ early-server-mark' \
    '  r->client_source = f->source;
' \
    '  if (!d->from_proxy) {
    GHSRV_Field * fields = (GHSRV_Field *)r->head.fields;
    for (size_t i = 0; i < r->head.field_count; i++) {
      if (fields[i].name_len == 10 && (fields[i].name[0] | 32) == '\''e'\'' &&
          (fields[i].name[6] | 32) == '\''d'\'') {
        fields[i].name_len = 9;
      }
    }
  }
  r->client_source = f->source;
'

# Early data counted only by a handshake that completes.
plant early-stalled-counted src/driver/driver.c testEarly_driver \
  'EarlyDriver.AStalledClientHoldsItsEarlyDataUntilTheHandshakeTimesOut @ early-stalled-counted' \
    '  if (!d->early_counted) {
    d->early_counted = 1;' \
    '  if (0) {
    d->early_counted = 1;'

# Early bytes that could not be kept dropped.
plant early-driver-oom-input src/driver/driver.c testEarly_driver \
  'EarlyDriver.EveryAllocationRefusedInTurnIsSeen @ early-driver-oom-input' \
    '    if (ghsrv_session_early_input(d->session, data, len) != GHSRV_OK) {
      (void)gone(d, gnio_conn_close(conn, GNIO_END_OOM));
    } else {
      flush(d);
    }' \
    '    (void)ghsrv_session_early_input(d->session, data, len);
    flush(d);'

# A record that could not be made passed over.
plant early-driver-oom-record src/driver/driver.c testEarly_driver \
  'EarlyDriver.EveryAllocationRefusedInTurnIsSeen @ early-driver-oom-record' \
    '  GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &fresh);
  if (r != GHSRV_OK) {
    if (r != GHSRV_ERR_OOM) {
      internal_error(d);
    }
    (void)gone(d, gnio_conn_close(conn,
                      r == GHSRV_ERR_OOM ? GNIO_END_OOM : GNIO_END_LOCAL));
    return;
  }
  ghsrv_tls_record_chain(fresh, d->tls);
  hold_tls(d, fresh);
  apply_stop(d);' \
    '  GHSRV_Result r = ghsrv_tls_record_create(conn, d->allocator, &fresh);
  if (r == GHSRV_OK) {
    ghsrv_tls_record_chain(fresh, d->tls);
    hold_tls(d, fresh);
  }
  apply_stop(d);'

# Only the first held request given the handshake's record.
plant early-driver-record-all src/session/session.c testEarly_driver \
  'EarlyDriver.EveryHeldRequestReadsTheHandshakesRecord @ early-driver-record-all' \
    '      release_held(s, r);
    }' \
    '      release_held(s, r);
      record = NULL;
    }'

# The handshake counted by the content's timer.
plant early-clock-not-frozen-content src/driver/driver.c testEarly_driver \
  'EarlyDriver.ASlowHandshakeSpendsNoContentOrStreamTimer @ early-clock-frozen-content' \
    '  return ghsrv_driver_session_ms(
      real_ms(d), d->early_window, d->window_start_ms, d->frozen_ms);' \
    '  return real_ms(d);'

# `--early-store-max` dropped.
plant echo-early-store-max examples/echo_early.h testEarly_server \
  'EarlyServer.TheEchoOptionsAreApplied @ echo-early-store-max' \
    '    server->limits.early_store_max_entries = (size_t)o->store_max;' \
    '    (void)server;'

# `--early-bytes` not the allowance.
plant echo-early-bytes examples/echo_early.h testEarly_server \
  'EarlyServer.TheEchoOptionsAreApplied @ echo-early-bytes' \
    '    listener->early_data.max_bytes = (uint32_t)o->bytes;
' \
    ''

# `--early-window` dropped.
plant echo-early-window examples/echo_early.h testEarly_server \
  'EarlyServer.TheEchoOptionsAreApplied @ echo-early-window' \
    '  tls->ticket_age_window = (uint32_t)o->window;' \
    '  tls->ticket_age_window = 0;'

# A ticket key file of any length taken.
plant echo-ticket-key-length examples/echo_early.h testEarly_server \
  'EarlyServer.TheEchoTicketKeyFileIsReadOctetForOctet @ echo-ticket-key-length' \
    'n != sizeof octets - 1' \
    'n < 48 - 1'

# The secret read from the name's octets.
plant echo-ticket-key-octets examples/echo_early.h testEarly_server \
  'EarlyServer.TheEchoTicketKeyFileIsReadOctetForOctet @ echo-ticket-key-octets' \
    '  memcpy(key->key, octets + sizeof key->name, sizeof key->key);' \
    '  memcpy(key->key, octets, sizeof key->key);'

# The session's clock running in the window.
plant early-fuzz-time src/driver/driver_internal.h fuzz-replay \
  early-time \
    '  return (in_window ? window_start : real) - frozen;' \
    '  (void)in_window;
  (void)window_start;
  return real - frozen;'

# A held request answered before the handshake.
plant early-fuzz-output src/session/session.c fuzz-replay \
  early-output \
    '    count(s->config.early_deferred);
    return;' \
    '    count(s->config.early_deferred);
    GHSRV_ResponseHead ok = {0};
    ok.status = 200;
    (void)ghsrv_engine_respond(
        s->engine, ghsrv_sess_now(s), r->exchange, &ok, 1);
    return;'

# ---- Settings by name ------------------------------------------------------------

# The names stop one short of the struct, so a setting cannot be named.
plant by-name-limit-missing src/core/settings.c testLimits \
  'Limits.EveryFieldIsReachedByName @ by-name-count' \
    'size_t ghsrv_limits_count(void) {
  return COUNT_OF(limit_names);' \
    'size_t ghsrv_limits_count(void) {
  return COUNT_OF(limit_names) - 1;'

plant by-name-timeout-missing src/core/settings.c testTimeouts \
  'Timeouts.EveryFieldIsReachedByName @ by-name-count-timeouts' \
    'size_t ghsrv_timeouts_count(void) {
  return COUNT_OF(timeout_names);' \
    'size_t ghsrv_timeouts_count(void) {
  return COUNT_OF(timeout_names) - 1;'

# A name is matched by its beginning, so one that is no field is taken.
plant by-name-unknown-accepted src/core/settings.c testLimits \
  'Limits.AnUnknownNameOrNullIsRefusedAndNothingWritten @ by-name-unknown' \
    '    if (strcmp(names[i].name, name) == 0) {' \
    '    if (strncmp(names[i].name, name, strlen(name)) == 0) {'

# A value past 32 bits keeps what is left of it.
plant by-name-wraps src/core/settings.c testTimeouts \
  'Timeouts.ByNameSetRefusesWhatTheFieldCannotHold @ by-name-wrap' \
    '  if (value > UINT32_MAX) {
    return GHSRV_ERR_LIMIT;' \
    '  if (value == UINT64_MAX) {
    return GHSRV_ERR_LIMIT;'

# ---- Reloading settings ---------------------------------------------------------

# New limits are accepted and never given to a connection.
plant reload-limits-not-applied src/server/server.c testServer \
  'Reload.NewConnectionsTakeNewLimitsAndOpenOnesKeepTheirs @ reload-new-limits' \
    '    block->limits = limits != NULL ? *limits : server->limits;' \
    '    block->limits = server->limits;'

plant reload-timeouts-not-applied src/server/server.c testServer \
  'Reload.NewConnectionsTakeNewTimeoutsAndOpenOnesKeepTheirs @ reload-new-timeouts' \
    '    block->timeouts = timeouts != NULL ? *timeouts : server->timeouts;' \
    '    block->timeouts = server->timeouts;'

# This library's limits are changed before `net` has had its say.
plant reload-applies-half src/server/server.c testServer \
  'Reload.IsAllOrNothing @ reload-partial' \
    '  GHSRV_Result result =
      give_net(server, limits, timeouts, net_limits, net_timeouts);' \
    '  if (limits != NULL) {
    server->limits = *limits;
  }
  GHSRV_Result result =
      give_net(server, limits, timeouts, net_limits, net_timeouts);'

# A lowered cap takes down what is open.
plant reload-cap-tears-down src/server/server.c testServer \
  'Reload.ALoweredCapClosesNoConnection @ reload-cap-open' \
    '  if (result != GHSRV_OK) {
    return result;
  }
  if (limits != NULL) {' \
    '  if (result != GHSRV_OK) {
    return result;
  }
  if (net_limits != NULL) {
    (void)gnio_server_stop(server->net, 0);
  }
  if (limits != NULL) {'

# The stop bounds the drain by the lingering time the server was made with.
plant reload-stop-stale-linger src/server/server.c testServer \
  'Reload.AStopTakesTheLingeringTimeInForce @ reload-stop-linger' \
    '  const uint64_t linger = server->timeouts.linger_ms;' \
    '  const uint64_t linger = 30000;'

plant reload-fetch-clock-unchecked src/server/server.c testServer \
  'Reload.IsAllOrNothing @ reload-fetch-fit' \
    '  if (!fetch_fits(
          timeouts' \
    '  if (0 && !fetch_fits(
          timeouts'

plant create-fetch-clock-unchecked src/server/server.c testServer \
  'Reload.AFetchClockPastTheHandshakeTimeIsRefusedAtCreation @ create-fetch-fit' \
    '  if (!fetch_fits(&config->timeouts, &config->net_timeouts)) {' \
    '  if (0 && !fetch_fits(&config->timeouts, &config->net_timeouts)) {'

# A connection accepted before a reload and started after it is given the
# new settings beside `net`'s old ones.
plant reload-accept-takes-newest src/server/server.c testServer \
  'Reload.AConnectionStillToBeStartedKeepsTheSettingsOfItsAccept @ reload-accept-settings' \
    '  c.limits = &settings->limits;
  c.timeouts = &settings->timeouts;' \
    '  (void)settings;
  c.limits = &s->limits;
  c.timeouts = &s->timeouts;'

# The same, of one struct only: a connection with half of each reload.
plant reload-accept-takes-newest-limits src/server/server.c testServer \
  'Reload.AConnectionStillToBeStartedKeepsTheSettingsOfItsAccept @ reload-accept-settings' \
    '  c.limits = &settings->limits;' \
    '  c.limits = &s->limits;'

plant reload-accept-takes-newest-timeouts src/server/server.c testServer \
  'Reload.AConnectionStillToBeStartedKeepsTheSettingsOfItsAccept @ reload-accept-settings' \
    '  c.timeouts = &settings->timeouts;' \
    '  c.timeouts = &s->timeouts;'

# The connection layer's own settings and this library's change one after the
# other, and an accept between them takes half of the reload.
plant reload-in-two-changes-net-first src/server/server.c testServer \
  'Reload.ReachesTheConnectionLayerAsOneChange @ reload-net-first' \
    '  const GHSRV_Result result = from_net(gnio_server_reconfigure(server->net,
      net_limits, net_timeouts, data.data != NULL ? &data : NULL));' \
    '  (void)gnio_server_reconfigure(server->net, net_limits, net_timeouts, NULL);
  const GHSRV_Result result = from_net(gnio_server_reconfigure(
      server->net, NULL, NULL, data.data != NULL ? &data : NULL));'

plant reload-in-two-changes-net-last src/server/server.c testServer \
  'Reload.ReachesTheConnectionLayerAsOneChange @ reload-net-last' \
    '  const GHSRV_Result result = from_net(gnio_server_reconfigure(server->net,
      net_limits, net_timeouts, data.data != NULL ? &data : NULL));' \
    '  const GHSRV_Result result = from_net(gnio_server_reconfigure(
      server->net, NULL, NULL, data.data != NULL ? &data : NULL));
  (void)gnio_server_reconfigure(server->net, net_limits, net_timeouts, NULL);'

plant reload-fetch-clock-held-to-the-default src/server/server.c testServer \
  'Reload.AFetchClockAloneIsHeldToTheHandshakeTimeInForce @ reload-fetch-fit-in-force' \
    '  } else if (gnio_server_timeouts(server->net, &waits) != GNIO_OK) {
    return GHSRV_ERR_INVALID;
  }' \
    '  } else {
    gnio_timeouts_default(&waits);
  }'

plant reload-read-in-two-holds src/server/server.c testServer \
  'Reload.WhatIsInForceIsOneReloads @ reload-read-whole' \
    '  // `net` holds its own; the lock is held so that all four are one reload'\''s.
' \
    '  (void)GCU_MUTEX_UNLOCK(server->lock);
  (void)GCU_MUTEX_LOCK(server->lock);
'

plant reload-fetch-limits-kept src/fetch/fetch.c testFetch_core \
  'FetchCore.ALowerFetchCapGivenLaterHoldsWhatIsBegunNext @ reload-fetch-cap' \
    '  c->cfg.limits = *limits;
  c->cfg.timeouts = *timeouts;
' \
    '  c->cfg.timeouts = *timeouts;
'

# Only a reload of this library's timeouts is held to the handshake time.
plant reload-fetch-clock-net-unchecked src/server/server.c testServer \
  'Reload.AHandshakeTimeAloneIsHeldToTheFetchClockInForce @ reload-fetch-fit-net' \
    '  if (!fetch_fits(
          timeouts' \
    '  if (timeouts != NULL && !fetch_fits(
          timeouts'

# Want of memory for this library's block leaves `net` changed.
plant reload-oom-half-applied src/server/server.c testServer \
  'Reload.WithNoMemoryChangesNothing @ reload-oom-partial' \
    '    if (block == NULL) {
' \
    '    if (block == NULL) {
      (void)gnio_server_reconfigure(
          server->net, net_limits, net_timeouts, NULL);
'

plant reload-refused-block-leaked src/server/server.c testServer \
  'Reload.WithNoMemoryChangesNothing @ reload-refused-block' \
    '  if (result != GHSRV_OK && data.data != NULL) {' \
    '  if (0 && data.data != NULL) {'

plant reload-replaced-block-leaked src/server/server.c testServer \
  'Reload.AFloodOfReloadsHoldsNoMemory @ reload-memory' \
    '  gcu_allocator_free(settings->base, settings);' \
    '  (void)settings;'

plant reload-during-destroy-taken src/server/server.c testRevocation_server \
  'RevocationServer.AReloadDuringTheDestroyIsRefused @ reload-destroying' \
    '  const int ok = !server->destroying;' '  const int ok = 1;'

plant reload-limits-not-told-to-fetcher src/server/server.c testRevocation_server \
  'RevocationServer.AReloadedByteCapAppliesToTheNextHandshake @ reload-revocation-bytes' \
    '  if (limits != NULL || timeouts != NULL) {
    server->revocation_params' \
    '  if (timeouts != NULL) {
    server->revocation_params'

# The cap all loops share stays as it was made.
plant reload-shared-byte-cap-kept src/server/revocation.c testRevocation_server \
  'RevocationServer.AReloadedByteCapAppliesToTheNextHandshake @ reload-revocation-bytes' \
    '  gcu_atomic_size_store(
      &rev->max_bytes, limits->revocation_max_bytes_in_flight);
' \
    ''

# The fetch has the new URL clock and its dial the old.
plant reload-dial-clock-kept src/server/revocation.c testRevocation_server \
  'RevocationServer.AReloadedUrlClockIsTheDialsToo @ reload-revocation-dial' \
    '    lf->url_ms = rev->timeouts.revocation_url_ms;
' \
    ''

# A new size for a store already made is taken and ignored.
plant reload-store-resize-ignored src/server/server.c testEarly_listener \
  'EarlyListener.TheStoresSizeIsFixedOnceItIsMade @ reload-store-resize' \
    '    return GHSRV_ERR_UNSUPPORTED;
  }
  GNIO_Timeouts waits;' \
    '  }
  GNIO_Timeouts waits;'

# The revocation fetcher keeps the settings it was made with.
plant reload-revocation-not-told src/server/server.c testRevocation_server \
  'RevocationServer.ReloadedClocksApplyToTheNextHandshake @ reload-revocation-next' \
    '    ghsrv_revocation_configure(
        server->revocation, &server->limits, &server->timeouts);' \
    ''

# A shorter URL clock waits behind a longer one given earlier.
plant reload-fetch-url-order src/fetch/fetch.c testFetch_core \
  'FetchCore.ShorterClocksGivenLaterFireFirst @ reload-fetch-order' \
    '  while (before != NULL && before->uclock > w->uclock) {' \
    '  while (0 && before->uclock > w->uclock) {'

plant reload-fetch-suspension-order src/fetch/fetch.c testFetch_core \
  'FetchCore.ShorterClocksGivenLaterFireFirst @ reload-fetch-suspension-order' \
    '  while (before != NULL && before->deadline > s->deadline) {' \
    '  while (0 && before->deadline > s->deadline) {'

# ---- A request's cancel watch and label ----------------------------------------

plant watch-not-at-cancel src/request/request.c testWatch \
  'Watch.FiresOnceWhenThePeerResetsItsStream @ watch-at-cancel' \
    '  }
  ghsrv_request_watch_fire(request);' \
    '  }'

plant watch-only-first src/request/request.c testWatch \
  'Watch.FiresOnceWhenThePeerResetsItsStream @ watch-every' \
    '    const GCU_Loop_Result posted = watch_post(request, w);' \
    '    const GCU_Loop_Result posted = watch_post(request, w);
    request->watch_state = GHSRV_WATCH_CANCELED;
    if (posted == GCU_LOOP_OK) {
      break;
    }'

plant watch-late-lost src/request/request.c testWatch \
  'Watch.ALateWatchIsPostedToALoopOfTheCallersOwn @ watch-late-posted' \
    '    if (request->watch_state == GHSRV_WATCH_CANCELED) {
      result' \
    '    if (0) {
      result'

plant watch-after-unwatch src/request/request.c testWatch \
  'Watch.AWatchRemovedBeforeItRunsIsNotCalled @ watch-unwatched-posted' \
    '  if (!removed) {
    if (counted) {' \
    '  if (removed || !removed) {
    if (counted) {'

plant watch-fired-at-response-end src/request/request.c testWatch \
  'Watch.AResponseThatEndsDropsItsWatches @ watch-ended-uncalled' \
    '  (void)GCU_MUTEX_LOCK(request->lock);
  request->attached = 0;' \
    '  ghsrv_request_watch_fire(request);
  (void)GCU_MUTEX_LOCK(request->lock);
  request->attached = 0;'

plant watch-unbounded src/request/request.c testWatch \
  'Watch.ARequestHoldsAtMostEightAndRefusesWhatIsNoWatch @ watch-limit' \
    '  } else if (held >= GHSRV_WATCH_MAX) {' \
    '  } else if (held > 1000) {'

plant watch-ws-reset-silent src/session/session_ws.c testWatch \
  'Watch.FiresWhenAWebSocketsStreamIsResetUnderItsRequest @ watch-ws-reset' \
    '    ghsrv_request_watch_fire(wc->r);' \
    '    (void)wc;'

plant watch-ws-closed-silent src/session/session_ws.c testWatch \
  'Watch.FiresWhenAWebSocketEnds @ watch-ws-closed' \
    '    wc->state = WSC_ENDED;
    ghsrv_request_cancelled(r);' \
    '    wc->state = WSC_ENDED;
    r->cancelled = 1;'

plant watch-ws-released-silent src/session/session_ws.c testWatch \
  'Watch.FiresWhenAWebSocketEnds @ watch-ws-released' \
    '  ghsrv_request_cancelled(r);
  ghsrv_sess_let_go(s, r);
  mark_dirty(wc);' \
    '  r->cancelled = 1;
  ghsrv_sess_let_go(s, r);
  mark_dirty(wc);'

plant watch-pha-h2-silent src/session/pha.c testPha_h2 \
  'PhaH2.TheStreamIsResetHttp11RequiredAndTlsIsNotAsked @ watch-pha-h2' \
    '      ghsrv_request_cancelled(r);' \
    '      r->cancelled = 1;'

# The connection's loop is being destroyed, and its watches are lost.
plant watch-loop-gone-lost src/request/request.c testWatch \
  'Watch.ALoopBeingDestroyedIsNoReasonNotToBeTold @ watch-loop-gone' \
    '      if (posted != GCU_LOOP_ERR_STATE || w->loop != NULL) {' \
    '      if (posted != GCU_LOOP_OK) {'

plant watch-loop-by-name-differs src/request/request.c testWatch \
  'Watch.ALoopBeingDestroyedIsNoReasonNotToBeTold @ watch-loop-gone-named' \
    '  if (loop == request->loop) {' \
    '  if (0) {'

plant watch-removed-still-counted src/request/request.c testWatch \
  'Watch.ARemovedWatchMakesRoomBeforeItsPostRuns @ watch-removed-counts' \
    '    held += o->removed ? 0 : 1;' \
    '    held += 1;'

# A watch is called in place, inside the call that canceled the request.
plant watch-called-inside-the-cancel src/request/request.c testPha_h2 \
  'PhaH2.TheStreamIsResetHttp11RequiredAndTlsIsNotAsked @ watch-inside-the-call' \
    '    const GCU_Loop_Result posted = watch_post(request, w);' \
    '    const GCU_Loop_Result posted =
        w->loop == NULL ? GCU_LOOP_ERR_STATE : watch_post(request, w);'

plant watch-oom-taken-for-a-failed-handler src/request/request.c testWatch \
  'Watch.AWatchRefusedForMemoryIsAnsweredWith503 @ watch-oom-503' \
    '    gcu_atomic_size_store(&request->memory_refused, 1);
    return GHSRV_ERR_OOM;
  }
  w->request = request;' \
    '    return GHSRV_ERR_OOM;
  }
  w->request = request;'

plant canceled-read-unlocked src/request/request.c testWatch \
  'Watch.TheCancelIsReadUnderTheRequestsLock @ canceled-locked' \
    '  (void)GCU_MUTEX_LOCK(request->lock);
  const int gone = request->cancelled;
  (void)GCU_MUTEX_UNLOCK(request->lock);' \
    '  const int gone = request->cancelled;'

plant label-long-cut src/request/request.c testWatch \
  'Watch.ALabelIsTheApplicationsPrintableTextAndNoLongerThanItsRoom @ label-long' \
    '      if (n == GHSRV_LABEL_MAX) {
        return GHSRV_ERR_LIMIT;' \
    '      if (n == GHSRV_LABEL_MAX) {
        break;'

plant label-any-byte src/request/request.c testWatch \
  'Watch.ALabelIsTheApplicationsPrintableTextAndNoLongerThanItsRoom @ label-bytes' \
    '      if (label[n] < 0x20 || label[n] > 0x7e) {' \
    '      if (label[n] == 0) {'

plant label-unlocked src/request/request.c testWatch \
  'Watch.ALabelIsWrittenUnderTheRequestsLock @ label-locked' \
    '  (void)GCU_MUTEX_LOCK(request->lock);
  const int fixed = request->label_fixed;' \
    '  const int fixed = request->label_fixed;' \
    '  (void)GCU_MUTEX_UNLOCK(request->lock);
  return fixed ?' '  return fixed ?'

# ---- Request fibers ------------------------------------------------------------

plant fiber-completion-never-wakes src/request/fiber.c testFiber \
  'Fiber.AStormOfResetStreamsWakesEachSleeperOnce @ fiber-cancel-wakes' \
    '    w->woken = 1;
    w->scheduler.wake(w->scheduler.ctx, &w->park);' \
    '    w->woken = 1;'

plant fiber-wake-not-parked src/request/fiber.c testFiber \
  'Fiber.ACallLeftAtItsDeadlineFinishesByItself @ fiber-stray-wake' \
    '  if (w->abandoned) {
    if (!w->kept) {
      gcu_allocator_free(w->allocator, w);
    }
    return;
  }
  if (w->parked && !w->woken) {' \
    '  if (w->abandoned) {
    w->scheduler.wake(w->scheduler.ctx, &w->park);
    if (!w->kept) {
      gcu_allocator_free(w->allocator, w);
    }
    return;
  }
  if (w->parked && !w->woken) {'

plant fiber-early-return-taken-for-done src/request/fiber.c testFiber \
  'Fiber.AnEarlyReturnFromParkIsParkedAgain @ fiber-parked-again' \
    '  while (!w->done) {
    uint64_t delay' \
    '  for (int once = 0; once < 1 && !w->done; once++) {
    uint64_t delay'

plant fiber-record-leaked src/request/fiber.c testFiber \
  'Fiber.ACallLeftAtItsDeadlineFinishesByItself @ fiber-records-freed' \
    '    if (!w->kept) {
      gcu_allocator_free(w->allocator, w);
    }
    return;' \
    '    return;'

plant fiber-handover-kept-when-refused src/request/fiber.c testFiber \
  'Fiber.BadCallsAreRefusedAndHandedContentReleasedOnce @ fiber-handover-refused' \
    '  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_ws_send_handover(' \
    '  return result;
}

GHSRV_Result ghsrv_fiber_ws_send_handover('

plant fiber-sleep-forever-taken src/request/fiber.c testFiber \
  'Fiber.ASleepEndsAtItsDeadlineAndNotBefore @ fiber-sleep-forever' \
    '  if (result == GHSRV_ERR_INVALID && deadline_ms != GHSRV_FIBER_NO_DEADLINE) {' \
    '  if (result == GHSRV_ERR_INVALID) {
    deadline_ms = ghsrv_fiber_deadline_in(1);'

plant fiber-park-failure-ignored src/request/fiber.c testFiber \
  'Fiber.AFailedParkEndsTheWait @ fiber-park-failed' \
    '    if (parked != GNIO_OK && !w->done) {' \
    '    if (parked == GNIO_ERR_IO && !w->done) {'

plant fiber-parks-after-cancel src/request/fiber.c testFiber \
  'Fiber.ACallOnACanceledRequestNeverParks @ fiber-no-park-after-cancel' \
    '  return ghsrv_request_is_canceled((GHSRV_Request *)request)
      ? GHSRV_ERR_CANCELLED
      : GHSRV_OK;' \
    '  return ghsrv_request_is_canceled((GHSRV_Request *)request)
      ? GHSRV_OK
      : GHSRV_OK;'

plant fiber-record-freed-in-flight src/request/fiber.c testFiber \
  'Fiber.ACallLeftAtItsDeadlineFinishesByItself @ fiber-record-not-reused' \
    '    w->abandoned = 1; // the completion frees it' \
    '    gcu_allocator_free(w->allocator, w);'

# The engine runs on the calling fiber's stack.
plant fiber-call-performed-in-place src/request/request.c testFiber \
  'Fiber.ACallMadeOnAFiberIsPostedNotPerformed @ fiber-call-posted' \
    '  if (gcu_thread_get_current_id() == r->loop_thread &&
      gcu_fiber_current() == NULL) {' \
    '  if (gcu_thread_get_current_id() == r->loop_thread) {'

plant fiber-read-timed-out-lost src/request/fiber.c testFiber_read \
  'FiberRead.AReadLeftAtItsDeadlineKeepsWhatItBrings @ fiber-read-kept' \
    '    w->abandoned = 1; // it stays for the next read
    return result;' \
    '    w->abandoned = 1; // it stays for the next read
    w->kept = 0;
    (void)GCU_MUTEX_LOCK(request->lock);
    *slot = NULL;
    (void)GCU_MUTEX_UNLOCK(request->lock);
    return result;'

plant fiber-read-adopted-by-another-loop src/request/fiber.c testFiber_read \
  'FiberRead.AReadLeftAtItsDeadlineKeepsWhatItBrings @ fiber-read-other-loop' \
    '    if (w->loop != env_loop(env, request) || !w->abandoned) {' \
    '    if (!w->abandoned) {'

plant fiber-read-shared src/request/fiber.c testFiber_read \
  'FiberRead.ASecondFiberIsRefusedWhileOneWaits @ fiber-read-two' \
    '    if (w->loop != env_loop(env, request) || !w->abandoned) {
      (void)GCU_MUTEX_UNLOCK(request->lock);
      return GHSRV_ERR_INVALID;' \
    '    if (w->loop != env_loop(env, request) || !w->abandoned) {
      (void)GCU_MUTEX_UNLOCK(request->lock);
      return w->loop != env_loop(env, request) ? GHSRV_ERR_INVALID : GHSRV_OK;'

plant fiber-read-plain-not-refused src/request/request.c testFiber_read \
  'FiberRead.AReadLeftAtItsDeadlineKeepsWhatItBrings @ fiber-read-held' \
    '    const int held = request->fiber_read != NULL;' \
    '    const int held = 0;'

plant fiber-record-off-the-servers-memory src/request/fiber.c testFiber_server \
  'FiberStop.AParkedCallIsChargedToTheServersMemory @ fiber-record-allocator' \
    '      gcu_allocator_calloc(request->allocator, 1, sizeof *w);' \
    '      gcu_allocator_calloc(ghsrv_allocator_default(), 1, sizeof *w);' \
    '  w->allocator = request->allocator;' \
    '  w->allocator = ghsrv_allocator_default();'

plant fiber-destroy-past-a-held-request src/server/server.c testFiber_server \
  'FiberStop.AStopPassesAParkedFiberAndDestroyWaitsForIt @ fiber-destroy-refused' \
    '  return gcu_atomic_size_load(&server->connections) + requests + net_held;' \
    '  return gcu_atomic_size_load(&server->connections);' \
    '  if (r == GNIO_ERR_REFUSED) {' \
    '  if (0 && r == GNIO_ERR_REFUSED) {'

plant fiber-stop-leaves-it-parked src/server/server.c testFiber_server \
  'FiberStop.AStopWakesWhatIsParkedInTheLibrary @ fiber-stop-wakes' \
    '    server->drain_deadline = now + (drain_ms < room ? drain_ms : room);' \
    '    server->drain_deadline = now + room;'

plant fiber-stack-halved include/ghoti.io/http-server/fiber.h testFiber_stack \
  'FiberStack.EveryCallFitsOnAStackOfTheStatedSize' \
    '#define GHSRV_FIBER_STACK_MIN ((size_t)16384)' \
    '#define GHSRV_FIBER_STACK_MIN ((size_t)8192)'

plant fiber-ws-accept-not-delivered src/request/fiber.c testFiber_ws \
  'FiberWs.AnEchoIsStraightLineCodeOverHttp2 @ fiber-ws-accepted' \
    '  w->status = status;
  arrived(w, result);' \
    '  w->status = status;
  (void)result;'

plant fiber-ws-read-after-close-parks src/request/request.c testFiber_ws \
  'FiberWs.AnEchoIsStraightLineCodeOverHttp2 @ fiber-ws-after-close' \
    '  const int gone = request->cancelled;' \
    '  const int gone = 0;' \
    '    GHSRV_Result result = r->cancelled ? GHSRV_ERR_CANCELLED
                                       : GHSRV_ERR_INVALID;
    call->release = NULL;
    call_free(call);
    return result;' \
    '    call->release = NULL;
    call_free(call);
    return GHSRV_OK;'

plant fiber-client-auth-swallowed src/request/fiber.c testFiber_ws \
  'FiberWs.ARefusalAndAnUnsupportedRequestAreTheCallsOutcomes @ fiber-client-auth' \
    '      ghsrv_request_request_client_auth(request, mode, &done),' \
    '      ((void)&done, (void)mode, GHSRV_OK),'

# The client is told to send content a posted call is about to refuse.
plant fiber-refusal-after-the-100 src/session/session.c testFiber \
  'Fiber.AFinalResponseMadeFirstRefusesTheContent @ fiber-refusal-first' \
    '    if (ghsrv_request_calls_posted(r)) {' \
    '    if (0) {'

# The 100 put off behind the posted calls never comes.
plant fiber-content-never-asked-for src/request/request.c testFiber \
  'Fiber.AHandlerThatRefusedNothingLetsTheContentCome @ fiber-content-asked-for' \
    '    if (request->session != NULL) {
      ghsrv_session_want_content' \
    '    if (0) {
      ghsrv_session_want_content'

plant fiber-completion-on-the-connections-loop src/request/fiber.c testFiber \
  'Fiber.AFiberOnAnotherLoopIsWokenThere @ fiber-loop-call' \
    '#define GHSRV_FIBER_DONE {on_done, w, w->loop}' \
    '#define GHSRV_FIBER_DONE {on_done, w, NULL}'

plant fiber-read-on-the-connections-loop src/request/fiber.c testFiber \
  'Fiber.AFiberOnAnotherLoopIsWokenThere @ fiber-loop-read' \
    'ghsrv_request_read_submit(request, on_read, w, w->loop)' \
    'ghsrv_request_read_submit(request, on_read, w, NULL)'

plant fiber-off-a-fiber-taken src/request/fiber.c testFiber \
  'Fiber.BadCallsAreRefusedAndHandedContentReleasedOnce @ fiber-off-a-fiber' \
    'env->scheduler->wake == NULL || gcu_fiber_current() == NULL) {' \
    'env->scheduler->wake == NULL) {'

plant fiber-ws-handover-kept-when-refused src/request/fiber.c testFiber \
  'Fiber.BadCallsAreRefusedAndHandedContentReleasedOnce @ fiber-ws-handover-refused' \
    '  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_sleep(' \
    '  return result;
}

GHSRV_Result ghsrv_fiber_sleep('

# Nothing tells a sleep with no deadline that the response has ended.
plant fiber-sleep-stranded-by-the-end src/request/request.c testFiber \
  'Fiber.ASleepIsEndedByTheEndOfTheResponse @ fiber-sleep-ended' \
    '      if (w->posted || w->at_end) {' \
    '      if (w->posted) {'

plant fiber-sleep-cut-short-by-the-end src/request/fiber.c testFiber \
  'Fiber.ASleepIsEndedByTheEndOfTheResponse @ fiber-sleep-goes-on' \
    '      deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w,' \
    '      1, on_over, w,'

plant fiber-sleep-keeps-its-watch src/request/fiber.c testFiber \
  'Fiber.SleepsEndedByTheirDeadlineLeaveNoWatch @ fiber-sleep-unwatches' \
    '    (void)ghsrv_request_unwatch(request, watch);
' \
    ''

plant fiber-oom-taken-for-a-failed-handler src/request/fiber.c testFiber \
  'Fiber.AWaitRefusedForMemoryIsAnsweredWith503 @ fiber-oom-503' \
    '    gcu_atomic_size_store(&request->memory_refused, 1);
' \
    ''

# A read taken up again is still marked as nobody's.
plant fiber-read-taken-up-unwoken src/request/fiber.c testFiber_read \
  'FiberRead.AReadStillInFlightIsTakenUp @ fiber-read-scheduler' \
    '    w->abandoned = 0;
' \
    ''

plant fiber-read-wakes-the-old-scheduler src/request/fiber.c testFiber_read \
  'FiberRead.AReadStillInFlightIsTakenUp @ fiber-read-scheduler' \
    '    w->abandoned = 0;
    w->scheduler = *env->scheduler;
' \
    '    w->abandoned = 0;
'

# The connection's loop, left unnamed and then named, is taken for another.
plant fiber-loop-unresolved src/request/fiber.c testFiber_read \
  'FiberRead.AReadStillInFlightIsTakenUp @ fiber-read-named-loop' \
    '  return env->loop != NULL ? env->loop : request->loop;' \
    '  (void)request;
  return env->loop;'

plant fiber-read-refused-keeps-its-slot src/request/fiber.c testFiber_read \
  'FiberRead.ARefusedReadLeavesNothingBehind @ fiber-read-refused-slot' \
    '      *slot = NULL;
      (void)GCU_MUTEX_UNLOCK(request->lock);
      gcu_allocator_free(w->allocator, w);
      return submitted;' \
    '      (void)GCU_MUTEX_UNLOCK(request->lock);
      gcu_allocator_free(w->allocator, w);
      return submitted;'

plant fiber-read-untaken-leaked src/request/request.c testFiber_read \
  'FiberRead.AReadNobodyTakesUpIsFreed @ fiber-read-untaken-freed' \
    '  gcu_allocator_free(a, r->fiber_read);
' \
    ''

# A read nobody waits for keeps its request from being let go of.
plant fiber-read-left-holds-the-request src/request/request.c testFiber_read \
  'FiberRead.LettingGoAfterAReadTimedOutIsAnswered @ fiber-read-let-go' \
    '  const size_t reads = (size_t)((w & GHSRV_REF_FIBER_READ) != 0) +
      (size_t)' \
    '  const size_t reads = (size_t)'

# What was delivered before the cancel is lost with it, and what was still on
# its way.
plant fiber-read-lost-to-the-cancel src/request/fiber.c testFiber_read \
  'FiberRead.ADeliveryMadeBeforeTheCancelIsStillTaken @ fiber-read-before-cancel' \
    '(request->fiber_coming & bit) == 0' \
    'bit != 0'

plant fiber-read-on-its-way-lost src/request/fiber.c testFiber_read \
  'FiberRead.ADeliveryMadeBeforeTheCancelIsStillTaken @ fiber-read-before-cancel' \
    '(request->fiber_coming & bit) == 0' \
    '(request->fiber_coming & bit) == 0 || !w->done'

plant fiber-ws-left-read-holds-the-request src/request/request.c testFiber_ws \
  'FiberWs.LettingGoAfterAReadTimedOutClosesTheWebSocket @ fiber-ws-let-go' \
    '((w & GHSRV_REF_FIBER_WS_READ) != 0);' \
    '((w & GHSRV_REF_FIBER_WS_READ) != 0 && w == 0);'

# The engine decodes on once the completion returns, before the fiber has run.
plant fiber-ws-hold-ends-before-the-fiber-runs src/request/request.c testFiber_ws \
  'FiberWs.AReplyGoesAheadOfTheCloseThatCameWithTheMessage @ fiber-ws-reply-first' \
    '  if (c->fiber_read != 0 && c->result == GHSRV_OK &&' \
    '  if (0 && c->result == GHSRV_OK &&'

# The hold ends in place, ahead of the sends the fiber has posted.
plant fiber-ws-hold-ends-ahead-of-the-sends src/request/request.c testFiber_ws \
  'FiberWs.AReplyGoesAheadOfTheCloseThatCameWithTheMessage @ fiber-ws-reply-first' \
    '  if (submit_posted(c) == GHSRV_ERR_IO && held) {' \
    '  if (submit(c) == GHSRV_ERR_IO && held) {'

plant fiber-ws-hold-never-ends src/request/fiber.c testFiber_ws \
  'FiberWs.AFiberThatParksAfterAMessageHearsTheClientGo @ fiber-ws-hold-ends' \
    '    ghsrv_request_ws_message_taken(request, out->loop);' \
    '    (void)out;'

plant fiber-ws-untaken-leaked src/request/request.c testFiber_ws \
  'FiberWs.LettingGoAfterAReadTimedOutClosesTheWebSocket @ fiber-ws-untaken-freed' \
    '  gcu_allocator_free(a, r->ws_unreturned);
' \
    ''

# The CLOSE cancels the request, and a read that had timed out never gets it.
plant fiber-ws-close-lost src/request/fiber.c testFiber_ws \
  'FiberWs.ACloseInAReadLeftAtItsDeadlineIsKept @ fiber-ws-close-kept' \
    '(request->fiber_coming & bit) == 0' \
    'bit != 0'

plant fiber-ws-accept-left-leaked src/request/fiber.c testFiber_ws \
  'FiberWs.AnAcceptLeftAtItsDeadlineTakesItsCourse @ fiber-ws-accept-left' \
    '  if (!w->done) {
    w->abandoned = 1;
    return result;' \
    '  if (!w->done) {
    return result;'

plant fiber-ws-sleep-parks-after-the-reset src/request/fiber.c testFiber_ws \
  'FiberWs.ASleepAfterTheStreamIsResetNeverParks @ fiber-ws-sleep-after-reset' \
    '  if (ghsrv_request_watch_state(request) == GHSRV_WATCH_CANCELED) {' \
    '  if (0) {'

plant fiber-unsupported-write-kept src/request/fiber.c testFiber_unsupported \
  'FiberUnsupported.HandedContentIsReleasedOnce @ fiber-unsupported-write' \
    '  if (release != NULL) {
    release(data, release_user);
  }
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_send_handover(' \
    '  (void)data;
  (void)release;
  (void)release_user;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_ws_send_handover('

plant fiber-unsupported-ws-send-kept src/request/fiber.c testFiber_unsupported \
  'FiberUnsupported.HandedContentIsReleasedOnce @ fiber-unsupported-ws-send' \
    '  if (release != NULL) {
    release(data, release_user);
  }
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_sleep(' \
    '  (void)data;
  (void)release;
  (void)release_user;
  return GHSRV_ERR_UNSUPPORTED;
}

GHSRV_Result ghsrv_fiber_sleep('

# A call that takes most of the stated stack. The plant that halves the figure
# shows only that `cutil` gives no fiber so small a stack.
plant fiber-call-takes-the-stack src/request/fiber.c testFiber_stack \
  'FiberStack.TheStatedSizeHasAQuarterToSpare @ fiber-stack-used' \
    '  if (out_why != NULL) {
    *out_why = GHSRV_FIBER_READY;
  }
' \
    '  if (out_why != NULL) {
    *out_why = GHSRV_FIBER_READY;
  }
  volatile char deep[12 * 1024];
  for (size_t i = 0; i < sizeof deep; i++) {
    deep[i] = 1;
  }
'

# ---- What a fiber's call is given, and where it is woken ---------------------------

plant fiber-sleep-on-the-connections-loop src/request/fiber.c testFiber \
  'Fiber.ASleepOnAnotherLoopIsWokenThere @ fiber-loop-sleep' \
    'deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w, w->loop, &watch);' \
    'deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w,
      deadline_ms == GHSRV_FIBER_NO_DEADLINE ? w->loop : NULL, &watch);'

plant fiber-endless-sleep-on-the-connections-loop src/request/fiber.c testFiber \
  'Fiber.ASleepOnAnotherLoopIsWokenThere @ fiber-loop-sleep-no-deadline' \
    'deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w, w->loop, &watch);' \
    'deadline_ms == GHSRV_FIBER_NO_DEADLINE, on_over, w,
      deadline_ms == GHSRV_FIBER_NO_DEADLINE ? NULL : w->loop, &watch);'

plant fiber-ws-accept-on-the-connections-loop src/request/fiber.c testFiber_ws \
  'FiberWs.AFiberOnAnotherLoopIsWokenThere @ fiber-loop-ws-accept' \
    'ghsrv_ws_accept(request, options, on_accept, w, w->loop);' \
    'ghsrv_ws_accept(request, options, on_accept, w, NULL);'

plant fiber-ws-read-on-the-connections-loop src/request/fiber.c testFiber_ws \
  'FiberWs.AFiberOnAnotherLoopIsWokenThere @ fiber-loop-ws-read' \
    'ghsrv_request_ws_read_submit(request, on_ws_read, w, w->loop)' \
    'ghsrv_request_ws_read_submit(request, on_ws_read, w, NULL)'

plant fiber-abort-finishes src/request/fiber.c testFiber \
  'Fiber.AnAbortCutsTheResponseShort @ fiber-abort-cuts' \
    'ghsrv_request_abort(request, &done),' \
    'ghsrv_request_finish(request, NULL, 0, &done),'

plant fiber-scheduler-without-a-wake-taken src/request/fiber.c testFiber \
  'Fiber.ASchedulerWithoutAWakeIsRefused @ fiber-no-wake' \
    'env->scheduler->wake == NULL || gcu' \
    'gcu'

plant fiber-client-auth-mode-lost src/request/fiber.c testFiber \
  'Fiber.AClientAuthModeThatAsksForNothingIsRefused @ fiber-client-auth-mode' \
    'ghsrv_request_request_client_auth(request, mode, &done),' \
    '((void)mode, ghsrv_request_request_client_auth(
          request, GTLS_CLIENT_AUTH_REQUEST, &done)),'

# A sleep that no cancel would end goes ahead.
plant fiber-sleep-unwatched-past-the-limit src/request/fiber.c testFiber \
  'Fiber.ASleepPastTheWatchLimitSaysSo @ fiber-sleep-limit' \
    '  if (result == GHSRV_ERR_INVALID && deadline_ms' \
    '  if (result != GHSRV_OK && deadline_ms'

plant fiber-handover-released-at-the-deadline src/request/fiber.c testFiber \
  'Fiber.AHandoverLeftAtItsDeadlineIsReleasedOnce @ fiber-handover-left' \
    '      // The library releases the content when it is done with it.
      return settle(w, result, deadline_ms, out_why);
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_ws_send_handover(' \
    '      result = settle(w, result, deadline_ms, out_why);
      if (result == GHSRV_OK && *out_why == GHSRV_FIBER_DEADLINE) {
        release(data, release_user);
      }
      return result;
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_ws_send_handover('

plant fiber-ws-handover-released-at-the-deadline src/request/fiber.c testFiber_ws \
  'FiberWs.AHandoverLeftAtItsDeadlineIsReleasedOnce @ fiber-ws-handover-left' \
    '      // The library releases the content when it is done with it.
      return settle(w, result, deadline_ms, out_why);
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_sleep(' \
    '      result = settle(w, result, deadline_ms, out_why);
      if (result == GHSRV_OK && *out_why == GHSRV_FIBER_DEADLINE) {
        release(data, release_user);
      }
      return result;
    }
    gcu_allocator_free(w->allocator, w);
  }
  release(data, release_user);
  return result;
}

GHSRV_Result ghsrv_fiber_sleep('

# A canceled request the library has let go of is taken for a live one, and
# its calls want memory before they find out.
plant fiber-canceled-while-held-only src/request/request.c testFiber \
  'Fiber.ACallAfterTheLibraryLetGoAnswersAtOnce @ fiber-canceled-once-let-go' \
    '  const int gone = request->cancelled;' \
    '  const int gone = request->cancelled && request->attached;'

plant fiber-read-outputs-stale src/request/fiber.c testFiber_read \
  'FiberRead.AReadAtItsDeadlineClearsItsOutputs @ fiber-read-outputs' \
    '  *out_data = NULL;
  *out_len = 0;
  *out_end = 0;
' \
    ''

plant fiber-ws-send-always-text src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-send-binary' \
    'ghsrv_ws_send(request, binary, data, len, end, &done),' \
    '((void)binary, ghsrv_ws_send(request, false, data, len, end, &done)),'

plant fiber-ws-send-always-ends src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-send-parts' \
    'ghsrv_ws_send(request, binary, data, len, end, &done),' \
    '((void)end, ghsrv_ws_send(request, binary, data, len, true, &done)),'

plant fiber-ws-ping-empty src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-ping-content' \
    'ghsrv_ws_ping(request, data, len, &done),' \
    '((void)data, (void)len, ghsrv_ws_ping(request, NULL, 0, &done)),'

plant fiber-ws-close-code-lost src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-close-code' \
    'ghsrv_ws_close(request, code, reason, reason_len, &done),' \
    '((void)code, ghsrv_ws_close(request, 1001, reason, reason_len, &done)),'

plant fiber-ws-close-reason-lost src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-close-reason' \
    'ghsrv_ws_close(request, code, reason, reason_len, &done),' \
    '((void)reason, (void)reason_len,
          ghsrv_ws_close(request, code, NULL, 0, &done)),'

plant fiber-ws-accept-options-lost src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-accept-options' \
    'ghsrv_ws_accept(request, options, on_accept, w, w->loop);' \
    '((void)options, ghsrv_ws_accept(request, NULL, on_accept, w, w->loop));'

plant fiber-ws-handover-always-text src/request/fiber.c testFiber_ws \
  'FiberWs.TheCallsPassWhatTheyAreGiven @ fiber-ws-handover-binary' \
    '        request, binary, data, len, end, release, release_user, &done);' \
    '        request, false, data, len, end, release, release_user, &done);
    (void)binary;'

# ---- What an engine and a session count ----------------------------------------

# A timeout that fired and was not counted.
plant count-h1-timeout src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1CountsEachTimeoutUnderItsKind @ h1-timeout-counted' \
    '  ghsrv_engine_count_timeout(h->e, which);' ''

# The canceled exchange says a timeout, and not which.
plant count-h1-timeout-cause src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1CountsEachTimeoutUnderItsKind @ h1-timeout-cause' \
    '          : GHSRV_CANCEL_TIMEOUT,
      which, 0};' \
    '          : GHSRV_CANCEL_TIMEOUT,
      GHSRV_TIMEOUT_H1_HEAD, 0};'

# The deadline of a stop told as any timeout.
plant count-h1-drain-cause src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1CountsEachTimeoutUnderItsKind @ h1-drain-cause' \
    '          ? GHSRV_CANCEL_DRAIN_DEADLINE
          : GHSRV_CANCEL_TIMEOUT,' \
    '          ? GHSRV_CANCEL_TIMEOUT
          : GHSRV_CANCEL_TIMEOUT,'

# A broken protocol told as a refusal.
plant count-h1-cancel-cause src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1RefusesContentUnderItsOwnCause @ h1-cancel-cause' \
    '                            : GHSRV_CANCEL_CODEC_ERROR;' \
    '                            : GHSRV_CANCEL_REFUSED;'

# A head the engine refused, which nobody is told of.
plant count-h1-refusal-untold src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1RefusesEachHeadUnderItsOwnCause @ h1-refusal-told' \
    '    tell_refused(h, cause, 0);' '    (void)cause;'

# A request the session has, told again as one it never had.
plant count-h1-refusal-told-twice src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1RefusesContentUnderItsOwnCause @ h1-refusal-told-twice' \
    '  if (first) {
    tell_refused(h, cause, 0);' \
    '  if (first || cause != 0) {
    tell_refused(h, cause, 0);'

plant count-h2-refusal src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2RefusesEachHeadUnderItsOwnCause @ h2-refusal-counted' \
    '  unsigned status = 0;
  ghsrv_engine_count_refusal(h->e, cause);' \
    '  unsigned status = 0;'

# A head the codec reset before the engine saw it.
plant count-h2-refusal-untold src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2RefusesEachHeadUnderItsOwnCause @ h2-refusal-told' \
    '    tell_refused(h, cause, 0, NULL);' ''

plant count-h2-cancel-cause src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhyAStreamWasCanceled @ h2-cancel-cause' \
    'GHSRV_CANCEL_PEER_RESET' 'GHSRV_CANCEL_CONNECTION_LOST'

# The peer's resets counted as this end's.
plant count-h2-resets-swapped src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhyAStreamWasCanceled @ h2-resets-each-way' \
    '  memcpy(out->h2_resets_sent, c.resets_sent, sizeof c.resets_sent);' \
    '  memcpy(out->h2_resets_sent, c.resets_received, sizeof c.resets_sent);'

plant count-h2-timeout-cause src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhyAStreamWasCanceled @ h2-timeout-cause' \
    '  s->timeout = which;' '  (void)which;'

plant count-h2-timeout src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsEachConnectionTimeout @ h2-timeout-counted' \
    '  ghsrv_engine_count_timeout(h->e, due.kind);' ''

plant count-h2-timeout-kind src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsEachConnectionTimeout @ h2-timeout-kind' \
    '    ghsrv_engine_note_timeout(h->e, due.kind);' \
    '    ghsrv_engine_note_timeout(h->e, GHSRV_TIMEOUT_H2_PREFACE);'

# The streams a connection takes with it, told only that it is gone.
plant count-h2-connection-cancels src/engine/engine.c testCounts_engine \
  'CountsEngine.Http2SaysWhyTheConnectionEnded @ h2-connection-cancels' \
    '    *cause = GHSRV_CANCEL_DRAIN_DEADLINE;' ''

# What followed from the end told as its cause.
plant count-first-cause src/engine/engine.c testCounts_engine \
  'CountsEngine.TheFirstCauseThatIsNotOrderlyIsKept @ first-cause-kept' \
    '  if (!was_orderly(&e->end) ||
' \
    '  if ((!was_orderly(&e->end) && end_is_orderly(cause)) ||
'

# A response given whole in parts, which nothing says ended.
plant count-request-outcome src/session/session.c testCounts_session \
  'CountsSession.EachThingTheApplicationDoesIsItsOwnOutcome @ request-outcome' \
    '    note(r, GHSRV_REQUEST_ABORTED);' '    note(r, GHSRV_REQUEST_COMPLETE);'

plant count-request-cancel-cause src/session/session.c testCounts_session \
  'CountsSession.EachCancellationSaysWhatItWas @ request-cancel-cause' \
    '  r->end.cancel = cause;' '  r->end.cancel = GHSRV_CANCEL_CONNECTION_LOST;
  (void)cause;'

# The status the engine wrote for a canceled request is lost.
plant count-request-status src/session/session.c testCounts_session \
  'CountsSession.EachCancellationSaysWhatItWas @ request-status' \
    '        r->status = ev->status;' '        r->status = 0;'

plant count-pha-timeout src/session/pha.c testCounts_session \
  'CountsSession.ThePostHandshakeWaitSaysWhatEndedIt @ pha-timeout-counted' \
    '  ghsrv_engine_count_timeout(s->engine, GHSRV_TIMEOUT_PHA_ANSWER);' ''

# A Close with no code taken for no Close.
plant count-ws-end-class src/session/session_ws.c testCounts_session \
  'CountsSession.AWebSocketIsCountedByItsClose @ ws-end-class' \
    '    return GHSRV_WS_END_NO_STATUS;' '    return GHSRV_WS_END_ABNORMAL;'

plant count-ws-timeout src/engine/ws.c testCounts_session \
  'CountsSession.AWebSocketsOwnEndsSayWhyTheConnectionEnded @ ws-timeout-counted' \
    '  ghsrv_engine_count_timeout(ws->carrier, which);' ''

# A client that leaves timed as a stop of the server's.
plant count-ws-goaway-kind src/session/session_ws.c testCounts_session \
  'CountsSession.AClientsGoawayTimesTheClosingHandshake @ ws-goaway-kind' \
    '          GHSRV_TIMEOUT_WS_CLOSE);' '          GHSRV_TIMEOUT_DRAIN);'

# The fuzz harnesses hold the counts to what was reported and written.
plant count-fuzz-response src/engine/h1.c fuzz-replay \
  'responses counted are not the responses written' \
    '  ghsrv_engine_count_response(h->e, status);' ''

plant count-fuzz-refusal src/engine/h1.c fuzz-replay \
  'a refusal not counted under its cause' \
    '    ghsrv_engine_count_refusal(h->e, cause);' ''

plant count-fuzz-resets src/engine/h2.c fuzz-replay \
  'a frame written and not counted under its code' \
    '  memcpy(out->h2_resets_sent, c.resets_sent, sizeof c.resets_sent);' ''

# ---- What a server counts, and by which name ------------------------------------

# A request counted ended twice, and one never.
plant balance-double src/session/session.c testDriver \
  'Driver @ balance-requests' \
    '  s->stats.requests_ended[r->end.outcome]++;' \
    '  s->stats.requests_ended[r->end.outcome] += 2;'
plant balance-miss src/session/session.c testDriver \
  'Driver @ balance-requests' \
    '  s->stats.requests_ended[r->end.outcome]++;' \
    '  s->stats.requests_ended[r->end.outcome] +=
      r->end.outcome == GHSRV_REQUEST_COMPLETE;'
plant balance-websockets src/session/session_ws.c testCounts_session \
  'CountsSession @ balance-websockets' \
    '    wc->s->stats.ws_ended[end_class(ghsrv_ws_end_code(wc->ws))]++;' \
    '    wc->s->stats.ws_ended[end_class(ghsrv_ws_end_code(wc->ws))] += 2;'

# What was folded before is folded again.
plant count-fold-twice src/observe/counts.c testCounts_session \
  'CountsSession @ count-fold' \
    '  *folded = *now;' ''
# One family left out of the fold.
plant count-fold-family src/observe/counts.c testCounters \
  'Counters.EachCountOfASessionReachesItsName @ count-by-name' \
    '  FOLD(h2_goaways_received, engine.h2_goaways_received);' ''
# A count that also moves its neighbor.
plant count-fold-neighbor src/observe/counts.c testCounters \
  'Counters.EachCountOfASessionReachesItsName @ count-by-name-alone' \
    '      (void)gcu_atomic_fetch_add_u64(&shared[i], now[i] - folded[i]);' \
    '      (void)gcu_atomic_fetch_add_u64(&shared[i], now[i] - folded[i]);
      (void)gcu_atomic_fetch_add_u64(&shared[count - 1], 1);'
# What the end of the connection counted is lost with the session.
plant count-fold-at-destroy src/session/session.c testCounts_session \
  'CountsSession.EachCancellationSaysWhatItWas @ count-fold-at-destroy' \
    '  // What ended with the connection is counted with the rest.
  fold(s);' ''
# Two threads read, add and write back.
plant count-not-atomic src/observe/counts.c testCounters \
  'Counters.NoAdditionIsLostBetweenThreads @ count-atomic' \
    '  if (slot != NULL && n > 0) {
    (void)gcu_atomic_fetch_add_u64(slot, n);' \
    '  if (slot != NULL && n > 0) {
    gcu_atomic_store_relaxed_u64(slot, gcu_atomic_load_relaxed_u64(slot) + n);'

# Two numbers under each other's names.
plant count-names-swapped src/observe/counters.def testCounters \
  'Counters.EachCountOfASessionReachesItsName @ count-by-name' \
    'STAT(counts.timeouts[GHSRV_TIMEOUT_WS_CLOSE], "timeouts.ws_close", COUNTER)
STAT(counts.timeouts[GHSRV_TIMEOUT_WS_PING], "timeouts.ws_ping", COUNTER)' \
    'STAT(counts.timeouts[GHSRV_TIMEOUT_WS_PING], "timeouts.ws_close", COUNTER)
STAT(counts.timeouts[GHSRV_TIMEOUT_WS_CLOSE], "timeouts.ws_ping", COUNTER)'
plant count-net-names-swapped src/observe/counters.def testCounters \
  'Counters.TheConnectionLayersNumbersKeepTheirNames @ count-net-names' \
    'STAT(net.bytes_in, "net.bytes_in", COUNTER)
STAT(net.bytes_out, "net.bytes_out", COUNTER)' \
    'STAT(net.bytes_out, "net.bytes_in", COUNTER)
STAT(net.bytes_in, "net.bytes_out", COUNTER)'
plant count-name-twice src/observe/counters.def testCounters \
  'Counters.EveryNumberHasOneName @ count-names-distinct' \
    'STAT(counts.revocation_shared, "revocation_shared", COUNTER)' \
    'STAT(counts.revocation_dials, "revocation_shared", COUNTER)'
plant count-number-unnamed src/observe/counters.def testCounters \
  'Counters.EveryNumberHasOneName @ count-every-number' \
    'STAT(internal_errors, "internal_errors", COUNTER)' ''
plant count-gauge-for-counter src/observe/counters.def testCounters \
  'Counters.OnlyWhatIsSoNowIsAGauge @ count-gauges' \
    'STAT(websockets, "websockets", GAUGE)' \
    'STAT(websockets, "websockets", COUNTER)'

# A counter added with nothing else, and a row that says nothing of what does
# not move its counter.
plant counter-no-test src/observe/counters.def check-counters \
  'responses.1xx: no test drives an exact number of it' \
    'STAT(counts.responses[2], "responses.2xx", COUNTER)' \
    'STAT(counts.responses[1], "responses.1xx", COUNTER)
STAT(counts.responses[2], "responses.2xx", COUNTER)'
plant counter-in-a-comment tests/unit/test_counters.cpp check-counters \
  'refusals.internal: no test drives an exact number of it' \
    '    {COUNTER_CASE("refusals.internal"),' \
    '    // COUNTER_CASE("refusals.internal")
    {"refusals.internal",'
plant counter-no-control documentation/design.md check-counters \
  'design.md: the row of fiber_deadlines has no control' \
    ' | One whose outcome came in time |' ' | |'
plant counter-no-row documentation/design.md check-counters \
  'revocation_dials: 0 rows' \
    '| `revocation_dials` | A connection opened to ask | A question that joined a fetch under way |
' ''

# Counted when the connection is accepted, not when its octets decide.
plant count-protocol-at-accept src/driver/driver.c testCounters \
  'Counters.ACleartextConnectionIsCountedWhenItsOctetsDecide @ count-protocol-h1' \
    '  if (!d->sniffing) {
    served(' \
    '  if (d->session == NULL) {
    served('
plant count-protocol-h1-lost src/driver/driver.c testCounters \
  'Counters.ACleartextConnectionIsCountedWhenItsOctetsDecide @ count-protocol-h1' \
    '      served(d, GHSRV_SERVED_HTTP1);
      if (catch_up' '      if (catch_up'
plant count-protocol-within-preface src/driver/driver.c testCounters \
  'Counters.ACleartextConnectionIsCountedWhenItsOctetsDecide @ count-protocol-h1' \
    '  if (d->session != NULL && d->prefaced > 0) {' \
    '  if (d->session != NULL && d->prefaced > 24) {'
plant count-protocol-end-as-h1 src/driver/driver.c testCounters \
  'Counters.ACleartextConnectionIsCountedWhenItsOctetsDecide @ count-protocol-h1' \
    '  if (d->session != NULL && d->prefaced > 0) {' \
    '  if (d->session != NULL) {'
plant count-protocol-h2-as-h1 src/driver/driver.c testCounters \
  'Counters.ACleartextConnectionIsCountedWhenItsOctetsDecide @ count-protocol-h2' \
    '    served(d, kind == GHSRV_ENGINE_HTTP2 ? GHSRV_SERVED_HTTP2
                                         : GHSRV_SERVED_HTTP1);' \
    '    served(d, GHSRV_SERVED_HTTP1);'
plant count-hook-lost src/driver/driver.c testCounters \
  'Counters.ConnectionsByProtocolOverSockets' \
    '  served(d, GHSRV_SERVED_HOOK);' ''
plant count-hook-refused src/driver/driver.c testCounters \
  'Counters.ConnectionsByProtocolOverSockets' \
    '  void * ctx = NULL;
  if (hook->accept(' \
    '  void * ctx = NULL;
  served(d, GHSRV_SERVED_HOOK);
  if (hook->accept('

# A request counted at its head, whether or not it is handed over.
plant count-dispatched-at-head src/session/session.c testCounters \
  'Counters.WhatHappenedOnTheConnectionsIsWhatIsCounted @ count-whole-account' \
    '    s->stats.requests_dispatched++;
    s->config.handler(' \
    '    s->stats.requests_dispatched += 1 + s->stats.engine.internal_errors +
        (s->stats.requests_dispatched == 2);
    s->config.handler('
# A number a peer picks.
plant count-by-peer src/session/session.c testCounters \
  'Counters.NothingAPeerSendsNamesACount @ count-not-by-peer' \
    '    s->stats.requests_dispatched++;
    s->config.handler(' \
    '    s->stats.requests_dispatched++;
    ghsrv_counts_add(s->config.counts == NULL
            ? NULL
            : &s->config.counts->reloads[r->head.target_len % 3 + 1],
        1);
    s->config.handler('

# A watch taken back, or called at the end of a response, counted as fired.
plant count-watch-at-end src/request/request.c testCounters \
  'Counters.AFibersOwnWatchIsNotCounted @ count-watch-own' \
    '  const int counted = !w->own && r->counts != NULL;' \
    '  const int counted = r->counts != NULL;'
plant count-watch-lost src/request/request.c testCounters \
  'Counters.CancelWatchesFired' \
    '      ghsrv_counts_add(&r->counts->cancel_watches_fired, 1);' ''
plant count-deadline-lost src/request/fiber.c testCounters \
  'Counters.FiberDeadlines' \
    '        ghsrv_counts_add(w->deadlines, 1);' ''
plant count-deadline-every-wait src/request/fiber.c testCounters \
  'Counters.FiberDeadlines' \
    '    w->parked = 1;
    w->woken = 0;' \
    '    w->parked = 1;
    w->woken = 0;
    ghsrv_counts_add(w->deadlines, 1);'

plant count-reload-refused-as-applied src/server/server.c testCounters \
  'Counters.Reloads' \
    '  ghsrv_counts_add(result == GHSRV_OK ? &s->counts.reloads[kind]
                                      : &s->counts.reloads_refused[kind],' \
    '  ghsrv_counts_add(&s->counts.reloads[kind],'
plant count-reload-invalid src/server/server.c testCounters \
  'Counters.Reloads' \
    '  (void)reloaded(server, GHSRV_RELOAD_SETTINGS, NULL, result);' \
    '  if (result == GHSRV_OK) {
    (void)reloaded(server, GHSRV_RELOAD_SETTINGS, NULL, result);
  }'
plant count-reload-unclaimed src/server/server.c testCounters \
  'Counters.Reloads' \
    '  (void)reloaded(server, GHSRV_RELOAD_TLS, r != NULL ? r->name : NULL, result);' \
    '  if (r != NULL) {
    (void)reloaded(server, GHSRV_RELOAD_TLS, r->name, result);
  }'
plant count-rotation-unclaimed src/server/server.c testCounters \
  'Counters.Reloads' \
    '      server, GHSRV_RELOAD_TICKET_KEY, r != NULL ? r->name : NULL, result);' \
    '      server, GHSRV_RELOAD_TICKET_KEY, r != NULL ? r->name : NULL,
      r != NULL ? result : GHSRV_OK);'
plant count-rotation-as-tls src/server/server.c testCounters \
  'Counters.Reloads' \
    '      server, GHSRV_RELOAD_TICKET_KEY, r != NULL ? r->name : NULL, result);' \
    '      server, GHSRV_RELOAD_TLS, r != NULL ? r->name : NULL, result);'

# The revocation questions: each one asked, and its one end.
plant fetch-asked-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.OneFetchServesEveryWaiter @ fetch-asked' \
    '    c->st.asked += ws[i].state == W_IDLE;' ''
plant fetch-abandoned-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheLastWaiterGoingTakesTheFetchWithIt @ fetch-abandoned' \
    '    c->st.abandoned += w->state != W_CLOSED;' ''
plant fetch-abandoned-closed src/fetch/fetch.c testFetch_core \
  'FetchCore @ fetch-wants-balance' \
    '    c->st.abandoned += w->state != W_CLOSED;' '    c->st.abandoned++;'
plant fetch-asked-without-memory src/fetch/fetch.c testFetch_core \
  'FetchCore @ fetch-wants-balance' \
    '        c->st.asked++;' ''
plant fetch-late-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-late' \
    '    c->st.late++;' ''
plant fetch-urls-late-lost src/fetch/fetch.c testFetch_core \
  'FetchCore.TheUrlClockAndTheSuspensionClock @ fetch-urls-late' \
    '    c->st.urls_late++;' ''
plant revocation-end-swapped src/server/revocation.c testRevocation_server \
  'RevocationServer.AnAnsweredQuestionIsCountedByName' \
    '  ghsrv_counts_add(&to->revocation_ended[GHSRV_REVOCATION_ANSWERED],' \
    '  ghsrv_counts_add(&to->revocation_ended[GHSRV_REVOCATION_UNAVAILABLE],'
plant revocation-clocks-swapped src/server/revocation.c testRevocation_server \
  'RevocationServer.AQuestionOutOfTimeIsCountedByWhichClock' \
    '      now.late - was->late);' '      now.urls_late - was->urls_late);' \
    '  ghsrv_counts_add(&to->timeouts[GHSRV_TIMEOUT_REVOCATION_URL],
      now.urls_late - was->urls_late);' \
    '  ghsrv_counts_add(&to->timeouts[GHSRV_TIMEOUT_REVOCATION_URL],
      now.late - was->late);'
plant revocation-folded-twice src/server/revocation.c testRevocation_server \
  'RevocationServer.AnAbandonedAndASharedQuestionAreCountedByName' \
    '  lf->folded = now;' ''
plant revocation-shared-as-dial src/server/revocation.c testRevocation_server \
  'RevocationServer.AnAbandonedAndASharedQuestionAreCountedByName' \
    '  ghsrv_counts_add(&to->revocation_shared, now.shared - was->shared);' \
    '  ghsrv_counts_add(&to->revocation_dials, now.shared - was->shared);'
plant revocation-unmade-uncounted src/server/revocation.c testRevocation_server \
  'RevocationServer.MemoryRefusedAtEveryPointOfAFetchLeavesNothingHeld @ revocation-unmade-counted' \
    '        if (rev->counts != NULL) {' '        if (rev->counts != NULL && i > 100) {'
plant balance-revocation src/server/revocation.c testRevocation_server \
  'RevocationServer @ balance-revocation' \
    '          ghsrv_counts_add(&rev->counts->revocation_asked, 1);' ''

# ---- What the application is told of each request --------------------------------

# Something of the client's own that is not on the list: here the first field's
# value, in the place of the label.
plant report-field-value src/observe/observe.c testReports \
  'Reports @ report-label' \
    '  f.label = label;' \
    '  memcpy(label, r->head.fields[0].value, r->head.fields[0].value_len);
  label[r->head.fields[0].value_len] = 0;
  f.label = label;'
plant report-query src/observe/observe.c testReports \
  'Reports.EveryFieldInTheClearIsItsOwnFact @ report-query' \
    "  while (n < head->target_len && head->target[n] != '?' &&
      head->target[n] != '#') {" \
    '  while (n < head->target_len) {'
plant report-fragment src/observe/observe.c testReports \
  'Reports.APathIsTheTargetUpToItsQuery @ report-path' \
    "head->target[n] != '?' &&
      head->target[n] != '#') {" \
    "head->target[n] != '?') {"
plant report-unzeroed src/observe/observe.c testReports \
  'Reports.NoOctetIsLeftFromBefore @ report-zeroed' \
    '  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->request_id' \
    '  out->size = sizeof *out;
  out->request_id'
plant report-address-whole src/observe/observe.c testReports \
  'Reports.NoOctetIsLeftFromBefore @ report-address-gaps' \
    '  memcpy(out->bytes, from->bytes, sizeof out->bytes);' \
    '  memcpy(out, from, sizeof *out);
  out->size = sizeof *out;'
plant report-path-over src/observe/observe.c testReports \
  'Reports.APathIsTheTargetUpToItsQuery @ report-path-cut' \
    '  out->path_truncated = n > GHSRV_REPORT_PATH_MAX;' \
    '  out->path_truncated = n >= GHSRV_REPORT_PATH_MAX;'
plant report-path-always src/observe/observe.c testReports \
  'Reports.APathIsTheTargetUpToItsQuery @ report-path-unasked' \
    '  if (conn->to->config.include_path) {' '  {'
plant report-connect-path src/observe/observe.c testReports \
  'Reports.APathIsTheTargetUpToItsQuery @ report-path' \
    " ||
      out->method == GHSRV_METHOD_CONNECT) {" ') {'
plant report-method-prefix src/observe/observe.c testReports \
  'Reports.MethodsAndVersionsAreOfAFixedSet @ report-method' \
    '    if (strlen(known[i].name) == head->method_len &&' \
    '    if (strlen(known[i].name) >= head->method_len &&'
plant report-version-10 src/observe/observe.c testReports \
  'Reports.MethodsAndVersionsAreOfAFixedSet @ report-version' \
    '  return minor == 0 ? GHSRV_VERSION_HTTP10 : GHSRV_VERSION_HTTP11;' \
    '  return minor == 1 ? GHSRV_VERSION_HTTP10 : GHSRV_VERSION_HTTP11;'
plant report-listener-cut src/observe/observe.c testReports \
  'Reports.ALongListenerNameIsCut @ report-listener' \
    'n > GHSRV_REPORT_LISTENER_MAX ? GHSRV_REPORT_LISTENER_MAX : n);' \
    'n > GHSRV_REPORT_LISTENER_MAX ? GHSRV_REPORT_LISTENER_MAX - 1 : n);'
plant report-port-made-up src/observe/observe.c testReports \
  'Reports.EveryFieldInTheClearIsItsOwnFact @ report-no-port' \
    '    if (!f->client_has_port) {' '    if (0) {'

# Given on the stack of a fiber.
plant report-inline-on-fiber src/observe/observe.c testReports \
  'Reports.OnAFiberTheyAreGivenByTheLoop @ report-on-a-fiber' \
    '  if (!in_call && !on_fiber) {' '  if (!in_call) {'
# Given on the stack of the application's own call: a request's, and one that
# closes a connection of its own protocol.
plant report-inline-in-a-call src/driver/driver.c testReports \
  'Reports.AHookNeverRunsInsideTheApplicationsCall @ report-inside-a-call' \
    '  leave_from(d, 1);' '  leave_from(d, 0);'
plant report-inline-in-a-close src/driver/driver.c testReports \
  'Reports.AnotherProtocolsCloseIsReportedAfterIt @ report-inside-a-close' \
    '  leave_from(d, d->is_hook);' '  leave_from(d, 0);'
plant report-after-the-call-lost src/observe/observe.c testReports \
  'Reports.AHookNeverRunsInsideTheApplicationsCall @ report-after-the-call' \
    '  if (!in_call && !on_fiber) {' '  if (in_call) {
    return;
  }
  if (!on_fiber) {'
# A post that is refused loses what the next delivery could have given, and
# what a loop being destroyed has left.
plant report-refused-post-drops src/observe/observe.c testReports \
  'Reports.WhatCannotBePostedIsCountedDropped @ report-kept' \
    '  if (!closing) {
    return;
  }' '  (void)closing;'
plant report-last-chance-missed src/observe/observe.c testReports \
  'Reports.WhatALoopBeingDestroyedCannotTakeIsGivenInIt @ report-last-chance' \
    '  if (posted == GCU_LOOP_ERR_STATE && !on_fiber) {' '  if (0) {'
plant report-posted-once src/observe/observe.c testReports \
  'Reports.OnAFiberTheyAreGivenByTheLoop @ report-posted-again' \
    '  c->posted = 0;
  drain(c);' \
    '  drain(c);'
plant report-reentrant src/observe/observe.c testReports \
  'Reports.AHookIsNotEnteredFromAHook @ report-reentered' \
    '  if ((c->first == NULL && next_error(c) == 0) || c->delivering) {' \
    '  if (c->first == NULL && next_error(c) == 0) {'
plant report-server-not-held src/observe/observe.c testReports \
  'Reports.AnEndedConnectionsReportsHoldTheServer @ report-holds-server' \
    '    (void)gcu_atomic_size_fetch_add(&c->to->posted, 1);' ''
plant report-destroy-early src/server/server.c testReports \
  'Reports.AServerWaitsForItsReports @ report-destroy-waits' \
    '  requests += gcu_atomic_size_load(&server->observer.posted);' ''
# A loop that is going takes the reports with it, ungiven.
plant report-loop-gone src/observe/observe.c testReports \
  'Reports.ALoopThatIsDestroyedGivesWhatItHad @ report-loop-destroyed' \
    '  (void)op;
  GHSRV_ObservedConn * c = (GHSRV_ObservedConn *)user_data;' \
    '  GHSRV_ObservedConn * c = (GHSRV_ObservedConn *)user_data;
  if (op->result.status != GCU_LOOP_OK) {
    while (c->first != NULL) {
      done_with(c, pop(c));
    }
  }'
plant report-record-leaked src/observe/observe.c testReports \
  'Reports @ report-record-freed' \
    '    gcu_allocator_free(c->allocator, node);' '    (void)c;'
plant report-drop-silent src/observe/observe.c testReports \
  'Reports.WhatCannotBePostedIsCountedDropped @ report-drop-counted' \
    '  while ((node = pop(c)) != NULL) {
    dropped(c);' \
    '  while ((node = pop(c)) != NULL) {'
plant report-oom-silent src/observe/observe.c testReports \
  'Reports.ARefusalWithNoMemoryIsCountedDropped @ report-oom-counted' \
    '  if (filled == NULL) {
    dropped(c);' \
    '  if (filled == NULL) {'
plant report-uncounted src/observe/observe.c testReports \
  'Reports @ report-counted' \
    '  if (c->to->counts != NULL) {
    ghsrv_counts_add(&c->to->counts->hook_calls[node' \
    '  if (0) {
    ghsrv_counts_add(&c->to->counts->hook_calls[node'

# A label given after the request has ended, before its report.
plant report-label-not-fixed src/session/session.c testReports \
  'Reports.TheLabelIsFixedWhenTheRequestEnds @ report-label-late' \
    '  ghsrv_request_fix_label(r);' ''
plant report-label-taken-late src/request/request.c testReports \
  'Reports.TheLabelIsFixedWhenTheRequestEnds @ report-label-fixed' \
    '  if (!fixed) {' '  {'

# Given twice, never, and only once the application lets go of the request.
plant report-twice src/session/session.c testReports \
  'Reports @ report-per-request' \
    '    ghsrv_observed_ended(s->config.observed, r);' \
    '    ghsrv_observed_ended(s->config.observed, r);
    ghsrv_observed_deliver(s->config.observed, 0);
    ghsrv_observed_ended(s->config.observed, r);'
plant report-same-number src/observe/observe.c testReports \
  'Reports @ report-once' \
    '  return gcu_atomic_fetch_add_u64(last, 1) + 1;' \
    '  return gcu_atomic_load_relaxed_u64(last) + 1;'
plant report-never src/session/session.c testReports \
  'Reports @ report-per-request' \
    '    ghsrv_observed_ended(s->config.observed, r);' \
    '    if (!r->cancelled) {
      ghsrv_observed_ended(s->config.observed, r);
    }'
plant report-number-lost src/observe/observe.c testReports \
  'Reports @ report-for-each' \
    '  facts->id = ghsrv_observed_request_id(c);' \
    '  (void)next(&c->to->requests);
  facts->id = ghsrv_observed_request_id(c);'
plant report-at-release src/driver/driver.c testReports \
  'Reports.ARequestsTimesAndContent @ report-at-end' \
    '    ghsrv_observed_deliver(d->observed, in_call);' ''
plant report-late-cancel src/session/session.c testReports \
  'Reports.ACanceledRequestIsReportedWhileItIsHeld @ report-at-cancel' \
    '  delivered(s, r);
  finish(s, r);' \
    '  delivered(s, r);'

# Each fact from its own place.
plant report-first-byte-late src/session/session.c testReports \
  'Reports.ARequestsTimesAndContent @ report-first-byte' \
    '  r->status = status;
  r->headed_ms = s->config.now_ms(s->config.clock_user);' \
    '  r->status = status;
  r->headed_ms = r->began_ms + (s == NULL);'
plant report-duration-zero src/session/session.c testReports \
  'Reports.ARequestsTimesAndContent @ report-duration' \
    '  r->began_ms = s->config.now_ms(s->config.clock_user);' \
    '  r->began_ms = s->config.now_ms(s->config.clock_user) - 1;'
plant report-request-bytes src/session/session.c testReports \
  'Reports.ARequestsTimesAndContent @ report-request-bytes' \
    '  r->request_bytes += ev->len;' '  r->request_bytes = ev->len;'
plant report-response-bytes src/session/session.c testReports \
  'Reports.ARequestsTimesAndContent @ report-response-bytes' \
    '      r->response_bytes += took;' '      r->response_bytes = took;'
plant report-head-bytes src/session/session.c testReports \
  'Reports.AResponseWithoutContentCountsNone @ report-head-bytes' \
    '    if (!bodiless(r)) {' '    if (1) {'
plant report-own-first-byte src/session/session.c testReports \
  'Reports.AHandlerThatFailedIsReportedWithWhatWasSent @ report-own-first-byte' \
    '      r->headed_ms = r->ended_ms;' ''
plant report-first-byte-unsent src/observe/observe.c testReports \
  'Reports.ACanceledRequestIsReportedWhileItIsHeld @ report-no-first-byte' \
    '  f.first_byte_ms = r->status != 0 ? r->headed_ms - r->began_ms : 0;' \
    '  f.first_byte_ms = r->headed_ms - r->began_ms;'
plant report-refusal-silent src/session/session.c testReports \
  'Reports.ARequestTheLibraryRefusedHasAReport @ report-refused' \
    '    ghsrv_engine_set_refused(s->engine, on_refused, s);' ''
plant report-refusal-cause src/session/session.c testReports \
  'Reports.ARequestTheLibraryRefusedHasAReport @ report-refused-cause' \
    '  f.refusal = cause;' '  f.refusal = cause != 0 ? GHSRV_REFUSE_MALFORMED : 0;'
plant report-refusal-status src/session/session.c testReports \
  'Reports.ARequestTheLibraryRefusedHasAReport @ report-refused-status' \
    '    report->status = (uint16_t)s->engine->answered;' ''
plant report-head-timeout src/session/session.c testReports \
  'Reports.AHeadThatTookTooLongHasAReport @ report-head-timeout' \
    '    report->timeout = r->timeout;' ''
plant report-memory-cause src/session/session.c testReports \
  'Reports.ARequestThatCouldNotBeMadeIsReported @ report-out-of-memory' \
    '    // memory, as the engine tells it when the engine itself is.
    refuse_reported(s, ev, GHSRV_REFUSE_OUT_OF_MEMORY,' \
    '    // memory, as the engine tells it when the engine itself is.
    refuse_reported(s, ev, GHSRV_REFUSE_OVER_BUDGET,'
plant report-resumed src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-resumed' \
    '          ghsrv_tls_record_info(record)->client_chain.resumed;' '          0;'
plant report-tls-version src/observe/observe.c testReports \
  'Reports.WhatTheConnectionSays @ report-tls-version' \
    '    out->tls_version = tls->version;' '    out->tls_version = tls->suite;'
plant report-connection-number src/observe/observe.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-id' \
    '  c->id = next(&observer->connections);' '  c->id = 1;'
plant report-peer-swapped src/observe/observe.c testReports \
  'Reports.WhatTheConnectionSays @ report-client' \
    '    f.client = r->has_addresses ? &r->peer : NULL;' \
    '    f.client = r->has_addresses ? &r->local : NULL;'
plant report-client-is-the-proxy src/observe/observe.c testProxy \
  'Proxy.AReportCarriesTheClientTheProxyNamed @ report-named-client' \
    '    f.client = r->client_has_address ? &r->client : NULL;' \
    '    f.client = r->client_has_address ? &r->peer : NULL;'
plant report-client-guessed src/observe/observe.c testProxy \
  'Proxy.AReportCarriesTheClientTheProxyNamed @ report-client-unknown' \
    '    f.client = r->client_has_address ? &r->client : NULL;' \
    '    f.client = &r->client;'
plant report-https-is-tls src/observe/observe.c testProxy \
  'Proxy.AReportCarriesTheClientTheProxyNamed @ report-https' \
    '  f.https = r->scheme != NULL && strcmp(r->scheme, "https") == 0;' \
    '  f.https = f.tls != NULL;'
plant report-refused-proxy src/session/session.c testProxy \
  'Proxy.AReportCarriesTheClientTheProxyNamed @ report-refused-client' \
    '  if (s->has_addresses && !s->config.from_proxy) {' \
    '  if (s->has_addresses) {'
plant report-held-as-canceled src/observe/observe.c testEarly_session \
  'EarlySession.AHandshakeThatFailsDispatchesNothingHeld @ report-held-outcome' \
    '    f.outcome = GHSRV_REQUEST_ENGINE_ANSWERED;' ''
plant report-too-early src/session/session.c testEarly_session \
  'EarlySession.ARefusedResourceIsAnswered425 @ report-too-early' \
    '    refuse_reported(s, ev, GHSRV_REFUSE_TOO_EARLY, answer_too_early);' \
    '    refuse_reported(s, ev, 0, answer_too_early);'
plant report-early-lost src/observe/observe.c testEarly_session \
  'EarlySession.ARefusedResourceIsAnswered425 @ report-early' \
    '  f.early = r->early;' ''
plant report-tunnel-as-content src/session/session.c testEarly_session \
  'EarlySession.AHeldTunnelKeepsWhatItsStreamCarried @ report-held-tunnel' \
    "      r->request_bytes -= ev.len; // the WebSocket's, and not content" ''
plant report-ws-bytes src/session/session.c testCounts_session \
  'CountsSession @ report-ws-bytes' \
    '  if (r->ws != NULL && ghsrv_sessws_on_body(s, r, ev)) {' \
    '  r->request_bytes += r->ws != NULL ? ev->len : 0;
  if (r->ws != NULL && ghsrv_sessws_on_body(s, r, ev)) {'
plant report-cancel-lost src/observe/observe.c testCounts_session \
  'CountsSession @ report-cancel' \
    '  f.cancel = r->end.cancel;' ''
plant report-timeout-lost src/observe/observe.c testCounts_session \
  'CountsSession @ report-timeout' \
    '  f.timeout = r->end.timeout;' ''
plant report-refusal-lost src/observe/observe.c testCounts_session \
  'CountsSession @ report-refusal' \
    '  f.refusal = r->end.refusal;' ''
plant report-status-lost src/observe/observe.c testCounts_session \
  'CountsSession @ report-status' \
    '  f.status = r->status;' ''

# ---- What the application is told of each connection -----------------------------

plant connection-unzeroed src/observe/observe.c testReports \
  'Reports.EveryFieldOfAConnectionIsItsOwnFact @ report-connection-zeroed' \
    '  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->connection_id' \
    '  out->size = sizeof *out;
  out->connection_id'
plant connection-timer-always src/observe/observe.c testReports \
  'Reports.EveryFieldOfAConnectionIsItsOwnFact @ report-timer-unasked' \
    '  if (f->timed_out) {
    out->timer = f->timer;
  }' \
    '  out->timer = f->timer;'
# Reported ahead of the last of its requests.
plant connection-first src/observe/observe.c testReports \
  'Reports @ report-connection-last' \
    '    append(c, &c->ending);' \
    '    c->ending.next = c->first;
    c->last = c->first == NULL ? &c->ending.next : c->last;
    c->first = &c->ending;'
plant connection-twice src/driver/driver.c testReports \
  'Reports @ report-connection-once' \
    '  ghsrv_observed_close(d->observed, in_call);' \
    '  if (d->observed != NULL && d->observed->has_ended) {
    GHSRV_ConnectionReport again;
    ghsrv_report_connection(d->observed, &again);
    d->observed->to->config.on_connection(
        d->observed->to->config.user_data, &again);
  }
  ghsrv_observed_close(d->observed, in_call);'
plant connection-unended src/observe/observe.c testReports \
  'Reports.AConnectionIsReportedAfterItsRequests @ report-connection-unended' \
    '  if (c->has_ended && c->to->config.on_connection != NULL) {' \
    '  if (c->to->config.on_connection != NULL) {'
plant connection-counted-as-request src/observe/observe.c testReports \
  'Reports @ report-connection-counted' \
    '                             ? GHSRV_HOOK_CONNECTION
                             : GHSRV_HOOK_REQUEST],' \
    '                             ? GHSRV_HOOK_REQUEST
                             : GHSRV_HOOK_REQUEST],'
plant connection-refusals-uncounted src/observe/observe.c testReports \
  'Reports @ report-connection-requests' \
    '  facts->id = ghsrv_observed_request_id(c);' \
    '  facts->id = next(&c->to->requests);'
plant connection-requests-unasked src/observe/observe.c testReports \
  'Reports.EitherHookAlone @ report-connection-counts' \
    '  facts->id = ghsrv_observed_request_id(c);
  if (c->to->config.on_request == NULL) {
    return NULL;
  }' \
    '  if (c->to->config.on_request == NULL) {
    return NULL;
  }
  facts->id = ghsrv_observed_request_id(c);'
plant connection-protocol-lost src/driver/driver.c testReports \
  'Reports @ report-connection-protocol' \
    '  f->protocol = d->served;' ''
plant connection-protocol-swapped src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-protocol' \
    '  f->protocol = d->served;' \
    '  f->protocol = d->served != 0 ? GHSRV_SERVED_HTTP1 : 0;'
plant connection-reason-lost src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-reason' \
    '  f->reason = reason;' '  f->reason = GNIO_END_CLOSED;
  (void)reason;'
plant connection-cause-lost src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-connection-cause' \
    '    ghsrv_session_end(d->session, &f->end);' ''
plant connection-reset-orderly src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-connection-cause' \
    '    cause = GHSRV_CONNECTION_PEER_RESET;' ''
plant connection-reset-over-cause src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-connection-cause' \
    '      end->cause != GHSRV_CONNECTION_GOAWAY_RECEIVED) {
    return;' \
    '      end->cause != GHSRV_CONNECTION_GOAWAY_RECEIVED && 0) {
    return;'
plant connection-tail-kind src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-connection-timeout' \
    '  end->timeout = timeout;' '  (void)timeout;'
plant connection-status-lost src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-connection-status' \
    '  end->status = status;' '  (void)status;'
plant connection-timer-unsaid src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-timed-out' \
    '  f->timed_out = d->timed_out;' '  f->timed_out = 0;'
plant connection-timer-stuck src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-timed-out' \
    '  d->timed_out = gnio_conn_end_reason(conn) != GNIO_END_OPEN;' \
    '  d->timed_out = 1;'
plant connection-timer-wrong src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ report-timer' \
    '  d->timer = which;' '  d->timer = GNIO_TIMEOUT_DEADLINE;'
plant connection-upgrade-forgotten src/session/session.c testReports \
  'Reports.HowEachConnectionEnded @ report-upgraded' \
    '  return s->engine->ops->major == 1 && s->stats.ws_opened > 0;' \
    '  return s->ws_upgraded;'
# One hook at a time over the whole server.
plant report-hooks-in-turn src/observe/observe.c testReports \
  'Reports.ASlowHookStallsItsOwnLoopAlone @ report-slow-hook' \
    '    report_made(c, node->request, &report);
    config->on_request(config->user_data, &report);' \
    '    static int busy;
    report_made(c, node->request, &report);
    while (__atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE)) {
    }
    config->on_request(config->user_data, &report);
    __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);'
plant connection-stop-unsaid src/driver/driver.c testReports \
  'Reports.AStopBeforeAnythingWasSaid @ report-stop-unsaid' \
    '      end->cause = GHSRV_CONNECTION_DRAIN; // Closed before it had said a thing.' ''
plant count-linger-lost src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ count-linger' \
    '    return d->is_hook ? 0 : GHSRV_TIMEOUT_LINGER;' '    return 0;'
plant count-tail-lost src/driver/driver.c testReports \
  'Reports.HowEachConnectionEnded @ count-tail' \
    '  if (fired != 0 && d->config.hooks.counts != NULL) {' \
    '  if (fired == GHSRV_TIMEOUT_LINGER && d->config.hooks.counts != NULL) {'
# The octets and the age as they were at the open, and not at the end.
plant connection-bytes-in-late src/driver/driver.c testReports \
  'Reports.AConnectionsOctetsAndAge @ report-bytes-in' \
    '  f->bytes_in = gnio_conn_bytes_in(conn);' \
    '  f->bytes_in = gnio_conn_bytes_out(conn);'
plant connection-bytes-out-gone src/driver/driver.c testReports \
  'Reports.AConnectionsOctetsAndAge @ report-bytes-out' \
    '  f->bytes_out = gnio_conn_bytes_out(conn);' \
    '  f->bytes_out = gnio_conn_bytes_out(d->conn);'
plant connection-age-lost src/driver/driver.c testReports \
  'Reports.AConnectionsOctetsAndAge @ report-age' \
    '  f->duration_ms = gnio_conn_age_ms(conn);' \
    '  f->duration_ms = gnio_conn_age_ms(d->conn);'
plant connection-resumed src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-resumed' \
    '          ghsrv_tls_record_info(record)->client_chain.resumed;' '          0;'
plant connection-hook-resumed src/driver/driver.c testReports \
  'Reports.AFailedHandshakeAndAnotherProtocol @ report-hook-resumed' \
    '    d->observed->resumed = chain.resumed;' ''
plant connection-tls-version src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-tls-version' \
    '    f->tls_version = gnio_conn_tls_version(conn);' ''
plant connection-tls-suite src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-tls-suite' \
    '    f->tls_suite = gnio_conn_tls_suite(conn);' ''
plant connection-tls-failure src/driver/driver.c testReports \
  'Reports.AFailedHandshakeAndAnotherProtocol @ report-tls-failure' \
    '    f->tls_failure = gnio_conn_tls_failure(conn);' ''
plant connection-tls-alert src/driver/driver.c testReports \
  'Reports.AFailedHandshakeAndAnotherProtocol @ report-tls-alert' \
    '    f->tls_alert = gnio_conn_tls_alert(conn);' ''
plant connection-tls-unsaid src/observe/observe.c testReports \
  'Reports.AFailedHandshakeAndAnotherProtocol @ report-connection-tls' \
    '  out->tls = f->tls != 0;' '  out->tls = f->tls_version != 0;'
plant connection-local-is-peer src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-local' \
    '    f->local = d->info.local;' '    f->local = d->info.peer;'
plant connection-peer-is-local src/driver/driver.c testReports \
  'Reports.WhatTheConnectionSays @ report-connection-peer' \
    '    f->peer = d->info.peer;' '    f->peer = d->info.local;'


# ---- Events ----------------------------------------------------------------------

plant event-listener-swallowed src/server/server.c testEvents \
  'Events.AListenerThatFailed @ event-listener-failed' \
    '  ghsrv_observer_event(&((GHSRV_Server *)ctx)->observer, &f);' \
    '  if (f.kind != GHSRV_EVENT_LISTENER_FAILED) {
    ghsrv_observer_event(&((GHSRV_Server *)ctx)->observer, &f);
  }'
plant event-backoff-swallowed src/server/server.c testEvents \
  'Events.AnAcceptThatWaits @ event-backoff' \
    '  ghsrv_observer_event(&((GHSRV_Server *)ctx)->observer, &f);' \
    '  if (f.kind == GHSRV_EVENT_LISTENER_FAILED) {
    ghsrv_observer_event(&((GHSRV_Server *)ctx)->observer, &f);
  }'
plant event-kinds-swapped src/server/server.c testEvents \
  'Events.AListenerThatFailed @ event-listener-says' \
    '  f.kind = event->kind == GNIO_SERVER_EVENT_LISTENER_FAILED' \
    '  f.kind = event->kind != GNIO_SERVER_EVENT_LISTENER_FAILED'
plant event-listener-unnamed src/server/server.c testEvents \
  'Events.AListenerThatFailed @ event-listener-says' \
    '  f.listener = event->listener;' ''
plant event-os-error-lost src/server/server.c testEvents \
  'Events.AnAcceptThatWaits @ event-backoff-says' \
    '  f.os_error = event->os_error;' ''
plant event-delay-lost src/server/server.c testEvents \
  'Events.AnAcceptThatWaits @ event-backoff-says' \
    '  f.delay_ms = event->delay_ms;' ''
plant event-net-unasked src/server/server.c testEvents \
  'Events.AListenerThatFailed @ event-listener-failed' \
    '  nc.on_event = on_net_event;' ''
plant event-stop-twice src/server/server.c testEvents \
  'Events.AStopThatEndsInTime @ event-stop-once' \
    '    // `net` ignores a second stop too; the first one'"'"'s deadline stands.' \
    '    GHSRV_EventFacts f;
    memset(&f, 0, sizeof f);
    f.kind = GHSRV_EVENT_STOP_BEGUN;
    ghsrv_events_tell(&server->events, &f);'
plant event-deadline-twice src/server/server.c testEvents \
  'Events.AStopWhoseTimeRunsOut @ event-deadline-once' \
    '    ghsrv_events_tell(&s->events, &f);
  }
}' \
    '    ghsrv_events_tell(&s->events, &f);
    ghsrv_events_tell(&s->events, &f);
  }
}'
plant event-deadline-swallowed src/server/server.c testEvents \
  'Events.AStopWhoseTimeRunsOut @ event-deadline' \
    '  nc.on_stopped = on_net_stopped;' ''
plant event-deadline-always src/server/server.c testEvents \
  'Events.AStopThatEndsInTime @ event-stop-once' \
    '  if (f.connections > 0) {' '  {'
plant event-cut-requests-lost src/session/session.c testEvents \
  'Events.AStopWhoseTimeRunsOut @ event-deadline-says' \
    '    if (r->end.cancel == GHSRV_CANCEL_DRAIN_DEADLINE) {' '    if (0) {'
plant event-cut-connections-all src/driver/driver.c testEvents \
  'Events.AStopWhoseTimeRunsOut @ event-deadline-says' \
    '  if (f->end.cause == GHSRV_CONNECTION_STOPPED_AT_DEADLINE) {' \
    '  if (f->end.cause != GHSRV_CONNECTION_NONE) {'
plant event-reload-refusals-untold src/server/server.c testEvents \
  'Events.EachReload @ event-reload' \
    '  f.kind = GHSRV_EVENT_RELOADED;
  f.reload = kind;' \
    '  if (result != GHSRV_OK) {
    return result;
  }
  f.kind = GHSRV_EVENT_RELOADED;
  f.reload = kind;'
plant event-reload-kind-lost src/server/server.c testEvents \
  'Events.EachReload @ event-reload-says' \
    '  f.reload = kind;' ''
plant event-reload-result-lost src/server/server.c testEvents \
  'Events.EachReload @ event-reload-says' \
    '  f.result = result;' ''
plant event-reload-unnamed src/server/server.c testEvents \
  'Events.EachReload @ event-reload-says' \
    '  f.listener = listener;' '  (void)listener;'
plant event-record-unnamed src/server/listener.c testEvents \
  'Events.EachReload @ event-reload-says' \
    '      config->net.name != NULL ? config->net.name : "");' '      "");'
# A stop lets go of the server before its last use of it.
plant stop-lets-go-early src/server/server.c testEvents \
  'Events.ADestroyWaitsForAStopToReturn @ stop-holds-server' \
    '  while (server->in_stop) {' '  while (0) {'

# A loop's fetcher off the list before its memory is back.
plant revocation-freed-uncounted src/server/revocation.c testRevocation_server \
  'RevocationServer.ALoopsFetcherIsCountedUntilItIsFreed @ revocation-freed-counted' \
    '  ghsrv_fetch_destroy(lf->core);
  gcu_allocator_free(rev->budget_alloc, lf);
  (void)GCU_MUTEX_UNLOCK(rev->lock);' \
    '  (void)GCU_MUTEX_UNLOCK(rev->lock);
  ghsrv_fetch_destroy(lf->core);
  gcu_allocator_free(rev->budget_alloc, lf);'

# Told inside the call that led to it.
plant event-inline src/server/events.c testEvents \
  'Events.NoneIsToldInsideTheCallThatLedToIt @ event-inside-a-call' \
    '    q->waiting++;
    node->counted = 1;
    append(q, node);
    send_all(q);
  }
  (void)GCU_MUTEX_UNLOCK(q->lock);' \
    '  }
  (void)GCU_MUTEX_UNLOCK(q->lock);
  ghsrv_observer_give(q->to, &node->event);
  node_free(q, node);'
plant event-waiting-unbounded src/server/events.c testEvents \
  'Events.SoManyWaitAndTheStop @ event-waiting-bound' \
    '  if (q->waiting == GHSRV_EVENTS_WAITING_MAX) {' '  if (0) {'
plant event-waiting-for-ever src/server/events.c testEvents \
  'Events.SoManyWaitAndTheStop @ event-waiting-again' \
    '      q->waiting--;' ''
plant event-taken-uncounted src/server/events.c testEvents \
  'Events.SoManyAreUntoldWithTheOnesTaken @ event-taken-bound' \
    '  q->last = &q->first;
  return all;' '  q->last = &q->first;
  q->waiting = 0;
  return all;' \
    '      q->waiting--;' ''
plant event-newest-first src/server/events.c testEvents \
  'Events.NoneIsToldInsideTheCallThatLedToIt @ event-order' \
    '  *q->last = node;
  q->last = &node->next;' \
    '  node->next = q->first;
  q->first = node;'
plant event-not-resumed src/server/server.c testEvents \
  'Events.TheyWaitForALoop @ event-waits-for-a-loop' \
    '  ghsrv_events_resume(&server->events);' ''
plant event-server-not-held src/server/events.c testEvents \
  'Events.OneOnItsWayHoldsTheServer @ event-holds-server' \
    '  (void)gcu_atomic_size_fetch_add(&q->to->posted, 1);
  q->posted = 1;' '  q->posted = 1;' \
    '  // Last: the server may be destroyed from here on.
  (void)gcu_atomic_size_fetch_sub(&q->to->posted, 1);' ''
plant event-posted-once src/server/events.c testEvents \
  'Events.OneOnItsWayHoldsTheServer @ event-posted-again' \
    '  q->posted = 0;
  (void)GCU_MUTEX_UNLOCK(q->lock);' \
    '  (void)GCU_MUTEX_UNLOCK(q->lock);'
plant event-in-a-hook src/server/events.c testEvents \
  'Events.ALoopThatIsDestroyedTellsOfWhatItHad @ event-reentered' \
    '  if (q->waiting == GHSRV_EVENTS_WAITING_MAX) {' \
    '  if (q->posted && q->first == NULL) {
    (void)GCU_MUTEX_UNLOCK(q->lock);
    ghsrv_observer_give(q->to, &node->event);
    (void)GCU_MUTEX_LOCK(q->lock);
    node_free(q, node);
  } else if (q->waiting == GHSRV_EVENTS_WAITING_MAX) {'
plant event-loop-gone src/server/events.c testEvents \
  'Events.ALoopThatIsDestroyedTellsOfWhatItHad @ event-loop-destroyed' \
    '    if (post(q)) {' '    if (post(q) || 1) {'
plant event-last-round-endless src/server/events.c testEvents \
  'Events.AHookThatRetriesTheSettingsLetsTheServerEnd @ event-last-round' \
    '  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = take(q);' \
    'again:
  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = take(q);' \
    '    if (q->stopping) {
      drop_waiting(q);
    }' \
    '    (void)GCU_MUTEX_UNLOCK(q->lock);
    goto again;'
plant event-round-goes-on src/server/events.c testEvents \
  'Events.OneRoundATurn @ event-round-a-turn' \
    '  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = take(q);' \
    'again:
  (void)GCU_MUTEX_LOCK(q->lock);
  GHSRV_EventNode * node = take(q);' \
    '    if (post(q)) {
      (void)GCU_MUTEX_UNLOCK(q->lock);
      return;
    }' \
    '    if (1) {
      (void)GCU_MUTEX_UNLOCK(q->lock);
      goto again;
    }'
plant event-dropped-with-no-stop src/server/events.c testEvents \
  'Events.WhatADestroyedLoopsHooksLedToWaitsForTheNext @ event-kept-for-a-loop' \
    '    if (q->stopping) {
      drop_waiting(q);' \
    '    {
      drop_waiting(q);'
plant event-no-loop-silent src/server/events.c testEvents \
  'Events.WithNoLoopToComeTheyAreCountedDropped @ event-no-loop-dropped' \
    '    next = node->next;
    dropped(q);' '    next = node->next;'
plant event-close-not-reserved src/server/server.c testEvents \
  'Events.EveryListenerClosedIsToldOf @ every-close-told' \
    '    ghsrv_events_tell_reserved(&((GHSRV_Server *)ctx)->events, &f);' \
    '    ghsrv_events_tell(&((GHSRV_Server *)ctx)->events, &f);'
plant event-close-dropped-by-a-stop src/server/events.c testEvents \
  'Events.AListenerGivenBackAfterAStopIsToldOf @ close-after-a-stop-told' \
    '  (void)GCU_MUTEX_LOCK(q->lock);
  append(q, node);' \
    '  (void)GCU_MUTEX_LOCK(q->lock);
  append(q, node);
  if (q->stopping) {
    drop_waiting(q);
  }'
plant event-close-no-loop-silent src/server/events.c testEvents \
  'Events.AListenerGivenBackAfterAStopIsToldOf @ close-without-a-loop-counted' \
    '    next = node->next;
    dropped(q);' '    next = node->next;'
plant close-failure-hidden src/server/server.c testEvents \
  'Events.ACloseThatCannotBeAskedForIsReported @ close-not-asked-told' \
    '  give_back(server, r);
  call_done(server);
  return result;
}

// For tests: run by a stop' \
    '  give_back(server, r);
  call_done(server);
  return GHSRV_OK;
}

// For tests: run by a stop'
plant close-failure-forgets src/server/server.c testEvents \
  'Events.ACloseThatCannotBeAskedForIsReported @ close-asked-again' \
    '    r->net = listener;
    r->given_back = 0;' ''
plant event-reserve-leaked src/server/events.c testEvents \
  'Events @ event-freed' \
    '  while (q->reserve != NULL) {
    ghsrv_events_unreserve(q);
  }' ''
plant event-drop-uncounted src/server/events.c testEvents \
  'Events.OneWithNoMemoryIsCountedDropped @ event-dropped' \
    '  if (node == NULL) {
    dropped(q);
    return;' \
    '  if (node == NULL) {
    return;'
plant event-leaked src/server/events.c testEvents \
  'Events @ event-freed' \
    '  if (node != &q->stop) {
    gcu_allocator_free(q->allocator, node);
  }' '  (void)q;
  (void)node;'
plant event-uncounted src/observe/observe.c testEvents \
  'Events @ report-event-counted' \
    '    ghsrv_counts_add(&observer->counts->hook_calls[GHSRV_HOOK_EVENT], 1);' ''
plant event-unzeroed src/observe/observe.c testEvents \
  'Events.EveryFieldIsItsOwnFact @ report-event-zeroed' \
    '  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->kind = f->kind;' \
    '  out->size = sizeof *out;
  out->kind = f->kind;'
plant event-errors-untold src/session/session.c testEvents \
  'Events.AnInternalErrorOnAConnection @ event-internal' \
    '        now_counted.engine.internal_errors - s->folded.engine.internal_errors);' \
    '        0);'
plant event-errors-summed src/session/session.c testEvents \
  'Events.AnInternalErrorOnAConnection @ event-internal-says' \
    '        now_counted.engine.internal_errors - s->folded.engine.internal_errors);' \
    '        now_counted.engine.internal_errors == s->folded.engine.internal_errors
            ? 0
            : now_counted.engine.internal_errors);'
plant event-errors-one-place src/session/session.c testEvents \
  'Events.AnInternalErrorOnAConnection @ event-internal-says' \
    '        s->engine->ops->major == 2 ? GHSRV_PLACE_HTTP2 : GHSRV_PLACE_HTTP1,' \
    '        GHSRV_PLACE_HTTP1,'
plant event-errors-unnamed src/observe/observe.c testEvents \
  'Events.AnInternalErrorOnAConnection @ event-internal-says' \
    '      f.listener = c->listener;' ''
plant event-errors-not-dropped src/observe/observe.c testEvents \
  'Events.ErrorsThatCannotBeToldAreCountedDropped @ event-errors-dropped' \
    '  for (int place; (place = next_error(c)) != 0;) {
    dropped(c);' \
    '  for (int place; (place = next_error(c)) != 0;) {'
plant event-accept-error-untold src/server/server.c testEvents \
  'Events.AnInternalErrorOnAnAccept @ event-internal-accept' \
    '      internal_error(s, GHSRV_PLACE_ACCEPT);
    }' \
    '    }'
plant event-driver-error-untold src/driver/driver.c testDriver \
  'H1Socket.AnInternalErrorIsCounted @ event-internal-driver' \
    '  ghsrv_observed_errors(d->observed, GHSRV_PLACE_CONNECTION, 1);' ''
plant event-only-hook-unasked src/observe/observe.c testEvents \
  'Events.TheOnlyHook @ event-only-hook' \
    '          observer->config.on_connection != NULL ||
          observer->config.on_event != NULL);' \
    '          observer->config.on_connection != NULL);'

# ---- What a peer sends ------------------------------------------------------------

# Each place a peer can put an octet, into a report that has room for it.
plant obs-authority src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-label' \
    '  out->client_source = f->client_source;' \
    '  out->client_source = f->client_source;
  if (f->head != NULL && f->head->authority_len == 24) {
    memcpy(out->label + 30, f->head->authority, 24);
  }'
plant obs-sni src/observe/observe.c testSentinels \
  'Sentinels.OverTls @ sentinel-label' \
    '    out->client_auth = tls->client_auth;' \
    '    out->client_auth = tls->client_auth;
    if (tls->server_name_len > 30) {
      memcpy(out->label + 30, tls->server_name, 30);
    }'
plant obs-cert-name src/observe/observe.c testSentinels \
  'Sentinels.OverTls @ sentinel-path' \
    '    out->client_auth = tls->client_auth;' \
    '    out->client_auth = tls->client_auth;
    if (tls->client_chain.count > 0 && tls->client_chain.der_len[0] > 200) {
      memcpy(out->path + 1, tls->client_chain.der[0], 200);
    }'
plant obs-method-string src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-label' \
    '  out->method = method_kind(f->head);' \
    '  out->method = method_kind(f->head);
  if (f->head != NULL && f->head->method_len == 24) {
    memcpy(out->label + 30, f->head->method, 24);
  }'
plant obs-label-from-path src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-label' \
    '  if (f->label != NULL) {' \
    '  if (f->head != NULL && f->head->target_len > 60) {
    memcpy(out->label, f->head->target, 60);
  } else if (f->label != NULL) {'
plant obs-early-octets src/observe/observe.c testSentinels \
  'Sentinels.InEarlyData @ sentinel-label' \
    '  out->early = f->early;' \
    '  out->early = f->early;
  if (f->early != GHSRV_EARLY_NONE && f->head->field_count > 0) {
    const GHSRV_Field * last = &f->head->fields[f->head->field_count - 1];
    memcpy(out->label + 30, last->value, last->value_len > 24 ? 24 : last->value_len);
  }'
plant obs-field-value src/observe/observe.c testSentinels \
  'Sentinels.OverTls @ sentinel-path' \
    '  out->early = f->early;' \
    '  out->early = f->early;
  if (f->head != NULL && f->head->field_count > 5) {
    memcpy(out->path + 1, f->head->fields[4].value,
        f->head->fields[4].value_len > 24 ? 24 : f->head->fields[4].value_len);
  }'
plant obs-path-default-on src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-path' \
    '  if (conn->to->config.include_path) {' '  {'
plant obs-query src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-path' \
    "  while (n < head->target_len && head->target[n] != '?' &&" \
    "  while (n < head->target_len &&"
# Somewhere that is no field at all.
plant obs-in-a-number src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-request' \
    '  out->request_bytes = f->request_bytes;' \
    '  if (f->head != NULL && f->head->target_len > 16) {
    memcpy(&out->request_bytes, f->head->target + 4, 8);
  }'
# A number the peer chose, as it was sent: its error code, and the length it
# declared.
plant report-h2-code-raw src/observe/observe.c testReports \
  'Reports.AnErrorCodeOfNoRegistryIsOther @ report-h2-code' \
    '  out->h2_code = f->end.h2_code < GHSRV_H2_CODE_OTHER ? f->end.h2_code
                                                      : GHSRV_H2_CODE_OTHER;' \
    '  out->h2_code = f->end.h2_code;'
plant obs-h2-code src/observe/observe.c testSentinels \
  'Sentinels.NoNumberAPeerChose @ sentinel-connection-number' \
    '  out->h2_code = f->end.h2_code < GHSRV_H2_CODE_OTHER ? f->end.h2_code
                                                      : GHSRV_H2_CODE_OTHER;' \
    '  out->h2_code = f->end.h2_code;'
plant obs-declared-length src/observe/observe.c testSentinels \
  'Sentinels.NoNumberAPeerChose @ sentinel-request-number' \
    '  out->request_bytes = f->request_bytes;' \
    '  out->request_bytes = f->request_bytes;
  for (size_t i = 0; f->head != NULL && i < f->head->field_count; i++) {
    const GHSRV_Field * field = &f->head->fields[i];
    if (field->name_len == 14 && field->value_len == 10) {
      for (size_t k = 0; k < 10; k++) {
        out->request_bytes =
            out->request_bytes * 10 + (uint64_t)(field->value[k] - 48);
      }
    }
  }'
plant obs-connection-sni src/driver/driver.c testSentinels \
  'Sentinels.OverTls @ sentinel-connection' \
    '  f->bytes_out = gnio_conn_bytes_out(conn);' \
    '  f->bytes_out = gnio_conn_bytes_out(conn);
  const GHSRV_TlsInfo * info = ghsrv_tls_record_info(d->tls);
  char * name = d->observed->listener;
  if (info != NULL && info->server_name_len > 24 && strlen(name) < 39) {
    memcpy(name + strlen(name), info->server_name, 24);
  }'
# An octet that is no field's.
plant obs-event-stack src/observe/observe.c testEvents \
  'Events @ report-event-only-named' \
    '  memset(out, 0, sizeof *out);
  out->size = sizeof *out;
  out->kind = f->kind;' \
    '  memset(out, 0, sizeof *out);
  out->listener[GHSRV_REPORT_LISTENER_MAX] = 1;
  out->size = sizeof *out;
  out->kind = f->kind;'
plant obs-request-tail src/observe/observe.c testReports \
  'Reports @ report-only-named' \
    '  out->request_id = f->id;' \
    '  out->listener[GHSRV_REPORT_LISTENER_MAX] = 1;
  out->request_id = f->id;'
plant obs-connection-tail src/observe/observe.c testReports \
  'Reports @ report-connection-only-named' \
    '  out->requests = conn->requests;' \
    '  out->listener[GHSRV_REPORT_LISTENER_MAX] = 1;
  out->requests = conn->requests;'
# A number for each method a peer thinks of.
plant series-from-peer src/observe/observe.c testSentinels \
  'Sentinels.NothingAPeerNamesMakesACounter @ sentinel-series' \
    '  out->method = method_kind(f->head);' \
    '  out->method = method_kind(f->head);
  if (f->head != NULL) {
    ghsrv_counts_add(
        &conn->to->counts->refusals[1 + f->head->method_len % 4], 1);
  }'
# What an earlier request left behind, in an event.
plant obs-event-from-a-request src/observe/observe.c testSentinels \
  'Sentinels.InTheClearBehindAProxy @ sentinel-event' \
    '  out->method = method_kind(f->head);' \
    '  out->method = method_kind(f->head);
  if (f->head != NULL && f->head->target_len > 60) {
    memcpy(leaked, f->head->target, 60);
  }' \
    '// The target up to its query, when it is a path.' \
    'static char leaked[GHSRV_REPORT_LISTENER_MAX + 1];
' \
    '  if (f->listener != NULL) {' \
    '  if (f->listener == NULL) {
    memcpy(out->listener, leaked, sizeof leaked);
  } else {'
plant observe-config-ignored src/server/server.c testReports \
  'Reports.WhatTheConfigurationAsksFor @ report-config' \
  '  ghsrv_observer_init(&s->observer, &config->observe, &s->counts);' \
  '  ghsrv_observer_init(&s->observer, NULL, &s->counts);'

plant observe-config-without-events src/server/server.c testReports \
  'Reports.WhatTheConfigurationAsksFor @ report-config-event' \
  '  ghsrv_observer_init(&s->observer, &config->observe, &s->counts);' \
  '  GHSRV_ObserveConfig asked = config->observe;
  asked.on_event = NULL;
  ghsrv_observer_init(&s->observer, &asked, &s->counts);'

plant observe-config-without-connections src/server/server.c testReports \
  'Reports.WhatTheConfigurationAsksFor @ report-config-connection' \
  '  ghsrv_observer_init(&s->observer, &config->observe, &s->counts);' \
  '  GHSRV_ObserveConfig asked = config->observe;
  asked.on_connection = NULL;
  ghsrv_observer_init(&s->observer, &asked, &s->counts);'

plant observe-config-without-the-path src/server/server.c testReports \
  'Reports.WhatTheConfigurationAsksFor @ report-config-path' \
  '  ghsrv_observer_init(&s->observer, &config->observe, &s->counts);' \
  '  GHSRV_ObserveConfig asked = config->observe;
  asked.include_path = false;
  ghsrv_observer_init(&s->observer, &asked, &s->counts);'

plant names-outcome-swapped src/observe/names.c testNames \
  'Names.AreTheCountsOwn @ name-outcome' \
  '  case GHSRV_REQUEST_FAILED_CUT:
    return "failed_cut";' \
  '  case GHSRV_REQUEST_FAILED_CUT:
    return "failed";'

plant names-refusal-other-word src/observe/names.c testNames \
  'Names.AreTheCountsOwn @ name-refusal' \
  '    return "over_budget";' \
  '    return "budget";'

plant names-timeout-other-word src/observe/names.c testNames \
  'Names.AreTheCountsOwn @ name-timeout' \
  '    return "body_progress";' \
  '    return "body";'

plant names-protocol-other-word src/observe/names.c testNames \
  'Names.AreTheCountsOwn @ name-protocol' \
  '  case GHSRV_SERVED_HTTP2:
    return "http2";' \
  '  case GHSRV_SERVED_HTTP2:
    return "h2";'

plant names-reload-other-word src/observe/names.c testNames \
  'Names.AreTheCountsOwn @ name-reload' \
  '    return "ticket_key";' \
  '    return "key";'

plant names-cancel-as-timeout src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-cancel' \
  '  case GHSRV_CANCEL_DRAIN_DEADLINE:
    return "drain_deadline";' \
  '  case GHSRV_CANCEL_DRAIN_DEADLINE:
    return "timeout";'

plant names-connection-deadline-as-drain src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-connection' \
  '    return "stopped_at_deadline";' \
  '    return "drain";'

plant names-event-other-word src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-event' \
  '    return "accept_backoff";' \
  '    return "backoff";'

plant names-place-other-word src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-place' \
  '  case GHSRV_PLACE_ACCEPT:
    return "accept";' \
  '  case GHSRV_PLACE_ACCEPT:
    return "destroy";'

plant names-version-swapped src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-version' \
  '    return "HTTP/1.0";' \
  '    return "HTTP/1.1";'

plant names-method-swapped src/observe/names.c testNames \
  'Names.OfEveryOtherValue @ name-method' \
  '    return "PUT";' \
  '    return "POST";'

plant names-limit-off-by-one src/observe/names.c testNames \
  'Names.OfTheLimits @ name-limit' \
  '    return ghsrv_limits_name((size_t)n - 1);' \
  '    return ghsrv_limits_name((size_t)n % ghsrv_limits_count());'

plant names-limit-fixed-swapped src/observe/names.c testNames \
  'Names.OfTheLimits @ name-limit-fixed' \
  '    return "ws_size";' \
  '    return "ws_calm";'

plant names-limit-past-the-last src/observe/names.c testNames \
  'Names.OfTheLimits @ name-limit-past' \
  '(size_t)n <= ghsrv_limits_count()' \
  '(size_t)n <= ghsrv_limits_count() + 1'

plant names-limit-nonsense src/observe/names.c testNames \
  'Names.OfNothingAndOfNonsense @ name-limit-nonsense' \
  '    return "ws_calm";
  }
  return UNNAMED;' \
  '    return "ws_calm";
  }
  return n < 0 ? "none" : UNNAMED;'

plant names-nothing-is-unknown src/observe/names.c testNames \
  'Names.OfNothingAndOfNonsense @ name-none' \
  '  case GHSRV_REFUSE_TOO_EARLY:
    return "too_early";
  }
  return value == 0 ? "none" : UNNAMED;' \
  '  case GHSRV_REFUSE_TOO_EARLY:
    return "too_early";
  }
  return UNNAMED;'

plant request-id-lost src/request/request.c testReports \
  'Reports.WhatTheConfigurationAsksFor @ report-request-id' \
  '  return request == NULL ? 0 : request->id;' \
  '  (void)request;
  return 0;'

# ---- The fit example ----

# A fiber begun after the handler has returned: the client is asked for what is
# then refused.
plant fit-begun-late examples/fit.h testFit \
  'Fit.AFormRefusedBeforeItIsSent @ fit-refused-unasked' \
    '      fit_resume(own);
      return 1;' \
    '      fit_wake_call(own);
      return 1;'

# An application framework is only worth showing if what it promises holds, and
# each of these is a promise examples/fit.h makes.
plant fit-cap-unchecked examples/fit.h testFit \
  'Fit.NoMoreFibersThanAsked @ fit-fiber-cap' \
    '  if (now > app->config.fibers_max ||' '  if (now > SIZE_MAX - 1 ||'
plant fit-cap-kept examples/fit.h testFit \
  'Fit.NoMoreFibersThanAsked @ fit-fiber-given-back' \
    '    (void)gcu_atomic_size_fetch_add(&app->refused, 1);' \
    '    (void)gcu_atomic_size_fetch_add(&app->refused, 1);
    (void)gcu_atomic_size_fetch_add(&app->fibers, 1);'
plant fit-refused-uncounted examples/fit.h testFit \
  'Fit.NoMoreFibersThanAsked @ fit-refused' \
    '    (void)gcu_atomic_size_fetch_add(&app->refused, 1);' ''
plant fit-fibers-most-stuck examples/fit.h testFit \
  'Fit.TheCounts @ fit-fibers-most' \
    '    if (now > gcu_atomic_size_load(&app->fibers_most)) {' \
    '    if (now > gcu_atomic_size_load(&app->fibers_most) + 1) {'
plant fit-canceled-kept examples/fit.h testFit \
  'Fit.NoMoreFibersThanAsked @ fit-fiber-canceled' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (call->responded) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'
plant fit-reset-kept examples/fit.h testFit \
  'Fit.AStormOfResetsOverFibers @ fit-reset-ends-fibers' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (strcmp(ghsrv_request_protocol(call->request), "HTTP/2") != 0) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'
plant fit-one-loop-runs examples/fit.h testFit \
  'Fit.FibersOnSeveralLoops @ fit-every-loop' \
    '  for (size_t i = 0; i < app->loop_count; i++) {
    if (app->loops[i].loop == loop) {' \
    '  for (size_t i = 0; i < app->loop_count && i < 1; i++) {
    if (app->loops[i].loop == loop) {' \
    '  FitClient * client = fit_enter(app, call->request);' \
    '  FitClient * client =
      call->home == NULL ? NULL : fit_enter(app, call->request);'
plant fit-deadline-silent examples/fit.h testFit \
  'Fit.ARequestThatIsOutOfTime @ fit-out-of-time' \
    '      fit_say(call, 504, "out of time\n");' \
    '      fit_say(call, 408, "out of time\n");'
plant fit-every-loop-is-the-first examples/fit.h testFit \
  'Fit.WhatCannotBeStarted @ fit-loops' \
    '  int ok = count > 0 && count <= FIT_LOOPS_MAX;' '  int ok = 1;'
plant fit-tenant-any examples/fit.h testFit 'Fit.TheRoutes @ fit-route' \
    '    if (fit_same_letters(head->authority, len, app->config.tenants[i].host)) {' \
    '    if (len >= 8) {'
plant fit-tenant-with-port examples/fit.h testFit 'Fit.TheRoutes @ fit-route' \
    '  return colon == NULL ? len : (size_t)(colon - authority);' \
    '  return colon == NULL ? len : len;'
plant fit-tenant-literal examples/fit.h testFit 'Fit.TheRoutes @ fit-route' \
    "  if (authority[0] == '[') {" \
    "  if (authority[0] == ']') {"
plant fit-tenant-late examples/fit.h testFit 'Fit.TheRoutes @ fit-route-says' \
    '    if (call.tenant == NULL) {' '    if (call.tenant == NULL && route != NULL) {'
plant fit-query-in-the-route examples/fit.h testFit 'Fit.TheRoutes @ fit-route' \
    "  const char * mark = (const char *)memchr(head->target, '?', path_len);" \
    "  const char * mark = (const char *)memchr(head->target, '#', path_len);"
plant fit-head-refused examples/fit.h testFit 'Fit.TheRoutes @ fit-head' \
    '              strcmp(routes[i].method, "GET") == 0)) {' \
    '              strcmp(routes[i].method, "GET") != 0)) {'
plant fit-client-is-the-peer examples/fit.h testFit \
  'Fit.WhoAsksThroughAProxy @ fit-client' \
    '    GCU_Socket_Address address = client.address;' \
    '    GCU_Socket_Address address;
    (void)ghsrv_request_peer_address(call->request, &address);'
# The counts for whoever reaches the public listener, and for whoever has a
# name that leads to this machine.
plant fit-stats-public examples/fit.h testFit \
  'Fit.WhoAsksThroughAProxy @ fit-stats-public' \
    '      {"GET", "/ready", fit_ready, 0},' \
    '      {"GET", "/ready", fit_ready, 0},
      {"GET", "/_stats", fit_stats, 0},'
plant fit-stats-everywhere examples/fit.h testFit \
  'Fit.WhoMayReadTheCounts @ fit-stats-listens' \
    '  if (gcu_socket_address_parse(&at, "127.0.0.1", port) != GCU_SOCKET_OK) {' \
    '  if (gcu_socket_address_parse(&at, "0.0.0.0", port) != GCU_SOCKET_OK) {'
plant fit-stats-any-name examples/fit.h testFit \
  'Fit.WhoMayReadTheCounts @ fit-stats-name' \
    '  if (!fit_is_loopback(head->authority, head->authority_len)) {' '  if (0) {'
plant fit-stats-any-address examples/fit.h testFit \
  'Fit.WhoMayReadTheCounts @ fit-stats-name' \
    '      address.family == GCU_SOCKET_IPV4 && address.bytes[0] == 127;' \
    '      address.family == GCU_SOCKET_IPV4;'
# One client with every fiber, and a request with no end.
plant fit-client-uncapped examples/fit.h testFit \
  'Fit.OneClientsShareOfTheFibers @ fit-client-share' \
    '      (c != NULL && c->fibers >= app->config.fibers_per_client)) {' \
    '      (c != NULL && c->fibers >= app->config.fibers_max)) {'
plant fit-client-whole-address examples/fit.h testFit \
  'Fit.OneClientsShareOfTheFibers @ fit-client-share' \
    '    memcpy(key + 1, b, 8);' '    memcpy(key + 1, b + 8, 8);'
plant fit-client-is-everyone examples/fit.h testFit \
  'Fit.OneClientsShareOfTheFibers @ fit-client-other' \
    '    key[0] = 4;
    memcpy(key + 1, b, 4);' '    key[0] = 4;'
plant fit-client-never-back examples/fit.h testFit \
  'Fit.OneClientsShareOfTheFibers @ fit-client-place-back' \
    '  if (--client->fibers == 0) {' '  if (client->fibers == 1 && --client->fibers == 0) {'
plant fit-client-kept examples/fit.h testFit \
  'Fit.OneClientsShareOfTheFibers @ fit-client-forgotten' \
    '    *at = client->next;
    free(client);' '    (void)at;'
plant fit-no-time-of-its-own examples/fit.h testFit \
  'Fit.EveryRouteHasATime @ fit-route-time' \
    '  return ghsrv_fiber_deadline_in(ms > 0 && ms < most_ms ? ms : most_ms);' \
    '  return ms > 0 ? ghsrv_fiber_deadline_in(ms < most_ms ? ms : most_ms)
                : GHSRV_FIBER_NO_DEADLINE;'
plant fit-time-lengthened examples/fit.h testFit \
  'Fit.EveryRouteHasATime @ fit-route-time-longer' \
    'ms > 0 && ms < most_ms ? ms : most_ms' 'ms > 0 ? ms : most_ms'
plant fit-ws-quiet-for-ever examples/fit.h testFit_socket \
  'FitSocket.OneThatSaysNothing @ fit-ws-quiet' \
    '    const uint64_t quiet = fit_deadline(call->app, FIT_QUIET_MS);' \
    '    const uint64_t quiet = GHSRV_FIBER_NO_DEADLINE;'
# A loop that writes the log itself waits for whoever reads it.
plant fit-log-in-the-hook examples/fit.h testFit \
  'Fit.ALogNobodyReadsHoldsNothingUp @ fit-log-blocks' \
    '  log_put(app->config.log, line->data, line->len);' \
    '  (void)fwrite(line->data, 1, line->len, app->config.log->file);
  (void)fflush(app->config.log->file);
  free(line->data);'
plant log-close-for-ever examples/log.h testOptions \
  'Options.ALogThatIsNotReadDropsLines @ log-close-waits' \
    '  if (!closed) {
    return 0;
  }' '  if (!closed) {
    return 1;
  }'
plant log-drop-unsaid examples/log.h testOptions \
  'Options.ALogThatIsNotReadDropsLines @ log-says-dropped' \
    '      last.dropped = log->missing;' ''
plant log-octets-unbounded examples/log.h testOptions \
  'Options.ALogHoldsSoManyOctets @ log-octets' \
    '  if (data == NULL || log->count == LOG_LINES_MAX ||
      len > LOG_BYTES_MAX - log->bytes) {' \
    '  if (data == NULL || log->count == LOG_LINES_MAX) {'
plant log-lost-uncounted examples/log.h testOptions \
  'Options.ALogNobodyHasAnyMore @ log-lost' \
    '      log->dropped += lines;' ''
# A line that says how many are missing before it, lost in its turn: those have
# been counted.
plant log-lost-counted-again examples/log.h testOptions \
  'Options.ALogNobodyHasAnyMore @ log-lost-once' \
    '      log->dropped += lines;' '      log->dropped += lines + said;'
plant log-sigpipe-ends-it examples/options.h testOptions \
  'Options.ALogNobodyHasAnyMore @ log-sigpipe' \
    '  ignore.sa_handler = SIG_IGN;' '  ignore.sa_handler = SIG_DFL;'
plant option-number-wraps examples/number.h testOptions \
  'Options.ANumberIsDigitsAlone @ option-number' \
    '    if (digit > 9 || value > (UINT64_MAX - digit) / 10) {' \
    '    if (digit > 9) {'
plant option-number-signed examples/number.h testOptions \
  'Options.ANumberIsDigitsAlone @ option-number' \
    '  if (*text == '"'\0'"') {
    return 0;
  }' \
    '  if (*text == '"'\0'"') {
    return 0;
  }
  text += *text == '"'+'"' && text[1] != '"'\0'"';'
plant option-number-kept examples/number.h testOptions \
  'Options.ANumberIsDigitsAlone @ option-number-value' \
    '  *out = value;' '  *out = value == 0 ? *out : value;'
# Part of a chain served as if it were all of it.
plant chain-cut-taken examples/options.h testOptions \
  'Options.AChainIsTheWholeFile @ chain-cut' \
    '          return "it is cut short";' '          break;'
plant chain-damage-ends-it examples/options.h testOptions \
  'Options.AChainIsTheWholeFile @ chain-damaged' \
    '      problem = "a block of it is damaged or cut short";' \
    '      free(der);
      return id->chain_count > 0 ? NULL : "damaged";'
plant chain-unread examples/options.h testOptions \
  'Options.AChainIsTheWholeFile @ chain-not-one' \
    '      } else if (gcert_x509_parse(der, got, &parsed) != GCERT_OK) {' \
    '      } else if (((void)parsed, 0)) {'
plant chain-rest-dropped examples/options.h testOptions \
  'Options.AChainIsTheWholeFile @ chain-too-many' \
    '        problem = "it holds too many certificates";' \
    '        free(der);
        return NULL;'
plant chain-first-only examples/options.h testOptions \
  'Options.AChainIsTheWholeFile @ chain-whole' \
    '      id->chain_count++;' '      id->chain_count += id->chain_count == 0;'
plant chain-file-unnamed examples/options.h testOptions \
  'Options.AReloadIsOfEveryFileOrNone @ chain-says-which' \
    '    log_say(o->log, "%s: %s: %s\n", o->program, id->cert_file, problem);' \
    '    log_say(o->log, "%s: %s\n", o->program, problem);'
plant reload-first-taken examples/options.h testOptions \
  'Options.AReloadIsOfEveryFileOrNone @ reload-half' \
    '      r = GHSRV_ERR_INVALID;
      break;' \
    '      r = GHSRV_ERR_INVALID;
      o->identities[0].chain_count = other[0].chain_count;
      break;'
plant reload-refused-kept examples/options.h testOptions \
  'Options.AReloadIsOfEveryFileOrNone @ reload-refused' \
    '  for (int back = 0; back < 2 && loaded == o->id_count; back++) {' \
    '  for (int back = 0; back < 1 && loaded == o->id_count; back++) {'
plant settings-empty-taken examples/fit_settings.h testFit_socket \
  'FitSettings.AFileThatSetsNothing @ settings-empty' \
    '  if (given == 0) {' '  if (given == SIZE_MAX) {'
plant settings-nul-taken examples/fit_settings.h testFit_socket \
  'FitSettings.ANulIsNoPartOfOne @ settings-nul' \
    '      if (c == '"'\0'"') {
        return "a NUL octet";
      }' ''
plant fit-stats-cut examples/fit.h testFit 'Fit.TheCounts @ fit-stats-whole' \
    '  fit_stat(&text, "fit.refused", gcu_atomic_size_load(&app->refused),
      GHSRV_STAT_COUNTER);' ''
plant fit-cookie-in-the-open examples/fit.h testFit \
  'Fit.ASession @ fit-cookie-kept-in' \
    'Path=/; Secure; HttpOnly; SameSite=Lax' 'Path=/; Secure; SameSite=Lax'
plant fit-token-again examples/fit.h testFit \
  'Fit.ASession @ fit-token-fresh' \
    '  for (size_t i = 0; i < sizeof token; i++) {
    (void)snprintf(' \
    '  memset(token, 7, sizeof token);
  for (size_t i = 0; i < sizeof token; i++) {
    (void)snprintf('
plant fit-token-half-compared examples/fit.h testFit 'Fit.ASession @ fit-session' \
    '      differs |= (uint8_t)(s->token[k] ^ token[k]);' \
    '      differs = (uint8_t)(s->token[k] ^ token[k]);'
plant fit-token-prefix examples/fit.h testFit 'Fit.ASession @ fit-session' \
    '  if (count != 1 || found_len != 2 * FIT_TOKEN_BYTES) {' \
    '  if (count != 1 || found_len < 2 * FIT_TOKEN_BYTES) {'
plant fit-cookie-two examples/fit.h testFit 'Fit.ASession @ fit-session' \
    '  if (count != 1 || found_len != 2 * FIT_TOKEN_BYTES) {' \
    '  if (count == 0 || found_len != 2 * FIT_TOKEN_BYTES) {'
plant fit-session-any-tenant examples/fit.h testFit 'Fit.ASession @ fit-session' \
    '    if (differs == 0 && s->tenant == call->tenant) {' \
    '    if (differs == 0 && s->tenant != NULL) {'
plant fit-session-newest-goes examples/fit.h testFit \
  'Fit.TheOldestSessionGivesWay @ fit-session-oldest' \
    '  app->session_next = (app->session_next + 1) % FIT_SESSIONS_MAX;' \
    '  app->session_next += app->session_next + 1 < FIT_SESSIONS_MAX ? 1 : 0;'
plant fit-token-guessable examples/fit.h testFit \
  'Fit.NoRandomnessNoSession @ fit-no-random' \
    '  if (app->config.random == NULL || !app->config.random(token, sizeof token)) {' \
    '  if (app->config.random == NULL ||
      app->config.random(token, sizeof token) < 0) {'
plant fit-form-name-twice examples/fit.h testFit \
  'Fit.WhichFormsAreTaken @ fit-form' \
    '  return count == 1 && !bad && n > 0;' '  return count > 0 && !bad && n > 0;'
plant fit-form-past-the-end examples/fit.h testFit \
  'Fit.WhichFormsAreTaken @ fit-form' \
    '        bad = c < 0x20 || c == 0x7f || n + 1 >= size;' \
    '        bad = c < 0x20 || c == 0x7f || n >= size;'
plant fit-form-of-any-size examples/fit.h testFit \
  'Fit.WhichFormsAreTaken @ fit-form' \
    '    if (n > sizeof content - len) {' '    if (n >= sizeof content - len) {'
plant fit-form-of-any-type examples/fit.h testFit \
  'Fit.WhichFormsAreTaken @ fit-form-type' \
    '  if (count != 1 || type->value_len < sizeof kind - 1 ||' \
    '  if (count == 0) {
  } else if (count != 1 || type->value_len < sizeof kind - 1 ||'
plant fit-origin-unread examples/fit.h testFit \
  'Fit.WhoseFormItIs @ fit-origin' \
    '  static const char kind[] = "application/x-www-form-urlencoded";
  if (!fit_same_origin(call->head)) {' \
    '  static const char kind[] = "application/x-www-form-urlencoded";
  if (0) {'
plant fit-origin-prefix examples/fit.h testFit \
  'Fit.WhoseFormItIs @ fit-origin' \
    '    return origin->value_len == head->scheme_len + 3 + head->authority_len &&' \
    '    return origin->value_len >= head->scheme_len + 3 + head->authority_len &&'
plant fit-origin-second examples/fit.h testFit \
  'Fit.WhoseFormItIs @ fit-origin' \
    '  if (count > 1) {
    return 0;' \
    '  if (count > 2) {
    return 0;'
plant fit-origin-same-site examples/fit.h testFit \
  'Fit.WhoseFormItIs @ fit-origin' \
    '"same-origin") ||' '"same-site") ||'
plant fit-ready-in-stop examples/fit.h testFit \
  'Fit.AStop @ fit-ready-in-stop' \
    '  if (gcu_atomic_size_load(&call->app->stopping) != 0) {' \
    '  if (gcu_atomic_size_load(&call->app->stopping) > 1) {'
plant fit-stats-past-the-stop examples/fit.h testFit \
  'Fit.TheCountsEndWithTheStop @ fit-stats-ended' \
    '  fit_stats_stop(app);
  app->loop_count = 0;' '  app->loop_count = 0;'
plant fit-stop-at-once examples/fit.h testFit \
  'Fit.AStop @ fit-stop-finishes' \
    '  (void)ghsrv_server_stop(app->server, drain_ms);' \
    '  (void)ghsrv_server_stop(app->server, 0 * drain_ms);'
plant fit-log-unescaped examples/fit.h testFit \
  'Fit.AQuotedValueIsOneWordOfOneLine @ log-injection' \
    '    } else if (c < 0x20 || c > 0x7e) {' '    } else if (c > 0x7e) {'
plant fit-log-quote examples/fit.h testFit \
  'Fit.AQuotedValueIsOneWordOfOneLine @ log-quote' \
    "    if (c == '\"' || c == '\\\\') {" "    if (c == '\\\\') {"
plant fit-log-high examples/fit.h testFit \
  'Fit.AQuotedValueIsOneWordOfOneLine @ log-control' \
    '    } else if (c < 0x20 || c > 0x7e) {' '    } else if (c < 0x20 || c == 0x7f) {'
plant fit-log-path-raw examples/fit.h testFit \
  'Fit.ALineIsOneRequest @ log-unescaped' \
    '    fit_quoted(&line, "path", report->path);' \
    '    fit_printf(&line, " path=\"%s\"", report->path);'
plant fit-log-path-always examples/fit.h testFit \
  'Fit.TheLogOfWhatIsAsked @ log-path-unasked' \
    '    server->observe.include_path = config->log_path;' \
    '    server->observe.include_path = true;'
plant fit-log-path-never examples/fit.h testFit \
  'Fit.TheLogWithPaths @ log-path' \
    '    server->observe.include_path = config->log_path;' ''
plant fit-log-label examples/fit.h testFit \
  'Fit.TheLogOfWhatIsAsked @ fit-label' \
    '    (void)ghsrv_request_set_label(request, other->path);' ''
plant fit-log-connections examples/fit.h testFit \
  'Fit.TheLogOfWhatIsAsked @ log-connections' \
    '    server->observe.on_connection = fit_log_connection;' ''
plant fit-log-nothing examples/fit.h testFit \
  'Fit.TheLogOfWhatIsAsked @ log-one-each' \
    '  const FitApp * app = (const FitApp *)user_data;
  FitText line = {NULL, 0, 0, 0};
  fit_printf(&line, "request id=%llu connection=%llu",' \
    '  const FitApp * app = (const FitApp *)user_data;
  FitText line = {NULL, 0, 0, 0};
  if (report->outcome == GHSRV_REQUEST_ENGINE_ANSWERED) {
    return;
  }
  fit_printf(&line, "request id=%llu connection=%llu",'
plant fit-log-the-target examples/fit.h testFit \
  'Fit.TheLogOfWhatIsAsked @ log-nothing-of-the-client' \
    '  if (other != NULL) {
    (void)ghsrv_request_set_label(request, other->path);' \
    '  if (head->target_len < 100) {
    char all[100] = {0};
    memcpy(all, head->target, head->target_len);
    (void)ghsrv_request_set_label(request, all);'
plant fit-drain-doubled examples/fit.h testFit \
  'Fit.AStopThatRunsOut @ fit-drain' \
    '  (void)ghsrv_server_stop(app->server, drain_ms);' \
    '  (void)ghsrv_server_stop(app->server, drain_ms / 2);'

# ---- The fit example's streams ----

plant upload-false-start-lost examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-bytes' \
    '      fit_upload_keep(part, u->delimiter + from, u->matched - from);' \
    '      fit_upload_keep(part, u->delimiter + from, 0);'
plant upload-restart-lost examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-parts' \
    "    u->matched = c == '\\r' ? 1 : 0;" '    u->matched = 0;'
plant upload-head-per-piece examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-cut' \
    '  for (size_t i = 0; i < len && u->result == FIT_UPLOAD_OK; i++) {' \
    '  if (u->state == FIT_UPLOAD_HEAD && len > 0) {
    u->head_len = 0;
  }
  for (size_t i = 0; i < len && u->result == FIT_UPLOAD_OK; i++) {'
plant upload-hash-of-the-last examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-hash' \
    '  part->hash = UINT64_C(0xcbf29ce484222325);' \
    '  part->hash = u->part_count > 0 ? u->parts[u->part_count - 1].hash
                                 : UINT64_C(0xcbf29ce484222325);'
plant upload-name-short examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-name' \
    '        memcpy(part->name, text, n + 1);' \
    '        memcpy(part->name, text, n);
        part->name[n > 0 ? n - 1 : 0] = 0;'
plant upload-name-of-another examples/fit_upload.h testFit_upload \
  'FitUpload.WhereverItIsCut @ upload-whole' \
    '            line, (size_t)(colon - line), "content-disposition")) {' \
    '            line, (size_t)(colon - line), "content-disposition") &&
        (size_t)(colon - line) != 7) {'
plant upload-borrowed-kept examples/fit_upload.h testFit_upload \
  'FitUpload.TheSmallestForms @ upload-borrowed' \
    '      const size_t from = u->borrowed ? 2 : 0;' \
    '      const size_t from = u->borrowed && u->matched > 1 ? 2 : 0;' \
    '    u->borrowed = false;' '    u->borrowed = part != NULL && u->borrowed;'
plant upload-preamble-loose examples/fit_upload.h testFit_upload \
  'FitUpload.TheSmallestForms @ upload-preamble' \
    '    if (u->matched == 0 && part != NULL) {' \
    '    if (part == NULL && u->matched == 0) {
      u->matched = 2;
    }
    if (u->matched == 0 && part != NULL) {'
plant upload-cut-taken examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    '      : u->state == FIT_UPLOAD_EPILOGUE' \
    '      : u->state >= FIT_UPLOAD_BODY'
plant upload-one-dash examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    "    return c == '-' ? FIT_UPLOAD_OK : FIT_UPLOAD_MALFORMED;" \
    '    return FIT_UPLOAD_OK;'
plant upload-longer-boundary examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    "    return c == ' ' || c == '\\t' ? FIT_UPLOAD_OK : FIT_UPLOAD_MALFORMED;" \
    '    return FIT_UPLOAD_OK;'
plant upload-two-names examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    '  if (names != 1) {' '  if (names == 0) {'
plant upload-two-dispositions examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    '    if (++dispositions > 1 || value_len < 9 ||' \
    '    if (++dispositions > 1) {
      continue;
    }
    if (value_len < 9 ||'
plant upload-folded examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    "    if (colon == NULL || colon == line || line[0] == ' ' || line[0] == '\\t') {" \
    '    if (colon == NULL || colon == line) {'
plant upload-nul-taken examples/fit_upload.h testFit_upload \
  'FitUpload.WhatIsNoForm @ upload-malformed' \
    "      if (line[len] == '\\0') {" "      if (line[len] == '\\177') {"
plant upload-head-unbounded examples/fit_upload.h testFit_upload \
  'FitUpload.Bounds @ upload-bound' \
    '    if (u->head_len == sizeof u->head) {' \
    '    if (u->head_len == sizeof u->head - 1) {'
plant upload-part-too-few examples/fit_upload.h testFit_upload \
  'FitUpload.Bounds @ upload-bound' \
    '  if (u->part_count == FIT_PARTS_MAX) {' \
    '  if (u->part_count == FIT_PARTS_MAX - 1) {'
plant upload-name-cut examples/fit_upload.h testFit_upload \
  'FitUpload.Bounds @ upload-bound' \
    '        if (n > FIT_FILENAME_MAX) {
          return FIT_UPLOAD_TOO_LARGE;
        }' \
    '        n = n > FIT_FILENAME_MAX ? FIT_FILENAME_MAX : n;'
plant upload-boundary-two examples/fit_upload.h testFit_upload \
  'FitUpload.WhichTypesAreTaken @ upload-type' \
    '  if (found != 1 || boundary_len == 0' '  if (found == 0 || boundary_len == 0'
plant upload-boundary-octets examples/fit_upload.h testFit_upload \
  'FitUpload.WhichTypesAreTaken @ upload-type' \
    '    if (!fit_upload_boundary_octet(boundary[i])) {' \
    "    if (boundary[i] == '\\0') {"
plant upload-boundary-long examples/fit_upload.h testFit_upload \
  'FitUpload.WhichTypesAreTaken @ upload-type' \
    'boundary_len > FIT_BOUNDARY_MAX ||' 'boundary_len > FIT_BOUNDARY_MAX + 1 ||' \
    '  char delimiter[4 + FIT_BOUNDARY_MAX];' \
    '  char delimiter[5 + FIT_BOUNDARY_MAX];'
plant upload-backslash-eaten examples/fit_upload.h testFit_upload \
  'FitUpload.NamesAreAsSent @ upload-filename' \
    "        (text[i + 1] == '\"' || text[i + 1] == '\\\\')) {" \
    "        (text[i + 1] == '\"' || text[i + 1] != '\"')) {"
plant upload-answer-short examples/fit.h testFit_upload \
  'FitStreams.AnUpload @ upload-answer' \
    '  for (size_t i = 0; i < form.part_count; i++) {' \
    '  for (size_t i = 0; i + 1 < form.part_count; i++) {'
plant upload-end-unasked examples/fit.h testFit_upload \
  'FitStreams.AnUpload @ upload-400' \
    '    r = fit_upload_end(&form);' ''
plant upload-large-as-bad examples/fit.h testFit_upload \
  'FitStreams.AnUpload @ upload-413' \
    'r == FIT_UPLOAD_TOO_LARGE ? 413 : 400,' '400,'
plant upload-two-types examples/fit.h testFit_upload \
  'FitStreams.AnUpload @ upload-415' \
    '  if (count != 1 || !fit_upload_begin(' '  if (count == 0 || !fit_upload_begin('
plant upload-origin-unread examples/fit.h testFit_upload \
  'FitStreams.AnUpload @ upload-origin' \
    '  if (!fit_same_origin(call->head)) {
    fit_say(call, 403, "not from another site\n");
    return;
  }
  if (count != 1 || !fit_upload_begin(' \
    '  if (count != 1 || !fit_upload_begin('
plant upload-held-whole examples/fit.h testFit_upload \
  'FitStreams.ALargeUploadIsNotHeld @ upload-held' \
    '    r = fit_upload_feed(&form, data, n);' \
    '    const GHSRV_Allocator * a = call->request->allocator;
    (void)a->malloc_fn(a->ctx, n);
    r = fit_upload_feed(&form, data, n);' \
    '#include "fit_upload.h"' \
    '#include "fit_upload.h"
#include "../src/request/request_internal.h"'
plant upload-short-of-it examples/fit_upload.h testFit_upload \
  'FitStreams.ALargeUploadIsNotHeld @ upload-large' \
    '  part->bytes += len;' \
    '  part->bytes += part->bytes < 60000000 ? len : 0;'
plant upload-answered-early examples/fit.h testFit_upload \
  'FitStreams.ATrickledUpload @ upload-trickled' \
    '  FitUploadResult r = FIT_UPLOAD_OK;
  for (int end = 0;' \
    '  FitUploadResult r = FIT_UPLOAD_OK;
  GHSRV_ResponseHead early;
  memset(&early, 0, sizeof early);
  early.status = 200;
  (void)ghsrv_request_respond(call->request, &early, 0, NULL);
  for (int end = 0;'
plant export-row-lost examples/fit.h testFit_upload \
  'FitStreams.AnExport @ export-rows' \
    '    const int end = i >= rows;' '    const int end = i + 1 >= rows;'
plant export-number-cut examples/fit.h testFit_upload \
  'FitStreams.AnExport @ export-number' \
    '            value > (most - (uint64_t)(*p - '"'0'"')) / 10) {' \
    '            value > most) {'
plant export-most-refused examples/fit.h testFit_upload \
  'FitStreams.AnExport @ export-most' \
    '            value > (most - (uint64_t)(*p - '"'0'"')) / 10) {' \
    '            value >= (most - (uint64_t)(*p - '"'0'"')) / 10) {'
plant export-head-content examples/fit.h testFit_upload \
  'FitStreams.AnExport @ export-head' \
    '  const int bodiless =
      fit_same(call->head->method, call->head->method_len, "HEAD");
  call->responded = 1;
  GHSRV_Result r' \
    '  const int bodiless = call->responded;
  call->responded = 1;
  GHSRV_Result r'
plant export-unwaited examples/fit.h testFit_upload \
  'FitStreams.AnExportNobodyReads @ export-held' \
    '      r = ghsrv_fiber_write(&call->home->env, call->request, piece, len, end,
          call->deadline, &why);' \
    '      r = i < 200000
          ? ghsrv_request_write(call->request, piece, len, end, NULL)
          : ghsrv_fiber_write(&call->home->env, call->request, piece, len, end,
                call->deadline, &why);'
plant slow-forever examples/fit.h testFit_upload \
  'FitStreams.AnAnswerThatTakesItsTime @ slow-status' \
    '  const int whole = until <= call->deadline;' '  const int whole = 1;'
plant slow-at-once examples/fit.h testFit_upload \
  'FitStreams.AnAnswerThatTakesItsTime @ slow-time' \
    '  const uint64_t until = ghsrv_fiber_deadline_in(ms);' \
    '  const uint64_t until = ghsrv_fiber_deadline_in(ms > 1000 ? ms : ms / 2);'
plant slow-uncanceled examples/fit.h testFit_upload \
  'FitStreams.AnAnswerThatTakesItsTime @ slow-canceled' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (l->app->config.request_deadline_ms > 0) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'
plant deadline-answered-after-a-head examples/fit.h testFit_upload \
  'FitStreams.AnExportOutOfTime @ export-cut' \
    '    if (call->responded) {
      (void)ghsrv_request_abort(call->request, NULL);' \
    '    if (call->responded) {
      (void)ghsrv_request_finish(call->request, NULL, 0, NULL);'
plant export-given-up examples/fit.h testFit_upload \
  'FitStreams.AnExportNobodyReads @ export-waits' \
    '  int going = fit_went(call, r, why) && !bodiless;' \
    '  call->deadline = ghsrv_fiber_deadline_in(150);
  int going = fit_went(call, r, why) && !bodiless;'
plant export-kept examples/fit.h testFit_upload \
  'FitStreams.AnExportNobodyReads @ export-ends' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (call->query_len < strlen("rows=100000000")) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'
plant export-kept-out-of-time examples/fit.h testFit_upload \
  'FitStreams.AnExportOutOfTime @ export-out-of-time' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (l->app->config.request_deadline_ms != 300) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'

# ---- The fit example's WebSocket and settings ----

plant fit-ws-echo-short examples/fit.h testFit_socket \
  'FitSocket.EachMessageComesBack @ fit-ws-echo' \
    '      (void)ghsrv_fiber_ws_send(env, call->request, event.binary, event.data,
          event.len,' \
    '      (void)ghsrv_fiber_ws_send(env, call->request, event.binary, event.data,
          event.len / 2,'
plant fit-ws-as-text examples/fit.h testFit_socket \
  'FitSocket.EachMessageComesBack @ fit-ws-kind' \
    '      (void)ghsrv_fiber_ws_send(env, call->request, event.binary,' \
    '      (void)ghsrv_fiber_ws_send(env, call->request, 1,'
plant fit-ws-bye-of-any-kind examples/fit.h testFit_socket \
  'FitSocket.EachMessageComesBack @ fit-ws-bye-binary' \
    '    if (!event.binary && fit_same(' '    if (fit_same('
plant fit-ws-bye-ignored examples/fit.h testFit_socket \
  'FitSocket.EachMessageComesBack @ fit-ws-close' \
    '"bye")) {' '"BYE")) {'
plant fit-ws-unlabeled examples/fit.h testFit_socket \
  'FitSocket.EachMessageComesBack @ fit-ws-label' \
    '    (void)ghsrv_request_set_label(request, "/ws");' ''
plant fit-ws-kept-when-closed examples/fit.h testFit_socket \
  'FitSocket.HowItEnds @ fit-ws-closed' \
    '    fit_leave(l->app, call->client);
    fit_call_free(call);' \
    '    if (call->head->target_len != 3) {
      fit_leave(l->app, call->client);
    }
    fit_call_free(call);'
plant fit-ws-kept-when-gone examples/fit.h testFit_socket \
  'FitSocket.HowItEnds @ fit-ws-gone' \
    '    if (event.type != GHSRV_WS_EV_MESSAGE) {' \
    '    if (event.type != GHSRV_WS_EV_MESSAGE) {
      if (event.type == GHSRV_WS_EV_CLOSE && !event.clean) {
        (void)gcu_atomic_size_fetch_add(&call->app->fibers, 1);
      }'
plant fit-ws-any-path examples/fit.h testFit_socket \
  'FitSocket.WhoMayHaveOne @ fit-ws-path' \
    '  if (fit_same(head->target,
          mark == NULL' \
    '  if (head->target_len == 4 || fit_same(head->target,
          mark == NULL'
plant fit-ws-any-origin examples/fit.h testFit_socket \
  'FitSocket.WhoMayHaveOne @ fit-ws-origin' \
    '  app->websocket.user = app;' \
    '  app->websocket.user = app;
  app->websocket.origin_allowed = fit_any_origin;' \
    '/**
 * A WebSocket, for as long as it lasts' \
    'static inline bool fit_any_origin(
    GHSRV_Request * request, const char * origin, size_t len, void * user) {
  return request != NULL && (origin != NULL || len == 0 || user == NULL);
}

/**
 * A WebSocket, for as long as it lasts'
plant fit-ws-uncapped examples/fit.h testFit_socket \
  'FitSocket.WhoMayHaveOne @ fit-ws-cap' \
    '  if (now > app->config.fibers_max ||' '  if (now > app->config.fibers_max + 1 ||'
plant settings-timeout-unset examples/fit_settings.h testFit_socket \
  'FitSettings.AFile @ settings-timeouts' \
    '      : ghsrv_timeouts_set(&s->timeouts, name, value);' \
    '      : ghsrv_timeouts_set(&s->timeouts, name, value + 1);'
plant settings-first-counts examples/fit_settings.h testFit_socket \
  'FitSettings.AFile @ settings-later' \
    '      ? ghsrv_limits_set(&s->limits, name, value)' \
    '      ? ghsrv_limits_set(&s->limits, name, old == 99 ? 99 : value)'
plant settings-net-swapped examples/fit_settings.h testFit_socket \
  'FitSettings.AFile @ settings-net' \
    '      ? &s->net.max_connections_per_address' \
    '      ? &s->net.max_connections_per_proxy'
plant settings-kept examples/fit_settings.h testFit_socket \
  'FitSettings.AFile @ settings-defaults' \
    '  fit_settings_default(&s);
  *out_line' \
    '  s = *out;
  *out_line'
plant settings-limit-unset examples/fit_settings.h testFit_socket \
  'FitSettings.EveryName @ settings-limits' \
    '      ? ghsrv_limits_set(&s->limits, name, value)' \
    '      ? ghsrv_limits_set(&s->limits, name, value == 77 ? 78 : value)'
plant settings-bad-passed-over examples/fit_settings.h testFit_socket \
  'FitSettings.ALineThatIsNone @ settings-bad' \
    '        fit_settings_set(&s, name, value) != GHSRV_OK) {
      return "not a setting";' \
    '        fit_settings_set(&s, name, value) != GHSRV_OK) {
      continue;'
plant settings-half-applied examples/fit_settings.h testFit_socket \
  'FitSettings.ALineThatIsNone @ settings-whole' \
    '        fit_settings_set(&s, name, value) != GHSRV_OK) {
      return "not a setting";' \
    '        fit_settings_set(&s, name, value) != GHSRV_OK) {
      *out = s;
      return "not a setting";'
plant settings-idle-ignored examples/fit_settings.h testFit_socket \
  'FitSettings.AreForNewConnections @ settings-new' \
    '      : ghsrv_timeouts_set(&s->timeouts, name, value);' \
    '      : ghsrv_timeouts_set(&s->timeouts, name, value * 1000);'

# Why each request and connection ended, on the paths a count alone does not
# show: each of these was once unseen by every test.
plant h1-discard-counted src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1RefusesNothingOfWhatItDiscards @ h1-discard-refusal' \
    '  if (h->rd != H1_READ_DISCARD) {
    // What is discarded belongs to a request already answered.
    ghsrv_engine_count_refusal(h->e, cause);
  }' \
    '  ghsrv_engine_count_refusal(h->e, cause);'
plant h1-internal-as-refused src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhenItFailedItself @ h1-internal-cancel' \
    '  } else if (cause == GHSRV_REFUSE_INTERNAL) {
    why.cause = GHSRV_CANCEL_ENGINE_FAILURE;
  }' \
    '  }'
plant h1-internal-unsaid src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhenItFailedItself @ h1-internal-end' \
    '  h->e->internal_errors++;
  ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_INTERNAL);
  const H1Why' \
    '  h->e->internal_errors++;
  const H1Why'
plant h1-close-at-the-end-unsaid src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhoClosedAtEachPoint @ h1-close-at-the-end' \
    '    if (h->peer_eof) {
      ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_PEER_CLOSED);' \
    '    if (h->peer_eof) {'
plant h1-drain-at-the-end-unsaid src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhoClosedAtEachPoint @ h1-drain-at-the-end' \
    '    } else if (h->draining) {
      ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_DRAIN);
' \
    '    } else if (h->draining) {
'
plant h1-close-after-lines-unsaid src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhoClosedAtEachPoint @ h1-close-after-lines' \
    '      // Only empty lines had arrived, which come before a request.
      ghsrv_engine_note_end(e, GHSRV_CONNECTION_PEER_CLOSED);
' \
    ''
plant h1-close-after-response-unsaid src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhoClosedAtEachPoint @ h1-close-after-response' \
    '  if (h->peer_eof) {
    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_PEER_CLOSED);
    close_now' \
    '  if (h->peer_eof) {
    close_now'
plant h1-too-early-status-lost src/engine/h1.c testCounts_engine \
  'CountsEngine.Http1SaysWhoClosedAtEachPoint @ h1-too-early-status' \
    '    engine->end.status = 425;
' \
    '    ;
'
plant ws-refused-status-lost src/engine/h1.c testCounts_session \
  'CountsSession.AWebSocketsRequestHasOneOutcome @ ws-refused-status' \
    '  ghsrv_engine_count_response(engine, status);
  engine->end.status = (uint16_t)status;
' \
    '  ghsrv_engine_count_response(engine, status);
'
plant h2-timeout-overwritten src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2KeepsTheTimeoutThatEndedIt @ h2-timeout-kept' \
    '    if (!s->cancelled) {
      s->timeout = timeout;
    }' \
    '    s->timeout = timeout;'
plant h2-codec-memory-as-error src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhenMemoryEndedIt @ h2-codec-memory' \
    '      ghsrv_engine_note_end(e, GHSRV_CONNECTION_OUT_OF_MEMORY);
    } else if (r == GHTTP_ERR_INTERNAL' \
    '      ghsrv_engine_note_end(e, GHSRV_CONNECTION_CODEC_ERROR);
    } else if (r == GHTTP_ERR_INTERNAL'
plant ws-end-timeout-uncounted src/engine/h2.c testCounts_session \
  'CountsSession.ATunnelIsOneStreamOfItsConnection @ ws-end-timeout' \
    '    ghsrv_engine_count_timeout(h->e, GHSRV_TIMEOUT_WS_CLOSE);
    H2Stream * w' \
    '    H2Stream * w'
plant h2-unsent-status-told src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsNoStatusThatWasNotSent @ h2-unsent-status' \
    '  if (sent != GHTTP_OK) {
    return 0;
  }
  h->e->answered = status;' \
    '  h->e->answered = status;'
plant h2-pressure-end-unsaid src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2EndsAFloodOfPressedRefusalsForTheLimit @ h2-pressure-end' \
    '    ghsrv_engine_note_limit(h->e, GHSRV_LIMIT_H2_CALM);
    end_connection' \
    '    end_connection'
plant h2-draining-as-budget src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsItsOwnRefusalsApart @ h2-refused-draining' \
    '      cause = h->final_sent ? GHSRV_REFUSE_DRAINING : GHSRV_REFUSE_OVER_BUDGET;' \
    '      cause = GHSRV_REFUSE_OVER_BUDGET;'
plant h2-over-streams-as-draining src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsItsOwnRefusalsApart @ h2-refused-over-streams' \
    '      cause = h->final_sent ? GHSRV_REFUSE_DRAINING : GHSRV_REFUSE_OVER_BUDGET;' \
    '      cause = GHSRV_REFUSE_DRAINING;'
plant h2-protocol-as-malformed src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsItsOwnRefusalsApart @ h2-refused-protocol' \
    '      cause = GHSRV_REFUSE_CONNECT_PROTOCOL; // its `:protocol` over the cap
' \
    '      cause = GHSRV_REFUSE_MALFORMED;
'
plant h2-trailers-as-malformed src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsItsOwnRefusalsApart @ h2-refused-trailers' \
    '    if (code == GHTTP_H2_ENHANCE_YOUR_CALM) {
      cause = GHSRV_REFUSE_TRAILERS;
    }
' \
    ''
plant h2-code-of-the-peers src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2KeepsWhatEndedItFirst @ h2-code-is-ours' \
    '    if (h->e->end.cause == GHSRV_CONNECTION_GOAWAY_RECEIVED) {
      h->e->end.h2_code' \
    '    {
      h->e->end.h2_code'
plant h2-held-response-uncounted src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsAHeldResponseOnce @ h2-held-response-counted' \
    '    ghsrv_engine_count_response(e, status);
    hold(h, s, r, 0);' \
    '    hold(h, s, r, 0);'
plant h2-held-connect-uncounted src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsAHeldResponseOnce @ h2-held-connect-counted' \
    '    ghsrv_engine_count_response(engine, status);
    hold(h, s, r, 0);' \
    '    hold(h, s, r, 0);'
plant h2-refusal-not-in-cancel src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2TellsItsOwnRefusalsApart @ h2-refusal-in-cancel' \
    '  s->refusal = cause;
  stream_cancel(h, s, GHSRV_CANCEL_REFUSED);
  return settled' \
    '  stream_cancel(h, s, GHSRV_CANCEL_REFUSED);
  return settled'
plant h2-idle-not-orderly src/engine/engine.c testCounts_engine \
  'CountsEngine.Http2KeepsWhatEndedItFirst @ h2-idle-is-orderly' \
    '          (end->timeout == GHSRV_TIMEOUT_H1_IDLE ||
              end->timeout == GHSRV_TIMEOUT_H2_IDLE));' \
    '          end->timeout == GHSRV_TIMEOUT_H1_IDLE);'
plant linger-as-cause src/engine/engine.c testCounts_engine \
  'CountsEngine.ALingerThatRunsOutIsNoCause @ linger-is-no-cause' \
    '  if (which == GHSRV_TIMEOUT_LINGER) {
    // The end of an end that had its cause.
    return;
  }
' \
    ''
plant memory-cancels-as-lost src/engine/engine.c testCounts_engine \
  'CountsEngine.Http2SaysWhenMemoryEndedIt @ h2-codec-memory-cancels' \
    '  case GHSRV_CONNECTION_INTERNAL:
  case GHSRV_CONNECTION_OUT_OF_MEMORY:
    *cause' \
    '  case GHSRV_CONNECTION_INTERNAL:
    *cause'
plant ws-ping-as-cause src/engine/ws.c testCounts_session \
  'CountsSession.APingThatWasDueEndsNothing @ ws-ping-is-no-cause' \
    '  if (which != GHSRV_TIMEOUT_WS_PING && carries_the_connection(ws)) {' \
    '  if (carries_the_connection(ws)) {'
plant ws-drain-kind-replaced src/engine/ws.c testCounts_session \
  'CountsSession.AStopAfterTheClientsGoawayLeavesItsWait @ ws-goaway-then-stop' \
    '    ws->drain_as = which;
  }' \
    '  }
  ws->drain_as = which;'
plant ws-last-end-counted src/engine/ws.c testCounts_session \
  'CountsSession.AWebSocketNobodyReadsRunsOutOfTime @ ws-first-end' \
    '  if (ws->end_code == 0) {
    ws->end_code = code;
  }
' \
    '  ws->end_code = code;
'
plant ws-write-timeout-uncounted src/engine/ws.c testCounts_session \
  'CountsSession.AWebSocketNobodyReadsRunsOutOfTime @ ws-write-timeout' \
    '      timeout_fired(ws, GHSRV_TIMEOUT_WRITE_PROGRESS);
' \
    ''
plant ws-memory-unsaid src/engine/ws.c testCounts_session \
  'CountsSession.AWebSocketThatRanOutOfMemorySaysSo @ ws-memory-read' \
    '  if (ws->phase < GHSRV_WS_DONE && carries_the_connection(ws)) {
    ghsrv_engine_note_end(ws->carrier, GHSRV_CONNECTION_OUT_OF_MEMORY);' \
    '  if (ws->phase < GHSRV_WS_DONE && carries_the_connection(ws)) {
    ;'
plant memory-by-engine-as-canceled src/session/session.c testCounts_session \
  'CountsSession.ARequestThatRanOutOfMemorySaysSo @ memory-by-the-engine' \
    '  r->end.outcome = refusal == GHSRV_REFUSE_OUT_OF_MEMORY
      ? GHSRV_REQUEST_OUT_OF_MEMORY
      : GHSRV_REQUEST_CANCELED;' \
    '  r->end.outcome = GHSRV_REQUEST_CANCELED;'
plant cut-requests-always src/session/session.c testCounts_session \
  'CountsSession.AStopCountsWhatItCutOff @ cut-requests' \
    '    if (r->end.cancel == GHSRV_CANCEL_DRAIN_DEADLINE) {' \
    '    if (r->end.cancel != GHSRV_CANCEL_NONE) {'
plant refusal-status-of-the-last src/session/session.c testCounts_session \
  'CountsSession.ARefusalWithoutAStatusHasNone @ report-refusal-status' \
    '  s->engine->answered = 0;
  how(s, ev->exchange);' \
    '  how(s, ev->exchange);'
plant memory-status-lost src/session/session.c testCounts_session \
  'CountsSession.ARequestThatRanOutOfMemorySaysSo @ memory-status' \
    '    if (r->status == 0) {
      r->status = s->engine->answered;
    }
    cancel(s, r);' \
    '    cancel(s, r);'
plant h2-tunnel-as-upgrade src/session/session.c testCounts_session \
  'CountsSession.ATunnelIsOneStreamOfItsConnection @ h2-not-upgraded' \
    '  return s->engine->ops->major == 1 && s->stats.ws_opened > 0;' \
    '  return s->stats.ws_opened > 0;'
plant tunnels-full-unreported src/session/session.c testCounts_session \
  'CountsSession.ATunnelPastTheirNumberIsReported @ tunnels-full-reported' \
    '    refuse_reported(s, ev, GHSRV_REFUSE_OVER_BUDGET, refuse_over_budget);
    return;
  }
  if (!live_reserve' \
    '    refuse_over_budget(s, ev->exchange);
    return;
  }
  if (!live_reserve'
plant ws-refusal-memory-complete src/session/session_ws.c testCounts_session \
  'CountsSession.AHandshakeThatRanOutOfMemorySaysSo @ ws-refusal-memory' \
    '    ghsrv_sess_note(r, GHSRV_REQUEST_OUT_OF_MEMORY);
    sent = s->engine->answered;' \
    '    ghsrv_sess_note(r, GHSRV_REQUEST_COMPLETE);
    sent = s->engine->answered;'
plant tunnel-memory-status-lost src/session/session_ws.c testCounts_session \
  'CountsSession.AHandshakeThatRanOutOfMemorySaysSo @ tunnel-memory-status' \
    '        wc->r->status = s->engine->answered;
' \
    ''
plant tunnel-abort-ends-connection src/session/session_ws.c testCounts_session \
  'CountsSession.ATunnelIsOneStreamOfItsConnection @ tunnel-abort-alone' \
    '  if (!wc->h2) {
    ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_APPLICATION);
  }
  ghsrv_ws_abort' \
    '  ghsrv_engine_note_end(s->engine, GHSRV_CONNECTION_APPLICATION);
  ghsrv_ws_abort'
plant ws-codec-memory-as-internal src/engine/ws.c testCounts_session \
  'CountsSession.AWebSocketThatRanOutOfMemorySaysSo @ ws-memory-cause' \
    '      if (r == GHTTP_ERR_OOM) {' '      if (0 && r == GHTTP_ERR_OOM) {'
plant h2-preface-timeout-early src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2FiresNoTimeoutEarly @ h2-timeout-early' \
    '        add_sat(e->start_ms, t->h2_header_block_ms));' \
    '        add_sat(e->start_ms, t->h2_header_block_ms) - 1);'
plant h2-settings-timeout-early src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2FiresNoTimeoutEarly @ h2-timeout-early' \
    '        add_sat(e->start_ms, t->h2_settings_ack_ms));' \
    '        add_sat(e->start_ms, t->h2_settings_ack_ms) - 1);'
plant h2-other-reset-lost src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsEachCodeReceived @ h2-code-of-reset' \
    '      sizeof c.resets_received);' \
    '      sizeof c.resets_received - sizeof c.resets_received[0]);'
plant h2-other-goaway-lost src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsEachCodeReceived @ h2-code-of-goaway' \
    '      sizeof c.goaways_received);' \
    '      sizeof c.goaways_received - sizeof c.goaways_received[0]);'
plant h2-goaways-sent-cut src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2CountsEachCodeItSends @ h2-code-sent' \
    'sizeof c.goaways_sent);' '3 * sizeof c.goaways_sent[0]);'
plant report-method-any-case src/observe/observe.c testReports \
  'Reports.MethodsAndVersionsAreOfAFixedSet @ report-method' \
    '        memcmp(known[i].name, head->method, head->method_len) == 0) {' \
    '        (known[i].name[0] | 32) == (head->method[0] | 32) &&
        memcmp(known[i].name + 1, head->method + 1, head->method_len - 1) == 0) {'
plant report-client-auth-lost src/observe/observe.c testPha \
  'Pha.TheReportsSayWhoAnswered @ report-client-auth' \
    '    out->client_auth = tls->client_auth;
' \
    ''
plant report-waiting-memory-lost src/observe/observe.c testEarly_session \
  'EarlySession.AWaitingRequestThatRanOutOfMemorySaysSo @ report-waiting-memory' \
    '      f.refusal = GHSRV_REFUSE_OUT_OF_MEMORY;
' \
    '      f.refusal = 0;
'
plant hook-linger-as-https src/driver/driver.c testReports \
  'Reports.AnotherProtocolsLingerIsNotHttps @ hook-linger-counted' \
    '    return d->is_hook ? 0 : GHSRV_TIMEOUT_LINGER;' \
    '    return GHSRV_TIMEOUT_LINGER;'
plant transport-memory-unsaid src/driver/driver.c testDriver \
  'H1Socket.EveryAllocationRefusedInTurnLeaksNothing @ report-transport-memory' \
    '    cause = GHSRV_CONNECTION_OUT_OF_MEMORY;
    break;
  case GNIO_END_STOPPED' \
    '    break;
  case GNIO_END_STOPPED'
plant resumed-from-the-last-record src/driver/driver.c testPha \
  'Pha.TheReportsSayWhoAnswered @ report-resumed-then-asked' \
    '    if (d->tls == NULL) {
      // The first' \
    '    {
      // The first'
plant report-first-timer src/driver/driver.c testReports \
  'Reports.AnotherProtocolsLastTimerIsTheOneNamed @ report-last-timer' \
    '  d->timer = which;
  if (d->is_hook' \
    '  if (d->timer == 0) {
    d->timer = which;
  }
  if (d->is_hook'
plant report-refused-old-client src/driver/driver.c testPha \
  'Pha.TheReportsSayWhoAnswered @ report-refused-client-auth' \
    '    d->observed->tls = record;
' \
    '    if (d->observed->tls == NULL) {
      d->observed->tls = record;
    }
'
plant watch-removed-counted src/request/request.c testWatch \
  'Watch.AWatchRemovedBeforeItRunsIsNotCalled @ watch-counted' \
    '  if (!removed) {
    if (counted) {
      ghsrv_counts_add(&r->counts->cancel_watches_fired, 1);
    }' \
    '  if (counted) {
    ghsrv_counts_add(&r->counts->cancel_watches_fired, 1);
  }
  if (!removed) {'
plant fit-fiber-kept examples/fit.h testFit \
  'Fit.AFiberIsGivenBack @ fit-fiber-destroyed' \
    '    (void)gcu_fiber_destroy(call->fiber);
' \
    ''
plant fit-refused-place-kept examples/fit.h testFit \
  'Fit.AFiberIsGivenBack @ fit-refused-place' \
    '  fit_leave(app, client);
  return 0;' \
    '  return 0;'
plant fit-cookie-any-prefix examples/fit.h testFit \
  'Fit.ASession @ fit-session' \
    '          memcmp(p, FIT_COOKIE, name_len) == 0) {' \
    '          memcmp(p + 2, &FIT_COOKIE[2], name_len - 2) == 0) {'
# What a request left behind, in the events that name a listener.
plant obs-event-by-a-listener src/observe/observe.c testSentinels \
  'Sentinels.InTheEvents @ sentinel-event' \
    '  out->method = method_kind(f->head);' \
    '  out->method = method_kind(f->head);
  if (f->head != NULL && f->head->target_len > 60) {
    memcpy(leaked, f->head->target, 60);
  }' \
    '// The target up to its query, when it is a path.' \
    'static char leaked[GHSRV_REPORT_LISTENER_MAX + 1];
' \
    '  if (f->listener != NULL) {' \
    '  if (f->listener != NULL && f->kind == GHSRV_EVENT_RELOADED &&
      leaked[0] != 0) {
    memcpy(out->listener, leaked, sizeof leaked);
  } else if (f->listener != NULL) {'
plant reload-reaches-a-request src/server/server.c testServer \
  'Reload.ARequestUnderWayKeepsItsSettings @ reload-under-way' \
    '  *out_conn_ctx = d;
  return GNIO_OK;' \
    '  *out_conn_ctx = d;
  last_driver = d;
  return GNIO_OK;' \
    'static void ended(void * user) {' \
    'static GHSRV_Driver * last_driver;
static void ended(void * user) {
  last_driver = NULL;' \
    '    result = reload_locked(server, limits, timeouts, net_limits, net_timeouts);' \
    '    result = reload_locked(server, limits, timeouts, net_limits, net_timeouts);
    if (last_driver != NULL && last_driver->session != NULL && limits != NULL) {
      last_driver->session->engine->limits = *limits;
    }' \
    '#include "events.h"' \
    '#include "../session/session_internal.h"
#include "../session/session_private.h"
#include "events.h"'
plant reload-certificates-kept examples/options.h testOptions \
  'Options.AReloadIsServedToWhoComesNext @ reload-served' \
    '      r = ghsrv_server_reload_tls(server, listener, &o->settings);' \
    '      r = server != NULL && listener != NULL ? GHSRV_OK : GHSRV_ERR_INVALID;'
plant h2-internal-refusal-uncounted src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhenItFailedItself @ h2-internal-refusal' \
    '    refuse(h, id, GHSRV_REFUSE_INTERNAL, ended, https);' \
    '    refuse(h, id, GHSRV_REFUSE_MALFORMED, ended, https);'
plant h2-internal-end-unsaid src/engine/h2.c testCounts_engine \
  'CountsEngine.Http2SaysWhenItFailedItself @ h2-internal-end' \
    '    ghsrv_engine_note_end(h->e, GHSRV_CONNECTION_INTERNAL);
    close_now(h, GHSRV_ENGINE_ABORTED);' \
    '    close_now(h, GHSRV_ENGINE_ABORTED);'

# ---- Run what was queued above ---------------------------------------------------

run_queued

# ---- The verdict: the last thing in this file ------------------------------------
#
# EVERY `plant` LINE BELONGS ABOVE THIS BLOCK. This is the only place `fail`
# is read, and it ends the script with `exit`: a plant written below it never
# runs, and the count below, which is of the `plant` lines in this file against
# the plants that ran, turns the gate red for it. The S7b block once sat below
# the verdict, so that a failing one printed its red line and the script still
# exited 0; "no red line in the log" and "the exit status" are two different
# readings, and this block exists so that the second is the gate.
# A tag in the tests of the counters, the reports, the revocation fetcher,
# post-handshake authentication, early data and the fit example must have a
# plant: a tag is a promise that the test is seen to fail, and one nobody
# planted is a test never seen to. (The tests older than these keep tags too,
# some without a plant; they are not read here.)
untagged=''
for f in tests/unit/test_revocation_*.cpp tests/unit/test_pha*.cpp \
    tests/unit/test_fetch_*.cpp tests/unit/test_early*.cpp \
    tests/unit/test_count*.cpp tests/unit/test_report*.cpp tests/counts.h \
    tests/unit/test_event*.cpp tests/unit/test_sentinel*.cpp \
    tests/unit/test_names.cpp tests/unit/test_fit*.cpp \
    tests/reports.h; do
  [ -f "$f" ] || continue
  for tag in $(grep -o '\[check: [A-Za-z0-9_-]*\]' "$f" | sed 's/^\[check: //; s/\]$//' | sort -u); do
    grep -q " @ $tag'" "$0" || untagged="$untagged $f:$tag"
  done
done
if [ -n "$untagged" ]; then
  printf 'check-defects: tags with no plant:%s\n' "$untagged" >&2
  fail=1
fi
n_only=0
for only in ${GHOTI_PLANT_ONLY:-}; do
  n_only=$((n_only + 1))
  if [ ! -e "$QUEUE/only.$n_only" ]; then
    printf 'check-defects: GHOTI_PLANT_ONLY: %s matches no plant\n' "$only" >&2
    fail=1
  fi
done
expected=$(grep -c '^plant ' "$0")
if [ "$total" -ne "$expected" ]; then
  printf 'check-defects: %s plant lines in %s, %s of them run: a plant below the verdict, or one that did not run\n' \
    "$expected" "$0" "$total" >&2
  fail=1
fi
if [ $((caught + skipped + failed_plants)) -ne "$total" ]; then
  printf 'check-defects: %s plants run, %s caught, %s skipped, %s failed: the counts do not add up\n' \
    "$total" "$caught" "$skipped" "$failed_plants" >&2
  fail=1
fi
if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED (%s plants, %s caught, %s failed)\033[0m\n' \
    "$total" "$caught" "$failed_plants" >&2
  exit 1
fi
printf 'check-defects: %s plants run, %s caught by their named test\n' \
  "$((total - skipped))" "$caught"
if [ $skipped -gt 0 ]; then
  printf 'check-defects: a partial run, not the gate: %d plants skipped by GHOTI_PLANT_ONLY\n' \
    "$skipped"
  exit 0
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
exit 0
