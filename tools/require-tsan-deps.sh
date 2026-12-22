#!/bin/sh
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
# require-tsan-deps.sh EXECUTABLE LIBRARY_DIR
#
# Refuse a ThreadSanitizer run when a Ghoti.io library the test program loads
# is not built with ThreadSanitizer. The loops are cutil's, the hand-off of a
# connection from one to another is net's, and each connection runs in tls and
# http on whichever loop has it; ThreadSanitizer sees only the code it
# instrumented, so a run against a plain dependency could not see a race in
# the part of each call that runs there, and is refused rather than
# reported clean.
#
# EXECUTABLE is a test program built for ThreadSanitizer; LIBRARY_DIR is where
# the loader finds the dependencies (the gate's LD_LIBRARY_PATH). Every
# libghoti.io-* library ldd resolves has to reference the ThreadSanitizer
# runtime. Exit 0: each does. Exit 1, naming those that do not and how to
# build them: one does not. Exit 2: the check could not be made.
set -u
exe=${1:?usage: require-tsan-deps.sh EXECUTABLE LIBRARY_DIR}
dir=${2:?usage: require-tsan-deps.sh EXECUTABLE LIBRARY_DIR}
command -v ldd >/dev/null 2>&1 || { echo "require-tsan-deps: ldd is not available; cannot tell which libraries the tests would load" >&2; exit 2; }
libs=$(LD_PRELOAD= LD_LIBRARY_PATH="$dir" ldd "$exe" 2>/dev/null | sed -n 's/^[[:space:]]*libghoti\.io-[^[:space:]]* => \([^[:space:]]*\) .*/\1/p')
if [ -z "$libs" ]; then
	echo "require-tsan-deps: $exe loads no Ghoti.io library (ldd found none)" >&2
	exit 2
fi
plain=
for lib in $libs; do
	if [ ! -f "$lib" ]; then
		echo "require-tsan-deps: $exe would load $lib, which is not there" >&2
		exit 2
	fi
	grep -a -q '__tsan_func_entry' "$lib" || plain="$plain $lib"
done
if [ -z "$plain" ]; then
	exit 0
fi
cat >&2 <<END
ThreadSanitizer needs every Ghoti.io library the tests load built with ThreadSanitizer; these are not:
$(for l in $plain; do printf '  %s\n' "$l"; done)
ThreadSanitizer cannot see inside an uninstrumented library, and every thread of the tests calls into these. Build each, in the order of the suite's
manifest, into a prefix of its own and pass that prefix:

  make -C <library> install PREFIX=<tsan-prefix> EXTRA_CFLAGS=-fsanitize=thread EXTRA_LDFLAGS=-fsanitize=thread
  PKG_CONFIG_PATH=<tsan-prefix>/share/pkgconfig make test-tsan PREFIX=<tsan-prefix>
END
exit 1
