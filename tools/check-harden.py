#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Server.
#
# Ghoti.io HTTP Server is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Fail unless the library is hardened as far as this compiler goes.

    check-harden.py CC LIBRARY FLAGS...

FLAGS are the words the library's objects are compiled with. A flag that the
Makefile's probe turned away, or that a later one undoes, leaves a build that
succeeds and has nothing. So what is judged is what the compiler makes of FLAGS:
a probe that each protection changes is compiled with them and with that
protection taken away again, and the two must differ. A protection that makes
no difference to this compiler even when it is asked for is not one it has, and
is said to be missing here.

At -O0 _FORTIFY_SOURCE does nothing, and is not asked for.

On Linux the library itself must refer to the stack protector, bind its calls
when it is loaded (-z now) and have their table read-only from then on (-z
relro).
"""

import subprocess
import sys

PROBE = """#include <string.h>
void harden_probe_use(char * p);
void harden_probe_copy(const char * from, size_t n);
void harden_probe_large(void);
void harden_probe_copy(const char * from, size_t n) {
  char to[64];
  memcpy(to, from, n);
  harden_probe_use(to);
}
void harden_probe_large(void) {
  char large[100000];
  harden_probe_use(large);
}
"""

# What asks for each, and what takes it away.
PROTECTIONS = (
    ("stack protector",
     ["-fstack-protector-strong"], ["-fno-stack-protector"]),
    ("stack clash protection",
     ["-fstack-clash-protection"], ["-fno-stack-clash-protection"]),
    ("control-flow protection",
     ["-fcf-protection=full"], ["-fcf-protection=none"]),
    ("fortified calls",
     ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3"], ["-U_FORTIFY_SOURCE"]),
)


def assembly(cc, flags):
    """What the probe becomes, or None when the compiler refuses."""
    r = subprocess.run([cc, *flags, "-g0", "-S", "-x", "c", "-o", "-", "-"],
                       input=PROBE, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def main(cc, library, flags):
    wrong, have, lack = [], [], []
    if assembly(cc, flags) is None:
        wrong.append("the probe does not compile with the library's flags")
    optimized = [f for f in flags if f.startswith("-O")][-1:] != ["-O0"]
    for name, ask, undo in PROTECTIONS:
        if name == "fortified calls" and not optimized:
            lack.append(name + " (-O0)")
            continue
        without = assembly(cc, flags + undo)
        asked = assembly(cc, flags + undo + ask)
        if without is None or asked is None or asked == without:
            lack.append(name)
        elif assembly(cc, flags) == without:
            wrong.append("no %s (%s)" % (name, ask[-1]))
        else:
            have.append(name)
    if not have and not wrong:
        wrong.append("this compiler has none of them, so nothing was judged")
    if sys.platform.startswith("linux"):
        def read(*command):
            return subprocess.run([*command, library], check=True,
                                  capture_output=True, text=True).stdout
        dynamic = read("readelf", "-dW")
        if "__stack_chk" not in read("nm", "-D"):
            wrong.append("the library does not refer to the stack protector")
        if "BIND_NOW" not in dynamic and "Flags: NOW" not in dynamic:
            wrong.append("the library binds its calls late (-z now)")
        if "GNU_RELRO" not in read("readelf", "-lW"):
            wrong.append("the library has no read-only relocations (-z relro)")
        have.append("calls bound at load")
    for w in wrong:
        print("check-harden: " + w, file=sys.stderr)
    if not wrong:
        print("check-harden: %s%s" % (
            ", ".join(have),
            "; not to be had here: " + ", ".join(lack) if lack else ""))
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
