#!/usr/bin/env python3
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
"""The benchmark's verdicts: whether pairs of measurements, one of the
reference program and one of the new, show a regression. No container is needed
here, and `bench.py selftest` runs this file's own controls.

Each pair gives one ratio, by how much the new program is worse: a cost's new
value over the reference's, a rate's reference value over the new one's; or the
median of such ratios, one for each slice of time the pair shared. The
figure is judged by the median of the ratios and a bootstrap interval of it:

  regression   the whole interval is past LIMIT
  pass         the whole interval is within LIMIT
  undecided    anything else, too few pairs included

More pairs are measured until every figure is a regression or a pass, or there
have been as many as allowed. What is undecided then stays so: it is neither.
"""

import random
import statistics

LIMIT = 1.10
# The interval's level is high because the pairs are looked at after each
# round, and every look is another chance to be wrong.
LEVEL = 0.99
DRAWS = 1000

PASS, REGRESSION, UNDECIDED = "pass", "regression", "undecided"
STATUS = {PASS: 0, REGRESSION: 1, UNDECIDED: 3}

VERSION = 1


class Unusable(Exception):
    """A baseline, or a measurement, that nothing can be judged by."""


def middle(value):
    """A figure's value: the median of its slices, when it is a list."""
    return statistics.median(value) if isinstance(value, list) else value


def worse(better, reference, new):
    """By how much @p new is worse than @p reference: 1 when it is the same.
    Lists hold a value for each of the same slices of time, and give the median
    of the slices' ratios."""
    if isinstance(reference, list):
        if not reference or len(reference) != len(new):
            raise Unusable("%d slices against %d" % (len(new), len(reference)))
        return statistics.median(
            worse(better, *pair) for pair in zip(reference, new))
    if reference <= 0 or new <= 0:
        raise Unusable("a figure of %r against %r" % (new, reference))
    return new / reference if better == "lower" else reference / new


def interval(ratios):
    """The LEVEL bootstrap interval of the median of @p ratios."""
    draw = random.Random(1)  # The same pairs always get the same verdict.
    medians = sorted(statistics.median(draw.choices(ratios, k=len(ratios)))
                     for _ in range(DRAWS))
    out = int(DRAWS * (1 - LEVEL) / 2)
    return medians[out], medians[-1 - out]


def verdict(ratios, least):
    if len(ratios) < least:
        return UNDECIDED
    low, high = interval(ratios)
    return REGRESSION if low > LIMIT else PASS if high <= LIMIT else UNDECIDED


def status(verdicts):
    """The exit status for @p verdicts: a regression's when there is one, else
    undecided's when there is one."""
    if not verdicts:
        raise Unusable("no figure was judged")
    for word in (REGRESSION, UNDECIDED):
        if word in verdicts:
            return STATUS[word]
    return STATUS[PASS]


def settle(measure, figures, most, enough=lambda: False):
    """{figure: its ratios} and {figure: verdict} of @p figures, {name: (better,
    least pairs)}. @p measure(names, round) measures a pair of each of the names
    and gives {name: (reference, new)}. It ends when all are settled, after
    @p most rounds, or when @p enough says that time is up."""
    ratios = {name: [] for name in figures}
    found = {name: UNDECIDED for name in figures}
    for n in range(most):
        left = [name for name in figures if found[name] == UNDECIDED]
        if not left or enough():
            break
        got = measure(left, n)
        for name in left:
            if name not in got:
                raise Unusable("%s was not measured" % name)
            better, least = figures[name]
            ratios[name].append(worse(better, *got[name]))
            found[name] = verdict(ratios[name], least)
    return ratios, found


def usable(baseline, figures):
    """@p baseline, or Unusable when it is of another version or its figures
    are not exactly @p figures."""
    if not isinstance(baseline, dict) or baseline.get("version") != VERSION:
        raise Unusable("the baseline is of version %r, and this reads %d" % (
            baseline.get("version") if isinstance(baseline, dict) else None,
            VERSION))
    have = baseline.get("figures", {})
    missing = sorted(set(figures) - set(have))
    more = sorted(set(have) - set(figures))
    if missing or more:
        raise Unusable("the baseline lacks %s and has %s" % (
            ", ".join(missing) or "nothing",
            ", ".join(more) or "nothing it should not"))
    for name, figure in have.items():
        if not figure.get("samples") or not figure.get("median", 0) > 0:
            raise Unusable("the baseline has no value of %s" % name)
    return baseline


# ---- The controls -----------------------------------------------------------

FAKES = {"rate": ("higher", 6), "cost": ("lower", 6)}
MOST = 20


def _fake(slower, noise, seed, without=()):
    """A measurement of programs of which the new one is @p slower times as
    slow, where each value is off by a factor of about @p noise."""
    dice = random.Random(seed)

    def off():
        return dice.lognormvariate(0, noise)

    def measure(names, _round):
        out = {"rate": (1000 * off(), 1000 / slower * off()),
               "cost": (50 * off(), 50 * slower * off())}
        return {n: v for n, v in out.items() if n in names and n not in without}
    return measure


def _verdicts(slower, noise, seed=0):
    return set(settle(_fake(slower, noise, seed), FAKES, MOST)[1].values())


def _refused(fn, *args):
    try:
        fn(*args)
    except Unusable:
        return True
    return False


def _good():
    return {"version": VERSION, "figures": {
        n: {"samples": [1.0], "median": 1.0} for n in FAKES}}


def _without(baseline, name):
    del baseline["figures"][name]
    return baseline


def controls():
    """{control: whether it held}."""
    seeds = range(20)
    same = [_verdicts(1.0, 0.03, s) for s in seeds]
    slow = [_verdicts(1.15, 0.02, s) for s in seeds]
    rough = [_verdicts(1.0, 0.6, s) for s in seeds]
    edge = [_verdicts(1.10, 0.05, s) for s in seeds]
    late, calls = [False, True], []

    def counted(names, n):
        calls.append(n)
        return _fake(1.0, 0.6, 1)(names, n)
    stopped = settle(counted, FAKES, MOST, lambda: late.pop(0))[1]
    return {
        "a program 15 percent slower is a regression, and never passes":
            sum(v == {REGRESSION} for v in slow) >= len(slow) - 1 and
            not any(PASS in v for v in slow),
        "one that is no slower passes": all(v == {PASS} for v in same),
        "one that is twice as fast passes":
            _verdicts(0.5, 0.03) == {PASS},
        "noise too large to tell by is undecided, and no pass":
            sum(UNDECIDED in v for v in rough) > len(rough) * 0.9,
        "one exactly at the limit is mostly undecided":
            sum(UNDECIDED in v for v in edge) > len(edge) / 2,
        "fewer pairs than the least are undecided":
            verdict([1.0] * 5, 6) == verdict([2.0] * 5, 6) == UNDECIDED,
        "when time is up, what is left is undecided":
            set(stopped.values()) == {UNDECIDED} and len(calls) == 1,
        "a figure that was not measured is an error":
            _refused(settle, _fake(1.0, 0.0, 0, ("cost",)), FAKES, MOST),
        "slices are compared each with its own":
            worse("lower", [1.0, 100.0, 10.0], [1.2, 120.0, 12.0]) == 1.2,
        "slices without a partner are an error":
            _refused(worse, "lower", [1.0, 2.0], [1.0]) and
            _refused(worse, "lower", [], []),
        "a value of nothing is an error":
            _refused(worse, "lower", 0, 1) and _refused(worse, "higher", 1, 0),
        "a baseline as it should be is read":
            not _refused(usable, _good(), FAKES),
        "a baseline of another version is an error":
            _refused(usable, dict(_good(), version=VERSION + 1), FAKES) and
            _refused(usable, {"figures": _good()["figures"]}, FAKES),
        "a baseline that lacks a figure is an error":
            _refused(usable, _without(_good(), "cost"), FAKES),
        "a baseline with a figure that is not measured is an error":
            _refused(usable, _good(), {"cost": FAKES["cost"]}),
        "a regression beside an undecided figure exits as a regression":
            status([PASS, UNDECIDED, REGRESSION]) == 1,
        "an undecided figure beside a pass is no pass":
            status([PASS, UNDECIDED]) == 3 and status([PASS]) == 0,
        "no figure at all is an error": _refused(status, []),
    }
