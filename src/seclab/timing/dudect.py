"""dudect: does the running time depend on a secret? A statistical test.

The method is Reparaz, Balasch and Verbauwhede's "Dude, is my code constant
time?" (DATE 2017): run the code on two classes of secret, a *fixed* one and
*random* ones, interleaved in random order so drift in the machine hits both
classes alike; measure each call; and compare the two timing distributions
with Welch's t-test. Large |t| means the classes take different times, so the
secret leaks through timing. The original also crops the slowest measurements
at several percentiles (the slow tail is mostly interrupts and cache misses
from elsewhere, and cropping it makes small, consistent differences visible),
and reports the largest |t| over the crops.

What a result means, and what it does not:

* ``|t| > 10`` (the dudect authors' threshold): the timing depends on the
  secret, with overwhelming statistical confidence. That is evidence of a leak.
* ``|t| < 4.5``: no difference was *detected* at this number of measurements.
  It is not a proof of constant time; more measurements, another machine or
  another pair of classes may still find one.
* in between: inconclusive; measure more.

Everything here is pure Python, so each measurement includes the interpreter.
That noise can hide a small leak; it cannot create a large consistent one.
"""

from __future__ import annotations

import gc
import math
import random
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

__all__ = ["LEAK", "NO_EVIDENCE", "Result", "Welch", "measure", "verdict"]

#: |t| above this: leak (the dudect authors' threshold).
LEAK = 10.0
#: |t| below this: no leak detected at this sample size.
NO_EVIDENCE = 4.5
#: Percentiles at which the slow tail is cropped (plus "no crop").
CROPS: tuple[float, ...] = tuple(1 - 0.5 ** (10 * (i + 1) / 20) for i in range(20))


class Welch:
    """Online Welch's t statistic for two classes (Welford's running moments)."""

    def __init__(self) -> None:
        self.n = [0, 0]
        self.mean = [0.0, 0.0]
        self.m2 = [0.0, 0.0]

    def push(self, value: float, cls: int) -> None:
        self.n[cls] += 1
        delta = value - self.mean[cls]
        self.mean[cls] += delta / self.n[cls]
        self.m2[cls] += delta * (value - self.mean[cls])

    def t(self) -> float:
        if min(self.n) < 2:
            return 0.0
        var0 = self.m2[0] / (self.n[0] - 1)
        var1 = self.m2[1] / (self.n[1] - 1)
        denom = math.sqrt(var0 / self.n[0] + var1 / self.n[1])
        if denom == 0:
            return 0.0 if self.mean[0] == self.mean[1] else math.copysign(math.inf, self.mean[0] - self.mean[1])
        return (self.mean[0] - self.mean[1]) / denom


def verdict(t: float) -> str:
    a = abs(t)
    if a >= LEAK:
        return "leak"
    if a < NO_EVIDENCE:
        return "no evidence"
    return "inconclusive"


@dataclass
class Result:
    """One dudect measurement of one target."""

    target: str
    lab: str
    measurements: int
    max_t: float
    crop: str  # which crop gave max |t|
    verdict: str
    mean_ns: tuple[float, float]  # fixed class, random class (uncropped)
    t_by_crop: list[float] = field(default_factory=list)
    note: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["max_t"] = round(self.max_t, 2) if math.isfinite(self.max_t) else str(self.max_t)
        data["mean_ns"] = [round(x) for x in self.mean_ns]
        data["t_by_crop"] = [round(t, 2) for t in self.t_by_crop]
        return data


def _percentile(sorted_values: Sequence[int], q: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, round(q * (len(sorted_values) - 1))))
    return float(sorted_values[index])


def measure(
    name: str,
    lab: str,
    call: Callable[[Any], object],
    fixed: Callable[[], Any],
    random_input: Callable[[random.Random], Any],
    *,
    measurements: int = 20_000,
    batch: int = 1,
    seed: int = 0,
    clock: Callable[[], int] = time.perf_counter_ns,
    note: str = "",
) -> Result:
    """Run the dudect test: ``call(secret)`` with ``fixed()`` vs ``random_input(rng)``.

    Inputs are prepared before timing starts, so drawing randomness is not
    measured. ``fixed`` is called once per measurement and returns a *fresh
    object* equal to the fixed secret: if the fixed class reused one object it
    would sit hot in the cache while every random input is new memory, and
    that alone shows up as a timing difference that has nothing to do with the
    secret's value. ``batch`` calls are timed together when one call is too short for
    the clock. The garbage collector is off while measuring.
    """
    rng = random.Random(seed)
    classes = [rng.randrange(2) for _ in range(measurements)]
    inputs = [fixed() if c == 0 else random_input(rng) for c in classes]
    for warm in inputs[: min(50, len(inputs))]:
        call(warm)
    times = [0] * measurements
    enabled = gc.isenabled()
    gc.disable()
    try:
        for i in range(measurements):
            x = inputs[i]
            start = clock()
            for _ in range(batch):
                call(x)
            times[i] = clock() - start
    finally:
        if enabled:
            gc.enable()
    ordered = sorted(times)
    thresholds = [math.inf] + [_percentile(ordered, q) for q in CROPS]
    tests = [Welch() for _ in thresholds]
    for value, cls in zip(times, classes):
        for test, limit in zip(tests, thresholds):
            if value < limit or limit == math.inf:
                test.push(value, cls)
    ts = [test.t() for test in tests]
    best = max(range(len(ts)), key=lambda i: abs(ts[i]) if math.isfinite(ts[i]) else 1e300)
    crop = "none" if best == 0 else f"p{100 * CROPS[best - 1]:.1f}"
    raw = tests[0]
    return Result(
        target=name,
        lab=lab,
        measurements=measurements,
        max_t=ts[best],
        crop=crop,
        verdict=verdict(ts[best]),
        mean_ns=(raw.mean[0] / batch, raw.mean[1] / batch),
        t_by_crop=ts,
        note=note,
    )
