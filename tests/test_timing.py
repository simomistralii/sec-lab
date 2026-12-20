from __future__ import annotations

import math
import random
import statistics

from seclab.timing.ctflow import trace_flow
from seclab.timing.dudect import NO_EVIDENCE, Welch, measure, verdict


def test_welch_matches_the_textbook_formula() -> None:
    rng = random.Random(1)
    a = [rng.gauss(10, 2) for _ in range(500)]
    b = [rng.gauss(10.4, 3) for _ in range(700)]
    w = Welch()
    for x in a:
        w.push(x, 0)
    for x in b:
        w.push(x, 1)
    expected = (statistics.mean(a) - statistics.mean(b)) / math.sqrt(statistics.variance(a) / len(a) + statistics.variance(b) / len(b))
    assert math.isclose(w.t(), expected, rel_tol=1e-9)


def test_verdict_thresholds() -> None:
    assert verdict(25.0) == "leak" and verdict(-11) == "leak"
    assert verdict(4.0) == "no evidence" and verdict(7.0) == "inconclusive"


class FakeClock:
    """Time moves only when the code under test says so: no noise at all."""

    def __init__(self) -> None:
        self.now = 0

    def __call__(self) -> int:
        return self.now


def test_dudect_flags_a_secret_dependent_cost_on_a_fake_clock() -> None:
    clock = FakeClock()

    def leaky(secret: int) -> None:
        clock.now += 1000 + 10 * bin(secret).count("1")

    r = measure("leaky", "toy", leaky, lambda: 1 << 200, lambda rng: rng.getrandbits(256), measurements=400, clock=clock)
    assert r.verdict == "leak" and abs(r.max_t) > 100


def test_dudect_sees_nothing_when_cost_is_constant() -> None:
    clock = FakeClock()

    def constant(secret: int) -> None:
        clock.now += 1000

    r = measure("constant", "toy", constant, lambda: 1, lambda rng: rng.getrandbits(256), measurements=400, clock=clock)
    assert r.verdict == "no evidence" and abs(r.max_t) < NO_EVIDENCE


def test_dudect_on_the_real_clock_finds_a_large_leak() -> None:
    import toy

    r = measure("branchy", "toy", toy.branchy, lambda: (1 << 4000) + 1, lambda rng: rng.getrandbits(4000) | (1 << 4000), measurements=600)
    assert r.verdict == "leak"


def test_ctflow_tells_branchy_from_branchless() -> None:
    import toy

    def rnd(rng: random.Random) -> int:
        return rng.getrandbits(256) | (1 << 255)

    branchy = trace_flow("b", "toy", toy.branchy, lambda: (1 << 255) | 1, rnd, modules=("toy",), secrets=8)
    flat = trace_flow("f", "toy", toy.branchless, lambda: (1 << 255) | 1, rnd, modules=("toy",), secrets=8)
    assert branchy.verdict == "secret-dependent" and branchy.divergence.startswith("tests/toy.py:")
    assert flat.verdict == "same path" and flat.distinct_paths == 1
