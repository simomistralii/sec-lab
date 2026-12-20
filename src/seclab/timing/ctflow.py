"""ctflow: does the *path through the code* depend on a secret?

ctgrind (Langley, 2010) marks secret memory as uninitialised and lets
Valgrind report every branch and memory index that depends on it. Python has
no Valgrind view of its own variables, but it has something just as direct:
the exact sequence of lines that ran. If two secrets of the same size make the
code run different lines, or the same lines a different number of times, then
the control flow depends on the secret, and so, almost certainly, does the
time. This check is deterministic: no statistics, no noise, no flaky CI.

It is one-sided, like ctgrind:

* a divergence is a definite finding: secret-dependent branching or looping
  in the lab's own Python code, at the line reported;
* no divergence over the secrets tried says the *Python-level* control flow
  was the same for them. It says nothing about CPython itself: big-integer
  arithmetic, ``pow``, dictionary lookups and bytes comparison all take time
  that depends on their values, and C extensions are not traced. dudect
  measures those; this does not.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ..coverage import Recorder, scope_for_modules, short_path

__all__ = ["Flow", "trace_flow"]


@dataclass
class Flow:
    """The control-flow comparison for one target."""

    target: str
    lab: str
    secrets: int
    distinct_paths: int
    lines_per_run: tuple[int, int]  # min, max
    divergence: str  # "file:line" of the first place two runs part ways, or ""
    verdict: str  # "secret-dependent" or "same path"
    note: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def _first_divergence(a: list[tuple[str, int]], b: list[tuple[str, int]]) -> tuple[str, int] | None:
    for x, y in zip(a, b):
        if x != y:
            return x
    if len(a) != len(b):
        shorter = a if len(a) < len(b) else b
        return shorter[-1] if shorter else None
    return None


def trace_flow(
    name: str,
    lab: str,
    call: Callable[[Any], object],
    fixed: Callable[[], Any],
    random_input: Callable[[random.Random], Any],
    *,
    modules: tuple[str, ...],
    secrets: int = 24,
    seed: int = 0,
    note: str = "",
) -> Flow:
    """Trace ``call(secret)`` for the fixed secret and ``secrets - 1`` random ones."""
    rng = random.Random(seed)
    scope = scope_for_modules(modules)
    recorder = Recorder(scope, trace=True)
    inputs = [fixed()] + [random_input(rng) for _ in range(secrets - 1)]
    call(fixed())  # warm caches, imports and lazily built tables outside the trace
    paths: list[list[tuple[str, int]]] = []
    for secret in inputs:
        with recorder.recording():
            call(secret)
        paths.append(list(recorder.lines))
    distinct = {tuple(p) for p in paths}
    where = ""
    if len(distinct) > 1:
        base = paths[0]
        for other in paths[1:]:
            spot = _first_divergence(base, other)
            if spot is not None:
                file, line = spot
                where = f"{short_path(file)}:{line}"
                break
    lengths = [len(p) for p in paths]
    return Flow(
        target=name,
        lab=lab,
        secrets=len(inputs),
        distinct_paths=len(distinct),
        lines_per_run=(min(lengths), max(lengths)),
        divergence=where,
        verdict="secret-dependent" if len(distinct) > 1 else "same path",
        note=note,
    )
