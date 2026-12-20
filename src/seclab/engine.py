"""The coverage-guided fuzzing loop.

The loop is the classic one: run every seed, then over and over pick an input
from the corpus, mutate it, run it while recording coverage, and keep it if it
reached a feature no earlier input reached. An exception outside the target's
contract, a :class:`~seclab.target.Mismatch`, or a run past the time limit is
a *finding*: it is minimized (bytes removed while the same failure still
happens at the same place) and deduplicated by exception type and location.

Everything random comes from one ``random.Random(seed)``, so ``runs=N`` with
the same seed and the same code replays the same campaign.
"""

from __future__ import annotations

import base64
import random
import re
import signal
import sys
import time
import traceback
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import FrameType, TracebackType
from typing import Any

from .coverage import Recorder, constants_in, scope_for_modules, short_path
from .mutate import Mutator
from .target import Mismatch, Target, Timeout

__all__ = ["Campaign", "Finding", "Fuzzer", "signature_of"]

Feature = tuple[tuple[str, int, int, int], int]


@dataclass
class Finding:
    """One distinct failure, with the smallest input found that still causes it."""

    target: str
    lab: str
    kind: str  # exception type name, "Timeout" or "Mismatch"
    message: str
    location: str  # file:line inside the lab, or "?"
    input_b64: str
    input_len: int
    found_at_exec: int
    traceback: str

    @property
    def data(self) -> bytes:
        return base64.b64decode(self.input_b64)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Campaign:
    """What one fuzzing run did and found."""

    target: str
    lab: str
    seed: int
    execs: int = 0
    seconds: float = 0.0
    corpus: int = 0
    features: int = 0
    edges: int = 0
    findings: list[Finding] = field(default_factory=list)
    growth: list[tuple[int, int]] = field(default_factory=list)  # (exec, features)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_json() for f in self.findings]
        data.pop("seconds")
        return data


def _in_scope(filename: str, scope: tuple[str, ...]) -> bool:
    try:
        resolved = str(Path(filename).resolve())
    except (OSError, ValueError):  # pragma: no cover
        return False
    return any(resolved == root or resolved.startswith(root + "/") for root in scope)


def signature_of(error: BaseException, scope: tuple[str, ...]) -> tuple[str, str]:
    """(exception type, deepest file:line inside the scope) - the dedup key."""
    kind = type(error).__name__
    if isinstance(error, Mismatch):
        # A harness check, not a crash: the location is *what* disagreed.
        text = re.sub(r"'[^']*'|\"[^\"]*\"|\(.*|\{.*|0x[0-9a-f]+|\d+", "", str(error))
        return kind, " ".join(text.split())[:90] or "mismatch"
    location = "?"
    tb: TracebackType | None = error.__traceback__
    while tb is not None:
        frame = tb.tb_frame
        if _in_scope(frame.f_code.co_filename, scope):
            location = f"{short_path(frame.f_code.co_filename)}:{tb.tb_lineno}"
        tb = tb.tb_next
    return kind, location


@contextmanager
def _time_limit(seconds: float) -> Iterator[None]:
    """Raise :class:`Timeout` in the main thread after ``seconds`` (POSIX only)."""
    usable = seconds > 0 and hasattr(signal, "setitimer") and _is_main_thread()
    if not usable:
        yield
        return

    def fire(signum: int, frame: FrameType | None) -> None:
        raise Timeout(f"input ran past {seconds:g}s")

    previous = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _is_main_thread() -> bool:
    import threading

    return threading.current_thread() is threading.main_thread()


class Fuzzer:
    """Fuzzes one :class:`~seclab.target.Target`."""

    def __init__(
        self,
        target: Target,
        *,
        seed: int = 0,
        timeout: float = 2.0,
        extra_corpus: Sequence[bytes] = (),
    ) -> None:
        self.target = target
        self.run_one, self.expected = target.load()
        self.scope = scope_for_modules(target.scope)
        self.recorder = Recorder(self.scope)
        self.rng = random.Random(seed)
        self.seed = seed
        self.timeout = timeout
        auto = constants_in(target.scope)
        self.mutate = Mutator(self.rng, dictionary=[*target.dictionary, *auto], max_len=target.max_len)
        self.corpus: list[bytes] = []
        self.seen: set[Feature] = set()
        self.seen_edges: set[tuple[str, int, int, int]] = set()
        self.findings: dict[tuple[str, str], Finding] = {}
        self.execs = 0
        self._initial = [*target.seeds, *extra_corpus]

    # -- one execution ---------------------------------------------------------
    def execute(self, data: bytes) -> tuple[frozenset[Feature], BaseException | None]:
        """Run one input. Returns its features and the failure, if it failed."""
        self.execs += 1
        failure: BaseException | None = None
        with self.recorder.recording():
            try:
                with _time_limit(self.timeout):
                    self.run_one(data)
            except self.expected:
                pass
            except (KeyboardInterrupt, SystemExit):
                raise
            except BaseException as error:
                failure = error
        return self.recorder.features(), failure

    def _failure_key(self, data: bytes) -> tuple[str, str] | None:
        _, failure = self.execute(data)
        return None if failure is None else signature_of(failure, self.scope)

    # -- minimization ----------------------------------------------------------
    def minimize(self, data: bytes, key: tuple[str, str], *, budget: int = 1500) -> bytes:
        """Remove bytes while the same failure happens at the same place."""
        best = data
        chunk = max(1, len(best) // 2)
        spent = 0
        while chunk >= 1 and spent < budget:
            i = 0
            shrunk = False
            while i < len(best) and spent < budget:
                candidate = best[:i] + best[i + chunk :]
                spent += 1
                if self._failure_key(candidate) == key:
                    best = candidate
                    shrunk = True
                else:
                    i += chunk
            if not shrunk:
                chunk //= 2
        return best

    def _record(self, data: bytes, failure: BaseException) -> None:
        key = signature_of(failure, self.scope)
        if key in self.findings:
            return
        found_at = self.execs
        small = self.minimize(data, key, budget=12 if key[0] == "Timeout" else 1500)
        _, again = self.execute(small)
        shown = again if again is not None and signature_of(again, self.scope) == key else failure
        text = "".join(traceback.format_exception(type(shown), shown, shown.__traceback__)[-6:])
        self.findings[key] = Finding(
            target=self.target.name,
            lab=self.target.lab,
            kind=key[0],
            message=str(shown)[:300],
            location=key[1],
            input_b64=base64.b64encode(small).decode(),
            input_len=len(small),
            found_at_exec=found_at,
            traceback=text,
        )

    # -- the loop ----------------------------------------------------------------
    def _consider(self, data: bytes) -> None:
        features, failure = self.execute(data)
        if failure is not None:
            self._record(data, failure)
            return
        new = features - self.seen
        if new or not self.corpus:
            self.seen |= new
            self.seen_edges |= {f for f, _ in new}
            self.corpus.append(data)

    def _pick(self) -> bytes:
        # Favour recent finds (they sit on the frontier), sometimes anything.
        if self.rng.random() < 0.5:
            tail = self.corpus[-max(1, len(self.corpus) // 4) :]
            return self.rng.choice(tail)
        return self.rng.choice(self.corpus)

    def run(
        self,
        *,
        runs: int = 10_000,
        seconds: float | None = None,
        progress: Callable[[Campaign], None] | None = None,
        checkpoints: int = 40,
    ) -> Campaign:
        """Fuzz for ``runs`` executions (or until ``seconds`` pass, if given)."""
        campaign = Campaign(self.target.name, self.target.lab, self.seed)
        started = time.monotonic()
        for data in self._initial:
            self._consider(data[: self.target.max_len])
        if not self.corpus:  # every seed failed: keep them anyway, there is nothing else to mutate
            self.corpus.extend(d[: self.target.max_len] for d in self._initial)
        every = max(1, runs // checkpoints)
        campaign.growth.append((self.execs, len(self.seen)))
        while self.execs < runs:
            if seconds is not None and time.monotonic() - started >= seconds:
                break
            self._consider(self.mutate(self._pick(), self.corpus))
            if self.execs % every == 0:
                campaign.growth.append((self.execs, len(self.seen)))
                if progress is not None:
                    self._fill(campaign, started)
                    progress(campaign)
        self._fill(campaign, started)
        if campaign.growth[-1][0] != self.execs:
            campaign.growth.append((self.execs, len(self.seen)))
        return campaign

    def _fill(self, campaign: Campaign, started: float) -> None:
        campaign.execs = self.execs
        campaign.seconds = time.monotonic() - started
        campaign.corpus = len(self.corpus)
        campaign.features = len(self.seen)
        campaign.edges = len(self.seen_edges)
        campaign.findings = sorted(self.findings.values(), key=lambda f: (f.kind, f.location))


def replay(target: Target, data: bytes, *, timeout: float = 5.0) -> tuple[str, str] | None:
    """Run one input against a target. The failure signature, or None if it passes."""
    fuzzer = Fuzzer(target, timeout=timeout)
    _, failure = fuzzer.execute(data)
    if failure is None:
        return None
    if "--verbose" in sys.argv:  # pragma: no cover - debugging aid
        traceback.print_exception(type(failure), failure, failure.__traceback__)
    return signature_of(failure, fuzzer.scope)
