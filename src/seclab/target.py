"""What a fuzz target is, and the exceptions a harness uses to report."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass, field

__all__ = ["Mismatch", "Target", "TargetUnavailable", "Timeout"]


class Mismatch(AssertionError):
    """Two implementations, or a round trip, disagreed. Always a finding."""


class Timeout(BaseException):
    """One input ran longer than the per-input limit.

    A ``BaseException`` so that a harness's ``except Exception`` cannot hide it.
    """


class TargetUnavailable(RuntimeError):
    """The lab a target exercises is not installed."""


@dataclass(frozen=True)
class Target:
    """One harness: a function of bytes, and the exceptions that are its contract.

    ``run(data)`` must return normally or raise one of ``expected``. Any other
    exception, a :class:`Mismatch`, or running past the time limit is a finding.
    ``scope`` names the modules whose lines count as coverage.
    """

    name: str
    lab: str
    kind: str  # "parser", "differential" or "roundtrip"
    summary: str
    build: Callable[[], Callable[[bytes], object]]
    expected: Callable[[], tuple[type[BaseException], ...]]
    scope: tuple[str, ...]
    seeds: tuple[bytes, ...] = (b"",)
    dictionary: tuple[bytes, ...] = ()
    max_len: int = 2048
    requires: tuple[str, ...] = field(default=())

    def available(self) -> bool:
        for module in self.requires or self.scope:
            try:
                importlib.import_module(module)
            except ImportError:
                return False
        return True

    def load(self) -> tuple[Callable[[bytes], object], tuple[type[BaseException], ...]]:
        if not self.available():
            missing = ", ".join(self.requires or self.scope)
            raise TargetUnavailable(f"{self.name}: install {self.lab} first (needs {missing})")
        return self.build(), self.expected()
