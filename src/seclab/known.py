"""Findings on record: understood, reported, and not (or not yet) fixed in the lab.

A finding listed here does not fail ``sec-lab fuzz``; anything else does. Each
entry says why it is accepted. Keep this list short: a finding belongs here
only while its fix is out of the lab's scope or waits on a decision.
"""

from __future__ import annotations

from dataclasses import dataclass

from .engine import Finding

__all__ = ["KNOWN", "Known", "is_known"]


@dataclass(frozen=True)
class Known:
    target: str
    kind: str
    location: str  # "file:line", or "*" for any line of that kind in that target
    reason: str


KNOWN: tuple[Known, ...] = ()


def is_known(finding: Finding) -> bool:
    return any(k.target == finding.target and k.kind == finding.kind and (k.location == "*" or k.location == finding.location) for k in KNOWN)
