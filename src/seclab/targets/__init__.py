"""The fuzz targets: every parser in the labs that reads bytes or text it did not write.

Each target says which exceptions are its *contract*: the lab's own error types
and ``ValueError``, which is what a caller of a parser catches. Anything else
(``IndexError``, ``TypeError``, ``KeyError``, ``RecursionError``, a hang, ...)
escapes a caller that did the right thing, so it is reported.

Three kinds:

* ``parser``       the input goes to one parser; only the contract may escape.
* ``roundtrip``    as ``parser``, and what decodes must re-encode to the same
                   bytes (a second spelling of the same value is how two nodes
                   end up disagreeing about one transaction).
* ``differential`` the same input goes to two or more labs that implement the
                   same format; they must agree on accept or reject, and on
                   the value.
"""

from __future__ import annotations

from ..target import Target
from . import differential, labs

__all__ = ["ALL", "by_name", "for_lab"]

ALL: tuple[Target, ...] = (*labs.TARGETS, *differential.TARGETS)


def by_name(name: str) -> Target:
    for target in ALL:
        if target.name == name:
            return target
    raise KeyError(name)


def for_lab(lab: str) -> tuple[Target, ...]:
    return tuple(t for t in ALL if t.lab == lab or lab in t.lab.split("+"))
