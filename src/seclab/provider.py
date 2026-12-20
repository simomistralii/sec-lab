"""Turning fuzz bytes into structured values (like atheris' FuzzedDataProvider).

Parsers of JSON (RPC replies, receipts, traces, config files) reject almost
every random byte string at ``json.loads``, which teaches the fuzzer nothing
about the parser behind it. :func:`json_value` therefore reads the input as
JSON text when it is JSON, so seeds and dictionary words work, and otherwise
*builds* a JSON value from the bytes, so every input reaches the code under
test.
"""

from __future__ import annotations

import json
from typing import Any

__all__ = ["Provider", "json_value"]

_WORDS = (
    "0x",
    "0x0",
    "0x00",
    "0x1",
    "0xff",
    "0x" + "00" * 32,
    "0x" + "ff" * 32,
    "latest",
    "pending",
    "result",
    "error",
    "jsonrpc",
    "2.0",
    "id",
    "code",
    "message",
    "data",
    "",
    "-1",
    "1e400",
)


class Provider:
    """Consumes bytes from the front; returns zeros once they run out."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def byte(self) -> int:
        if self.pos >= len(self.data):
            return 0
        self.pos += 1
        return self.data[self.pos - 1]

    def take(self, n: int) -> bytes:
        out = self.data[self.pos : self.pos + n]
        self.pos += len(out)
        return out

    def number(self, width: int = 8, *, signed: bool = False) -> int:
        return int.from_bytes(self.take(width).ljust(width, b"\0"), "little", signed=signed)

    def flag(self) -> bool:
        return bool(self.byte() & 1)

    def pick(self, options: tuple[Any, ...] | list[Any]) -> Any:
        return options[self.byte() % len(options)]

    def text(self, max_len: int = 32) -> str:
        n = self.byte() % (max_len + 1)
        return self.take(n).decode("utf-8", "replace")

    def json(self, depth: int = 0) -> Any:
        kind = self.byte() % (9 if depth < 4 else 6)
        if kind == 0:
            return None
        if kind == 1:
            return self.flag()
        if kind == 2:
            return self.number(self.pick((1, 2, 4, 8, 16, 33)), signed=self.flag())
        if kind == 3:
            return self.pick(_WORDS)
        if kind == 4:
            return "0x" + self.take(self.byte() % 40).hex()
        if kind == 5:
            return self.text()
        if kind == 6:
            return [self.json(depth + 1) for _ in range(self.byte() % 5)]
        if kind == 7:
            return {self.pick(_WORDS) if self.flag() else self.text(8): self.json(depth + 1) for _ in range(self.byte() % 5)}
        return float(self.number(8, signed=True)) / 7.0


def json_value(data: bytes) -> Any:
    """The input as JSON when it is valid JSON text, else a value built from its bytes."""
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return Provider(data).json()


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    out = [prefix]
    if isinstance(value, dict):
        for key, child in value.items():
            out += _paths(child, (*prefix, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            out += _paths(child, (*prefix, index))
    return out


def edit_json(template: Any, data: bytes) -> Any:
    """A copy of a known-good document with a few edits that the bytes choose.

    A node that lies or breaks sends a reply that is *almost* right, so the
    edits are small: one to four places in the document get a new value of any
    JSON type, lose their key, or get a duplicated sibling. Every input reaches
    deep into the parser, past the shape checks a random document fails at.
    """
    doc = json.loads(json.dumps(template))
    p = Provider(data)
    for _ in range(1 + p.byte() % 4):
        paths = _paths(doc)
        path = paths[p.number(2) % len(paths)]
        action = p.byte() % 4
        if not path:
            doc = p.json() if action == 0 else doc
            continue
        parent: Any = doc
        for step in path[:-1]:
            parent = parent[step]
        last = path[-1]
        if action == 1 and isinstance(parent, dict):
            del parent[last]
        elif action == 2 and isinstance(parent, list):
            parent.insert(last, json.loads(json.dumps(parent[last])))
        else:
            parent[last] = p.json()
    return doc
