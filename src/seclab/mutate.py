"""Byte mutations, in the style of libFuzzer's mutation dispatcher.

Every mutation takes a ``random.Random`` so a run is replayable from its seed.
Inputs never grow past ``max_len``.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence

__all__ = ["INTERESTING", "Mutator"]

#: Values that sit on boundaries: sign bits, widths, all-ones.
INTERESTING: tuple[int, ...] = (
    0,
    1,
    2,
    0x7F,
    0x80,
    0xFF,
    0x100,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x10000,
    0x7FFFFFFF,
    0x80000000,
    0xFFFFFFFF,
    0x100000000,
    0x7FFFFFFFFFFFFFFF,
    0x8000000000000000,
    0xFFFFFFFFFFFFFFFF,
)


class Mutator:
    """Applies one to ``stack`` random mutations to an input."""

    def __init__(
        self,
        rng: random.Random,
        *,
        dictionary: Sequence[bytes] = (),
        max_len: int = 4096,
        stack: int = 4,
    ) -> None:
        self.rng = rng
        self.dictionary = [d for d in dictionary if d]
        self.max_len = max_len
        self.stack = stack
        self.ops: list[Callable[[bytearray, Sequence[bytes]], None]] = [
            self.erase,
            self.insert_byte,
            self.insert_repeated,
            self.change_byte,
            self.flip_bit,
            self.swap,
            self.interesting_int,
            self.copy_part,
            self.splice,
            self.change_ascii_int,
            self.truncate,
        ]
        if self.dictionary:
            self.ops += [self.dict_insert, self.dict_overwrite, self.dict_insert]

    def __call__(self, data: bytes, corpus: Sequence[bytes] = ()) -> bytes:
        buf = bytearray(data)
        for _ in range(self.rng.randint(1, self.stack)):
            self.rng.choice(self.ops)(buf, corpus)
        if len(buf) > self.max_len:
            del buf[self.max_len :]
        return bytes(buf)

    # -- helpers ---------------------------------------------------------------
    def _pos(self, buf: bytearray, *, end: bool = False) -> int:
        return self.rng.randint(0, len(buf)) if end else self.rng.randrange(len(buf))

    # -- mutations -------------------------------------------------------------
    def erase(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if len(buf) > 1:
            start = self._pos(buf)
            del buf[start : start + self.rng.randint(1, max(1, min(16, len(buf) - start)))]

    def insert_byte(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        buf.insert(self._pos(buf, end=True), self.rng.randrange(256))

    def insert_repeated(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        at = self._pos(buf, end=True)
        byte = self.rng.choice((0, 0xFF, self.rng.randrange(256)))
        buf[at:at] = bytes([byte]) * self.rng.randint(2, 64)

    def change_byte(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if buf:
            buf[self._pos(buf)] = self.rng.randrange(256)

    def flip_bit(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if buf:
            buf[self._pos(buf)] ^= 1 << self.rng.randrange(8)

    def swap(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if len(buf) > 1:
            i, j = self._pos(buf), self._pos(buf)
            buf[i], buf[j] = buf[j], buf[i]

    def interesting_int(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        width = self.rng.choice((1, 2, 4, 8))
        value = self.rng.choice(INTERESTING) & ((1 << (8 * width)) - 1)
        if self.rng.random() < 0.3:
            value = (value + self.rng.choice((-1, 1))) & ((1 << (8 * width)) - 1)
        raw = value.to_bytes(width, self.rng.choice(("little", "big")))
        at = self._pos(buf, end=True)
        if self.rng.random() < 0.5:
            buf[at : at + width] = raw
        else:
            buf[at:at] = raw

    def copy_part(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if buf:
            start = self._pos(buf)
            part = bytes(buf[start : start + self.rng.randint(1, 32)])
            at = self._pos(buf, end=True)
            buf[at:at] = part

    def splice(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if not corpus:
            return
        other = self.rng.choice(corpus)
        if not other:
            return
        cut = self._pos(buf, end=True)
        start = self.rng.randrange(len(other))
        buf[cut:] = other[start:]

    def change_ascii_int(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        digits = [i for i, b in enumerate(buf) if 0x30 <= b <= 0x39]
        if not digits:
            return
        i = self.rng.choice(digits)
        j = i
        while j < len(buf) and 0x30 <= buf[j] <= 0x39:
            j += 1
        value = int(buf[i:j])
        value = self.rng.choice((value + 1, value - 1, value * 2, value // 2, 0, 2**31, 2**63, 10**30))
        buf[i:j] = str(value).encode()

    def truncate(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        if buf:
            del buf[self._pos(buf) :]

    def dict_insert(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        at = self._pos(buf, end=True)
        buf[at:at] = self.rng.choice(self.dictionary)

    def dict_overwrite(self, buf: bytearray, corpus: Sequence[bytes]) -> None:
        word = self.rng.choice(self.dictionary)
        at = self._pos(buf, end=True)
        buf[at : at + len(word)] = word
