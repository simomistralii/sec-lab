"""A tiny 'lab' with planted bugs, so the engine can be tested without the real labs."""

from __future__ import annotations


class ToyError(ValueError):
    pass


def parse(data: bytes) -> int:
    """Rejects most input politely; three byte-by-byte guarded paths crash."""
    if len(data) < 4:
        raise ToyError("short")
    if data[0] == ord("F"):
        if data[1] == ord("U"):
            if data[2] == ord("Z"):
                if data[3] == ord("Z"):
                    return [1, 2, 3][data[3]]  # IndexError: the planted bug
    if data[0] == 0xFF and data[1] == 0xFF:
        return 1 // (data[2] - data[2])  # ZeroDivisionError
    return len(data)


def loop(data: bytes) -> None:
    if data[:2] == b"\xde\xad":
        while True:  # a hang
            pass


def branchy(secret: int) -> int:
    acc = 0
    for bit in bin(secret)[2:]:
        if bit == "1":
            acc += 1
    return acc


def branchless(secret: int) -> int:
    acc = 0
    for i in range(256):
        acc += (secret >> i) & 1
    return acc
