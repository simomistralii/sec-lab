"""The secret-handling code the timing checks look at.

Each target is one operation whose input is secret: a private scalar, a seed,
a mnemonic, a key being exported. The *fixed* class is one secret; the
*random* class is fresh secrets of the same type and size. dudect asks whether
the two classes take different time; ctflow asks whether they take different
paths through the lab's Python code.

What the labs already say about themselves is quoted in ``note``, so a result
reads against the lab's own claim, not against an imagined one.
"""

from __future__ import annotations

import hashlib
import importlib
import random
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

__all__ = ["TIMING", "TimingTarget", "timing_by_name"]

Prepared = tuple[Callable[[Any], object], Any, Callable[[random.Random], Any]]


def _mod(name: str) -> Any:
    return importlib.import_module(name)


@dataclass(frozen=True)
class TimingTarget:
    name: str
    lab: str
    summary: str
    prepare: Callable[[], Prepared]
    modules: tuple[str, ...]
    measurements: int
    batch: int = 1
    note: str = ""
    requires: tuple[str, ...] = ()

    def available(self) -> bool:
        for module in self.requires:
            try:
                importlib.import_module(module)
            except ImportError:
                return False
        return True


SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
#: A valid scalar with few set bits (and the top bit of a 256-bit number).
LOW_WEIGHT = (1 << 255) % SECP256K1_N | 1


def _scalar(rng: random.Random) -> int:
    return rng.randrange(1, SECP256K1_N)


def _fresh_int(value: int) -> Callable[[], int]:
    return lambda: int.from_bytes(value.to_bytes(32, "big"), "big")


def _fresh_bytes(value: bytes) -> Callable[[], bytes]:
    return lambda: bytes(bytearray(value))


# ----------------------------------------------------------------------------- ecdlp-lab
def _ecdlp(algorithm: str) -> Callable[[], Prepared]:
    def prepare() -> Prepared:
        curves = _mod("ecdlp.curves")
        scalar_mul = _mod("ecdlp.scalar_mul")
        curve = curves.SECP256K1
        fn = getattr(scalar_mul, algorithm)
        g = curve.g
        return (lambda k: fn(curve, k, g)), _fresh_int(LOW_WEIGHT), _scalar

    return prepare


# ----------------------------------------------------------------------------- chainlab
def _chainlab_pubkey() -> Prepared:
    secp = _mod("chainlab.crypto.secp256k1")
    return (lambda k: secp.private_key_to_public(k, compressed=True)), _fresh_int(LOW_WEIGHT), _scalar


def _chainlab_sign() -> Prepared:
    secp = _mod("chainlab.crypto.secp256k1")
    digest = hashlib.sha256(b"sec-lab").digest()
    return (lambda k: secp.sign(k, digest)), _fresh_int(LOW_WEIGHT), _scalar


# ----------------------------------------------------------------------------- hd-wallet-lab
def _hdw_child() -> Prepared:
    bip32 = _mod("hdw.bip32")

    def call(seed: bytes) -> object:
        return bip32.ExtendedKey.from_seed(seed).child(0x80000000)

    return call, _fresh_bytes(bytes(64)), lambda rng: rng.randbytes(64)


def _hdw_slip10() -> Prepared:
    slip10 = _mod("hdw.slip10")
    return (lambda seed: slip10.derive(seed, "m/44'/501'/0'/0'")), _fresh_bytes(bytes(64)), lambda rng: rng.randbytes(64)


def _hdw_xprv_export() -> Prepared:
    bip32 = _mod("hdw.bip32")
    return (
        (lambda key: key.xprv()),
        (lambda: bip32.ExtendedKey.from_seed(bytes(64))),
        (lambda rng: bip32.ExtendedKey.from_seed(rng.randbytes(64))),
    )


def _hdw_mnemonic() -> Prepared:
    bip39 = _mod("hdw.bip39")
    fixed = bip39.entropy_to_mnemonic(bytes(16))
    return (
        (lambda words: bip39.mnemonic_to_entropy(words)),
        (lambda: "".join(list(fixed))),
        lambda rng: bip39.entropy_to_mnemonic(rng.randbytes(16)),
    )


def _hdw_sign() -> Prepared:
    signing = _mod("hdw.signing")
    digest = hashlib.sha256(b"sec-lab").digest()
    fixed = LOW_WEIGHT.to_bytes(32, "big")
    return (lambda key: signing._sign_secp256k1(key, digest)), _fresh_bytes(fixed), lambda rng: _scalar(rng).to_bytes(32, "big")


_ECDLP_NOTE = "ecdlp-lab is an attack lab; its docs/security.md says Python integers leak timing"
_CHAINLAB_NOTE = "chainlab SECURITY.md: 'The cryptography is not constant time ... Do not sign high-value mainnet transactions'"
_HDW_NOTE = "hd-wallet-lab SECURITY.md lists timing and side channels as out of scope"

TIMING: tuple[TimingTarget, ...] = (
    TimingTarget(
        "ecdlp-double-and-add",
        "ecdlp-lab",
        "k·G by left-to-right double-and-add (the textbook leak, as a control)",
        _ecdlp("double_and_add"),
        ("ecdlp.scalar_mul",),
        measurements=3000,
        note=_ECDLP_NOTE,
        requires=("ecdlp",),
    ),
    TimingTarget(
        "ecdlp-montgomery-ladder",
        "ecdlp-lab",
        "k·G by Montgomery ladder (same operations for every bit)",
        _ecdlp("montgomery_ladder"),
        ("ecdlp.scalar_mul",),
        measurements=3000,
        note=_ECDLP_NOTE,
        requires=("ecdlp",),
    ),
    TimingTarget(
        "ecdlp-wnaf",
        "ecdlp-lab",
        "k·G by width-5 wNAF",
        _ecdlp("wnaf_mul"),
        ("ecdlp.scalar_mul",),
        measurements=3000,
        note=_ECDLP_NOTE,
        requires=("ecdlp",),
    ),
    TimingTarget(
        "chainlab-private-to-public",
        "chainlab",
        "Private key to public key (pure-Python secp256k1)",
        _chainlab_pubkey,
        ("chainlab.crypto.secp256k1",),
        measurements=3000,
        note=_CHAINLAB_NOTE,
        requires=("chainlab",),
    ),
    TimingTarget(
        "chainlab-ecdsa-sign",
        "chainlab",
        "ECDSA sign of a fixed digest; the secret is the private key, which also fixes the nonce",
        _chainlab_sign,
        ("chainlab.crypto.secp256k1",),
        measurements=3000,
        note=_CHAINLAB_NOTE,
        requires=("chainlab",),
    ),
    TimingTarget(
        "hdw-bip32-hardened-child",
        "hd-wallet-lab",
        "Master key from a seed, then one hardened child (HMAC-SHA512, libsecp256k1)",
        _hdw_child,
        ("hdw.bip32", "hdw.hashing"),
        measurements=100000,
        note=_HDW_NOTE,
        requires=("hdw",),
    ),
    TimingTarget(
        "hdw-slip10-ed25519",
        "hd-wallet-lab",
        "SLIP-10 ed25519 derivation m/44'/501'/0'/0' from a seed",
        _hdw_slip10,
        ("hdw.slip10", "hdw.hashing", "hdw.paths"),
        measurements=100000,
        note=_HDW_NOTE,
        requires=("hdw",),
    ),
    TimingTarget(
        "hdw-xprv-export",
        "hd-wallet-lab",
        "Serializing a private extended key to xprv text (Base58Check of a secret)",
        _hdw_xprv_export,
        ("hdw.bip32", "hdw.base58"),
        measurements=100000,
        note=_HDW_NOTE,
        requires=("hdw",),
    ),
    TimingTarget(
        "hdw-mnemonic-to-entropy",
        "hd-wallet-lab",
        "Reading a 12-word mnemonic back to its entropy",
        _hdw_mnemonic,
        ("hdw.bip39",),
        measurements=100000,
        note=_HDW_NOTE,
        requires=("hdw",),
    ),
    TimingTarget(
        "hdw-ecdsa-sign",
        "hd-wallet-lab",
        "ECDSA sign through coincurve (libsecp256k1, constant-time C)",
        _hdw_sign,
        ("hdw.signing",),
        measurements=100000,
        note=_HDW_NOTE + "; signing itself is libsecp256k1, which is written to be constant time",
        requires=("hdw", "coincurve"),
    ),
)


def timing_by_name(name: str) -> TimingTarget:
    for target in TIMING:
        if target.name == name:
            return target
    raise KeyError(name)
