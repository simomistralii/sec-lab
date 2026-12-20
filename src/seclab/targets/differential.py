"""Differential targets: one input, several labs that implement the same format.

The labs were written separately, so they make separate mistakes. When they
disagree on whether an input is valid, or on what it means, at least one of
them is wrong, and a wallet built on one and an indexer built on another will
see two different worlds.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

from ..target import Mismatch, Target
from .labs import CHAINLAB

__all__ = ["TARGETS"]

_FAIL = object()


def _mod(name: str) -> Any:
    return importlib.import_module(name)


def _text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _outcome(call: Callable[[], Any], errors: tuple[type[BaseException], ...]) -> Any:
    try:
        return call()
    except errors:
        return _FAIL


def _compare(what: str, results: dict[str, Any]) -> None:
    accepted = {lab: value for lab, value in results.items() if value is not _FAIL}
    if not accepted or (len(accepted) == len(results) and len({repr(v) for v in accepted.values()}) == 1):
        return
    if len(accepted) != len(results):
        yes = ", ".join(sorted(accepted))
        no = ", ".join(sorted(set(results) - set(accepted)))
        raise Mismatch(f"{what}: accepted by {yes}, rejected by {no}")
    shown = "; ".join(f"{lab}={value!r}"[:120] for lab, value in sorted(accepted.items()))
    raise Mismatch(f"{what}: the labs decode different values ({shown})")


def _expected() -> tuple[type[BaseException], ...]:
    return ()


# Every lab's own "invalid input" errors, collected lazily.
def _lab_errors() -> tuple[type[BaseException], ...]:
    """ValueError and the error bases of the labs that are installed."""
    out: list[type[BaseException]] = [ValueError]
    for module, name in (("hdw.errors", "HDWalletError"), ("chainlab.errors", "ChainlabError")):
        try:
            out.append(getattr(_mod(module), name))
        except ImportError:
            continue
    return tuple(out)


def _base58check() -> Callable[[bytes], object]:
    hdw = _mod("hdw.base58")
    chain = _mod("chainlab.crypto.base58")
    watch = _mod("watchlab.base58")
    errors = _lab_errors()

    def run(data: bytes) -> None:
        text = _text(data)
        _compare(
            "base58check",
            {
                "hd-wallet-lab": _outcome(lambda: hdw.b58decode_check(text), errors),
                "chainlab": _outcome(lambda: chain.decode_check(text), errors),
                "watchlab": _outcome(lambda: watch.check_decode(text), errors),
            },
        )

    return run


def _base58() -> Callable[[bytes], object]:
    hdw = _mod("hdw.base58")
    chain = _mod("chainlab.crypto.base58")
    watch = _mod("watchlab.base58")
    reg = _mod("registrylab.encoding")
    errors = _lab_errors()

    def run(data: bytes) -> None:
        text = _text(data)
        if not text:
            return  # an empty string is out of scope: some labs reject it by design
        _compare(
            "base58",
            {
                "hd-wallet-lab": _outcome(lambda: hdw.b58decode(text), errors),
                "chainlab": _outcome(lambda: chain.decode(text), errors),
                "watchlab": _outcome(lambda: watch.decode(text), errors),
                "registry-lab": _outcome(lambda: reg.b58decode(text), errors),
            },
        )

    return run


def _segwit() -> Callable[[bytes], object]:
    hdw = _mod("hdw.bech32")
    chain = _mod("chainlab.crypto.bech32")
    watch = _mod("watchlab.bech32")
    errors = _lab_errors()

    def chainlab_bc(text: str) -> tuple[int, bytes]:
        hrp, version, program = chain.decode_segwit(text)
        if hrp != "bc":
            raise ValueError("other hrp")
        return version, bytes(program)

    def run(data: bytes) -> None:
        text = _text(data)
        results = {
            "chainlab": _outcome(lambda: chainlab_bc(text), errors),
            "watchlab": _outcome(lambda: (lambda v: (v[0], bytes(v[1])))(watch.decode_segwit("bc", text)), errors),
        }
        # hd-wallet-lab reads witness version 0 only (it derives P2WPKH); it is
        # compared wherever the others do not both see a version 1+ address.
        if not all(r is not _FAIL and r[0] >= 1 for r in results.values()):
            results["hd-wallet-lab"] = _outcome(lambda: (lambda v: (v[0], bytes(v[1])))(hdw.decode_segwit_address("bc", text)), errors)
        _compare("segwit address (hrp bc)", results)

    return run


def _rlp() -> Callable[[bytes], object]:
    chain = _mod("chainlab.crypto.rlp")
    idx = _mod("indexerlab.rlp")
    errors = _lab_errors()

    def chainlab_whole(data: bytes) -> Any:
        item, used = chain.decode(data)
        if used != len(data):
            raise ValueError("trailing bytes")
        return item

    def norm(item: Any) -> Any:
        if isinstance(item, (bytes, bytearray)):
            return bytes(item)
        return [norm(x) for x in item]

    def run(data: bytes) -> None:
        _compare(
            "RLP",
            {
                "chainlab": _outcome(lambda: norm(chainlab_whole(data)), errors),
                "indexer-lab": _outcome(lambda: norm(idx.decode(data)), errors),
            },
        )

    return run


def _btc_tx() -> Callable[[bytes], object]:
    chain = _mod("chainlab.tx.btc_tx")
    utxo = _mod("indexerlab.utxo")
    errors = _lab_errors()

    def chainlab_txid(data: bytes) -> str:
        tx = chain.BitcoinTransaction.deserialize(data)
        if not tx.inputs:
            # Bitcoin Core reads such bytes but rejects the transaction
            # (CheckTransaction: "bad-txns-vin-empty"); indexer-lab rejects it
            # while parsing. Both are fine: compare what is left.
            raise ValueError("no inputs")
        return str(tx.txid())

    def run(data: bytes) -> None:
        _compare(
            "bitcoin transaction (txid)",
            {
                "chainlab": _outcome(lambda: chainlab_txid(data), errors),
                "indexer-lab": _outcome(lambda: utxo.parse_tx(data).txid, errors),
            },
        )

    return run


def _pubkey_address() -> Callable[[bytes], object]:
    """The same compressed public key, turned into a P2WPKH address by three labs."""
    hdw = _mod("hdw.addresses")
    chain_keys = _mod("chainlab.tx.btc_tx")
    utxo = _mod("indexerlab.utxo")
    hashing = _mod("hdw.hashing")
    errors = _lab_errors()

    def run(data: bytes) -> None:
        if len(data) != 33 or data[0] not in (2, 3):
            return
        h160 = hashing.hash160(data)
        _compare(
            "P2WPKH address of a public key",
            {
                "hd-wallet-lab": _outcome(lambda: hdw.bitcoin_p2wpkh(data), errors),
                "chainlab": _outcome(lambda: chain_keys.script_pubkey_to_address(chain_keys.p2wpkh_script(h160), "mainnet"), errors),
                "indexer-lab": _outcome(lambda: utxo.bech32_address("bc", 0, h160), errors),
            },
        )

    return run


_SEGWIT_SEEDS = (
    b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    b"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
    b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    b"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
    b"bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
)

TARGETS = (
    Target(
        "diff-base58check",
        "hd-wallet-lab+chainlab+watchlab",
        "differential",
        "Base58Check: three labs must agree on accept and payload",
        _base58check,
        _expected,
        ("hdw.base58", "chainlab.crypto.base58", "watchlab.base58"),
        seeds=(b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", b"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", b"1111111111111111111114oLvT2"),
        dictionary=(b"1", b"z", b"0", b"O", b" ", b"\t"),
        max_len=128,
        requires=("hdw", "chainlab", "watchlab"),
    ),
    Target(
        "diff-base58",
        "hd-wallet-lab+chainlab+watchlab+registry-lab",
        "differential",
        "Plain Base58: four labs must agree on accept and bytes",
        _base58,
        _expected,
        ("hdw.base58", "chainlab.crypto.base58", "watchlab.base58", "registrylab.encoding"),
        seeds=(b"5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d", b"1", b"11", b"z"),
        dictionary=(b"1", b"z", b"0", b" ", b"\n"),
        max_len=96,
        requires=("hdw", "chainlab", "watchlab", "registrylab"),
    ),
    Target(
        "diff-segwit",
        "hd-wallet-lab+chainlab+watchlab",
        "differential",
        "SegWit addresses (BIP-173/350): three labs must agree on version and program",
        _segwit,
        _expected,
        ("hdw.bech32", "chainlab.crypto.bech32", "watchlab.bech32"),
        seeds=_SEGWIT_SEEDS,
        dictionary=(b"bc1", b"q", b"p", b"z", b"BC1", b"1"),
        max_len=110,
        requires=("hdw", "chainlab", "watchlab"),
    ),
    Target(
        "diff-rlp",
        "chainlab+indexer-lab",
        "differential",
        "RLP: chainlab and indexer-lab must agree on accept and value",
        _rlp,
        _expected,
        ("chainlab.crypto.rlp", "indexerlab.rlp"),
        seeds=(b"\xc8\x83cat\x83dog", b"\x81\x05", b"\xb8\x05hello", b"\xc0", b"\x80", b"\xf8\x02\x01\x02"),
        dictionary=(b"\x80", b"\x81", b"\xb7", b"\xb8", b"\xb9\x00", b"\xc0", b"\xf7", b"\xf8", b"\xf9\x00"),
        max_len=512,
        requires=("chainlab", "indexerlab"),
    ),
    Target(
        "diff-btc-tx",
        "chainlab+indexer-lab",
        "differential",
        "Raw Bitcoin transactions: chainlab and indexer-lab must agree on accept and txid",
        _btc_tx,
        _expected,
        ("chainlab.tx.btc_tx", "indexerlab.utxo"),
        seeds=CHAINLAB[1].seeds,
        dictionary=(b"\xfd", b"\xfe", b"\xff", b"\x00\x01", b"\x00\x02", b"\x00\x08"),
        max_len=2048,
        requires=("chainlab", "indexerlab"),
    ),
    Target(
        "diff-p2wpkh-address",
        "hd-wallet-lab+chainlab+indexer-lab",
        "differential",
        "A public key's P2WPKH address, from three labs",
        _pubkey_address,
        _expected,
        ("hdw.addresses", "chainlab.tx.btc_tx", "indexerlab.utxo"),
        seeds=(bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),),
        max_len=33,
        requires=("hdw", "chainlab", "indexerlab"),
    ),
)
