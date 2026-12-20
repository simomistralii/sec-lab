"""Single-lab targets: parsers and decoders, one lab at a time."""

from __future__ import annotations

import base64
import importlib
import json
from collections.abc import Callable
from typing import Any

from ..provider import Provider, edit_json, json_value
from ..target import Mismatch, Target

__all__ = ["TARGETS"]


def _mod(name: str) -> Any:
    return importlib.import_module(name)


def _text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _errors(*spec: str) -> Callable[[], tuple[type[BaseException], ...]]:
    """``"module:Name"`` strings, resolved when the target loads. ValueError is always in."""

    def resolve() -> tuple[type[BaseException], ...]:
        out: list[type[BaseException]] = [ValueError]
        for item in spec:
            module, _, name = item.partition(":")
            out.append(getattr(_mod(module), name))
        return tuple(out)

    return resolve


# ----------------------------------------------------------------------------- hd-wallet-lab
HDW_ERR = _errors("hdw.errors:HDWalletError")


def _hdw_base58() -> Callable[[bytes], object]:
    b58 = _mod("hdw.base58")

    def run(data: bytes) -> None:
        text = _text(data)
        payload = b58.b58decode_check(text)
        again = b58.b58encode_check(payload)
        if again != text:
            raise Mismatch(f"base58check {text!r} decodes, but re-encodes as {again!r}")

    return run


def _hdw_bech32() -> Callable[[bytes], object]:
    b32 = _mod("hdw.bech32")

    def run(data: bytes) -> None:
        text = _text(data)
        version, program = b32.decode_segwit_address("bc", text)
        again = b32.encode_segwit_address("bc", version, program)
        if again != text.lower():
            raise Mismatch(f"segwit {text!r} decodes, but re-encodes as {again!r}")

    return run


def _hdw_path() -> Callable[[bytes], object]:
    paths = _mod("hdw.paths")

    def run(data: bytes) -> None:
        indexes = paths.parse_path(_text(data))
        if paths.parse_path(paths.format_path(indexes)) != indexes:
            raise Mismatch(f"path {indexes} does not survive format and parse")

    return run


def _hdw_mnemonic() -> Callable[[bytes], object]:
    bip39 = _mod("hdw.bip39")

    def run(data: bytes) -> None:
        entropy = bip39.mnemonic_to_entropy(_text(data))
        if bip39.mnemonic_to_entropy(bip39.entropy_to_mnemonic(entropy)) != entropy:
            raise Mismatch("mnemonic entropy does not survive encode and decode")

    return run


def _hdw_xkey() -> Callable[[bytes], object]:
    bip32 = _mod("hdw.bip32")

    def run(data: bytes) -> None:
        text = _text(data)
        key = bip32.ExtendedKey.parse(text)
        if key.serialize() != text:
            raise Mismatch(f"extended key {text[:20]!r}... re-serializes differently")
        if not key.is_private:
            key.child(0)

    return run


_ABANDON = ("abandon " * 11 + "about").encode()
_XPUB = b"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
_XPRV = b"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"

HD_WALLET = (
    Target(
        "hdw-base58check",
        "hd-wallet-lab",
        "roundtrip",
        "Base58Check decode, and re-encode to the same text",
        _hdw_base58,
        HDW_ERR,
        ("hdw.base58",),
        seeds=(b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", _XPUB),
        dictionary=(b"1", b"z", b"0", b"O", b"I", b"l", b"111"),
        max_len=256,
        requires=("hdw",),
    ),
    Target(
        "hdw-segwit-address",
        "hd-wallet-lab",
        "roundtrip",
        "SegWit (bech32/bech32m) address decode, and re-encode",
        _hdw_bech32,
        HDW_ERR,
        ("hdw.bech32",),
        seeds=(
            b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        ),
        dictionary=(b"bc1", b"q", b"p", b"BC1", b"1"),
        max_len=128,
        requires=("hdw",),
    ),
    Target(
        "hdw-derivation-path",
        "hd-wallet-lab",
        "roundtrip",
        "BIP-32 path text (m/84'/0'/0'/0/0), and format back",
        _hdw_path,
        HDW_ERR,
        ("hdw.paths",),
        seeds=(b"m/84'/0'/0'/0/0", b"m/44h/60h/0h/0/7", b"m"),
        dictionary=(b"m/", b"/", b"'", b"h", b"H", b"2147483647", b"2147483648", b"4294967295", b"-"),
        max_len=128,
        requires=("hdw",),
    ),
    Target(
        "hdw-mnemonic",
        "hd-wallet-lab",
        "roundtrip",
        "BIP-39 mnemonic to entropy, checksum included",
        _hdw_mnemonic,
        HDW_ERR,
        ("hdw.bip39",),
        seeds=(_ABANDON, b"zoo " * 23 + b"vote"),
        dictionary=(b"abandon ", b"zoo ", b"about", b" ", b"\xe3\x80\x80"),
        max_len=512,
        requires=("hdw",),
    ),
    Target(
        "hdw-extended-key",
        "hd-wallet-lab",
        "roundtrip",
        "xpub/xprv parse (depth, fingerprint, key on curve), then one child",
        _hdw_xkey,
        HDW_ERR,
        ("hdw.bip32", "hdw.base58"),
        seeds=(_XPUB, _XPRV),
        dictionary=(b"xpub", b"xprv", b"tpub", b"zpub"),
        max_len=200,
        requires=("hdw",),
    ),
)

# ----------------------------------------------------------------------------- chainlab
CHAINLAB_ERR = _errors("chainlab.errors:ChainlabError")


def _chainlab_rlp() -> Callable[[bytes], object]:
    rlp = _mod("chainlab.crypto.rlp")

    def run(data: bytes) -> None:
        item, used = rlp.decode(data)
        if rlp.encode(item) != data[:used]:
            raise Mismatch("RLP decodes but does not re-encode to the same bytes")

    return run


def _chainlab_btc_tx() -> Callable[[bytes], object]:
    btc = _mod("chainlab.tx.btc_tx")

    def run(data: bytes) -> None:
        tx = btc.BitcoinTransaction.deserialize(data)
        if tx.serialize() != data:
            raise Mismatch("transaction deserializes but re-serializes differently")
        tx.txid()
        btc.describe_transaction(tx)

    return run


def _chainlab_script() -> Callable[[bytes], object]:
    btc = _mod("chainlab.tx.btc_tx")

    def run(data: bytes) -> None:
        btc.decode_script(data)
        btc.classify_script(data)
        btc.script_pubkey_to_address(data, "mainnet")  # None for non-standard scripts

    return run


_ABI_TYPES: tuple[tuple[str, ...], ...] = (
    ("uint256",),
    ("int8", "bool"),
    ("address",),
    ("bytes32",),
    ("bytes",),
    ("string",),
    ("uint256[]",),
    ("string[]",),
    ("bytes[2]",),
    ("address", "uint256", "string"),
    ("uint8[3]", "bytes"),
)


def _chainlab_abi() -> Callable[[bytes], object]:
    evm = _mod("chainlab.contracts.evm")

    def run(data: bytes) -> None:
        if not data:
            return
        types = _ABI_TYPES[data[0] % len(_ABI_TYPES)]
        evm.decode(types, data[1:])

    return run


def _chainlab_units() -> Callable[[bytes], object]:
    units = _mod("chainlab.units")

    def run(data: bytes) -> None:
        if not data:
            return
        units.parse_units(_text(data[1:]), data[0] % 40, allow_negative=bool(data[0] & 0x80))

    return run


def _chainlab_endpoint() -> Callable[[bytes], object]:
    rpc = _mod("chainlab.rpc")
    return lambda data: rpc.parse_endpoint(_text(data))


def _abi_word(value: int) -> bytes:
    return value.to_bytes(32, "big")


CHAINLAB = (
    Target(
        "chainlab-rlp",
        "chainlab",
        "roundtrip",
        "RLP decode (canonical only), and re-encode",
        _chainlab_rlp,
        CHAINLAB_ERR,
        ("chainlab.crypto.rlp",),
        seeds=(b"\xc8\x83cat\x83dog", b"\xb8\x38" + b"a" * 56, b"\xf8\x40" + b"\x80" * 64),
        dictionary=(b"\x80", b"\xb7", b"\xb8", b"\xbf", b"\xc0", b"\xf7", b"\xf8", b"\xff"),
        max_len=1024,
        requires=("chainlab",),
    ),
    Target(
        "chainlab-btc-tx",
        "chainlab",
        "roundtrip",
        "Bitcoin transaction deserialize (legacy and segwit), re-serialize, describe",
        _chainlab_btc_tx,
        CHAINLAB_ERR,
        ("chainlab.tx.btc_tx",),
        seeds=(
            bytes.fromhex("0100000001" + "00" * 32 + "ffffffff" + "00" + "ffffffff" + "01" + "00e1f50500000000" + "1976a914" + "00" * 20 + "88ac" + "00000000"),
            bytes.fromhex(
                "02000000000101"
                + "11" * 32
                + "00000000"
                + "00"
                + "fdffffff"
                + "01"
                + "e803000000000000"
                + "160014"
                + "22" * 20
                + "02"
                + "47"
                + "30" * 71
                + "21"
                + "02"
                + "33" * 32
                + "00000000"
            ),
        ),
        dictionary=(b"\xfd", b"\xfe", b"\xff", b"\x00\x01", b"\xff\xff\xff\xff"),
        max_len=2048,
        requires=("chainlab",),
    ),
    Target(
        "chainlab-script",
        "chainlab",
        "parser",
        "Bitcoin script decode, classify, script-to-address",
        _chainlab_script,
        CHAINLAB_ERR,
        ("chainlab.tx.btc_tx",),
        seeds=(b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac", b"\x00\x14" + b"\x01" * 20, b"\x51\x20" + b"\x02" * 32, b"\x6a\x04abcd"),
        dictionary=(b"\x4c", b"\x4d", b"\x4e", b"\x6a", b"\xa9\x14", b"\x87"),
        max_len=512,
        requires=("chainlab",),
    ),
    Target(
        "chainlab-abi-decode",
        "chainlab",
        "parser",
        "Solidity ABI decode of return data a node sends back",
        _chainlab_abi,
        CHAINLAB_ERR,
        ("chainlab.contracts.evm",),
        seeds=(
            b"\x00" + _abi_word(7),
            b"\x05" + _abi_word(32) + _abi_word(3) + b"abc".ljust(32, b"\0"),
            b"\x06" + _abi_word(32) + _abi_word(2) + _abi_word(1) + _abi_word(2),
            b"\x07" + _abi_word(32) + _abi_word(1) + _abi_word(32) + _abi_word(1) + b"x".ljust(32, b"\0"),
        ),
        dictionary=(_abi_word(32), _abi_word(2**255), _abi_word(2**256 - 1), _abi_word(0xFFFFFFFF)),
        max_len=1024,
        requires=("chainlab",),
    ),
    Target(
        "chainlab-units",
        "chainlab",
        "parser",
        "Amount text to base units (1.5 ether -> wei)",
        _chainlab_units,
        CHAINLAB_ERR,
        ("chainlab.units",),
        seeds=(b"\x121.5", b"\x08-0.00000001", b"\x000"),
        dictionary=(b".", b"-", b"e", b"E", b"_", b"1e400", b"\xd9\xa1", b" "),
        max_len=96,
        requires=("chainlab",),
    ),
    Target(
        "chainlab-endpoint",
        "chainlab",
        "parser",
        "Node URL policy (local only, no credentials, no hosted RPC)",
        _chainlab_endpoint,
        CHAINLAB_ERR,
        ("chainlab.rpc",),
        seeds=(b"http://127.0.0.1:8545", b"http://user:pw@[::1]:18443/wallet/x", b"https://localhost"),
        dictionary=(b"http://", b"https://", b"@", b"[", b"]", b":", b"%2e", b"0x7f.1", b"\\"),
        max_len=200,
        requires=("chainlab",),
    ),
)

# ----------------------------------------------------------------------------- watchlab
WATCH_ERR = _errors()


def _watch_detect() -> Callable[[bytes], object]:
    addresses = _mod("watchlab.addresses")
    return lambda data: addresses.detect(_text(data))


WATCHLAB = (
    Target(
        "watchlab-address",
        "watchlab",
        "parser",
        "Detect the chain of an address (bech32, base58, EIP-55, Solana)",
        _watch_detect,
        WATCH_ERR,
        ("watchlab.addresses", "watchlab.bech32", "watchlab.base58"),
        seeds=(
            b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            b"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            b"0x52908400098527886E0F7030069857D2E4169EE7",
            b"11111111111111111111111111111111",
            b"ltc1qg82gq4tpt4phg5zrp3zxr4qjh8cmk7mm4nnpq9",
        ),
        dictionary=(b"bc1", b"tb1", b"ltc1", b"0x", b"1", b"3", b"D"),
        max_len=128,
        requires=("watchlab",),
    ),
)

# ----------------------------------------------------------------------------- registry-lab


def _registry_b58() -> Callable[[bytes], object]:
    enc = _mod("registrylab.encoding")

    def run(data: bytes) -> None:
        text = _text(data)
        raw = enc.b58decode(text)
        if enc.b58encode(raw) != text:
            raise Mismatch(f"base58 {text!r} re-encodes differently")

    return run


REGISTRY = (
    Target(
        "registry-base58",
        "registry-lab",
        "roundtrip",
        "Base58 (Solana genesis hashes) decode, and re-encode",
        _registry_b58,
        _errors("registrylab.registry:RegistryError"),
        ("registrylab.encoding",),
        seeds=(b"5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d", b"11111"),
        dictionary=(b"1", b"z", b"0"),
        max_len=128,
        requires=("registrylab",),
    ),
)

# ----------------------------------------------------------------------------- rpc-mesh
MESH_ERR = _errors("rpcmesh.errors:MeshError")


def _mesh_unpack() -> Callable[[bytes], object]:
    transport = _mod("rpcmesh.transport")
    return lambda data: transport.unpack(json_value(data), "eth_blockNumber")


def _mesh_config() -> Callable[[bytes], object]:
    config = _mod("rpcmesh.config")
    return lambda data: config.parse_config(json_value(data), environ={})


def _mesh_endpoint() -> Callable[[bytes], object]:
    policy = _mod("rpcmesh.policy")
    return lambda data: policy.check_endpoint(_text(data))


RPC_MESH = (
    Target(
        "rpcmesh-jsonrpc-reply",
        "rpc-mesh",
        "parser",
        "A node's JSON-RPC reply: result, error object, or junk",
        _mesh_unpack,
        MESH_ERR,
        ("rpcmesh.transport", "rpcmesh.errors"),
        seeds=(
            b'{"jsonrpc":"2.0","id":1,"result":"0x10"}',
            b'{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope","data":{"x":1}}}',
            b"[]",
        ),
        dictionary=(b'"result"', b'"error"', b'"code"', b'"message"', b"null", b"1e999", b"-32000"),
        max_len=512,
        requires=("rpcmesh",),
    ),
    Target(
        "rpcmesh-config",
        "rpc-mesh",
        "parser",
        "The mesh config file (chains, nodes, quorum, strategy)",
        _mesh_config,
        MESH_ERR,
        ("rpcmesh.config", "rpcmesh.policy", "rpcmesh.chains"),
        seeds=(
            b'{"chains":{"bitcoin-regtest":{"nodes":["http://127.0.0.1:18443"],"strategy":"round_robin"}}}',
            b'{"chains":{"ethereum-dev":{"nodes":[{"url":"http://127.0.0.1:8545","weight":2}],"quorum":{"min":2}}}}',
        ),
        dictionary=(b'"nodes"', b'"strategy"', b'"quorum"', b'"timeout"', b'"fastest"', b"-1", b"1e309", b'"registry"'),
        max_len=1024,
        requires=("rpcmesh",),
    ),
    Target(
        "rpcmesh-endpoint-policy",
        "rpc-mesh",
        "parser",
        "Node URL policy: local only unless allowed, hosted RPC refused",
        _mesh_endpoint,
        MESH_ERR,
        ("rpcmesh.policy",),
        seeds=(b"http://127.0.0.1:8545", b"http://[::1]:18443", b"https://mainnet.infura.io/v3/x"),
        dictionary=(b"http://", b"@", b"[", b"]", b":", b"%", b"\\", b"0x7f000001"),
        max_len=200,
        requires=("rpcmesh",),
    ),
)

# ----------------------------------------------------------------------------- indexer-lab
IDX_ERR = _errors()


def _no_errors() -> tuple[type[BaseException], ...]:
    return ()


def _idx_rlp() -> Callable[[bytes], object]:
    rlp = _mod("indexerlab.rlp")

    def run(data: bytes) -> None:
        item = rlp.decode(data)
        if rlp.encode(item) != data:
            raise Mismatch("RLP decodes, but re-encodes to other bytes (a non-canonical spelling was accepted)")

    return run


def _idx_tx() -> Callable[[bytes], object]:
    utxo = _mod("indexerlab.utxo")
    return lambda data: utxo.parse_tx(data)


def _idx_block() -> Callable[[bytes], object]:
    utxo = _mod("indexerlab.utxo")

    def run(data: bytes) -> None:
        _header, txs = utxo.parse_block(data)
        if txs:
            utxo.merkle_root([tx.txid for tx in txs])

    return run


def _idx_script() -> Callable[[bytes], object]:
    utxo = _mod("indexerlab.utxo")
    params = (utxo.AddressParams(0x00, 0x05, "bc"), utxo.AddressParams(0x30, 0x32, "ltc"), utxo.AddressParams(0x1E, 0x16, None))

    def run(data: bytes) -> None:
        for p in params:
            utxo.classify(data, p)

    return run


def _idx_solana() -> Callable[[bytes], object]:
    solana = _mod("indexerlab.solana")
    return lambda data: solana.parse_transaction(data)


def _idx_logs() -> Callable[[bytes], object]:
    tokens = _mod("indexerlab.tokens")

    def run(data: bytes) -> None:
        value = json_value(data)
        if isinstance(value, dict):
            tokens.decode_log(value, 0)
        elif isinstance(value, list):
            tokens.decode_receipts(value)

    return run


def _idx_traces() -> Callable[[bytes], object]:
    traces = _mod("indexerlab.traces")

    def run(data: bytes) -> None:
        value = json_value(data)
        if not isinstance(value, list):
            value = [value]
        txs = [{"hash": "0x" + "11" * 32}] * len(value)
        statuses = [1] * len(value)
        traces.from_call_tracer(value, txs, statuses)
        traces.from_parity(value, "0x" + "22" * 32, txs, statuses)

    return run


def _geth_pairs() -> list[dict[str, Any]]:
    from importlib import resources

    text = resources.files("seclab").joinpath("data/geth-block-and-receipts.json").read_text()
    pairs: list[dict[str, Any]] = json.loads(text)["pairs"]
    return pairs


def _idx_node_block() -> Callable[[bytes], object]:
    """What the indexer does with one block and its receipts, in its order.

    ``verify_block`` may raise ``EncodingError`` (the indexer turns it into a
    retry on another node). The receipt check and the token decoding that
    follow are called with no ``try`` around them, so anything they raise stops
    the sync: for those steps the contract is to raise nothing.
    """
    evm = _mod("indexerlab.evm")
    tokens = _mod("indexerlab.tokens")
    pairs = _geth_pairs()

    def run(data: bytes) -> None:
        if len(data) < 2:
            return
        pair = pairs[data[0] % len(pairs)]
        which = data[1] % 3
        block = edit_json(pair["block"], data[2:]) if which in (0, 2) else pair["block"]
        receipts = edit_json(pair["receipts"], data[2:]) if which in (1, 2) else pair["receipts"]
        if not isinstance(block, dict):
            return  # the indexer checks the block is an object before this point
        try:
            report = evm.verify_block(block, senders=False)
        except evm.EncodingError:
            return
        if report.problems or not isinstance(receipts, list):
            return  # a retry on another node
        check = evm.Report(report.number, report.hash)
        verify_receipts = getattr(evm, "verify_receipts", None)
        if verify_receipts is not None:  # indexer-lab 0.2.1+: raises EncodingError only, and the indexer retries
            try:
                verify_receipts(block, block.get("transactions") or [], receipts, check)
            except evm.EncodingError:
                return
        else:
            evm._verify_receipts(block, block.get("transactions") or [], receipts, check)
        if check.problems:
            return
        tokens.decode_receipts(receipts)
        try:  # the indexer reads the statuses inside a try that turns EncodingError into a retry
            [None if r.get("status") is None else evm.to_int(r["status"]) for r in receipts]
        except evm.EncodingError:
            return

    return run


def _idx_config() -> Callable[[bytes], object]:
    config = _mod("indexerlab.config")
    return lambda data: config.parse(json_value(data), environ={})


def _idx_evm_tx() -> Callable[[bytes], object]:
    evm = _mod("indexerlab.evm")

    def run(data: bytes) -> None:
        tx = json_value(data)
        if isinstance(tx, dict):
            evm.tx_hash(tx)
            evm.signing_hash(tx)

    return run


_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
_LOG = json.dumps(
    {
        "address": "0x" + "aa" * 20,
        "topics": [_TRANSFER, "0x" + "00" * 12 + "11" * 20, "0x" + "00" * 12 + "22" * 20],
        "data": "0x" + "00" * 31 + "05",
        "logIndex": "0x0",
    }
).encode()
_CALL = json.dumps(
    [
        {
            "result": {
                "type": "CALL",
                "from": "0x" + "aa" * 20,
                "to": "0x" + "bb" * 20,
                "value": "0x5",
                "calls": [{"type": "CALL", "from": "0x" + "bb" * 20, "to": "0x" + "cc" * 20, "value": "0x1"}],
            }
        }
    ]
).encode()
_LEGACY_TX = json.dumps(
    {
        "type": "0x0",
        "nonce": "0x0",
        "gasPrice": "0x1",
        "gas": "0x5208",
        "to": "0x" + "bb" * 20,
        "value": "0x1",
        "input": "0x",
        "v": "0x1b",
        "r": "0x1",
        "s": "0x1",
    }
).encode()

INDEXER = (
    Target(
        "indexer-rlp",
        "indexer-lab",
        "roundtrip",
        "RLP decode used to verify block headers, and re-encode",
        _idx_rlp,
        IDX_ERR,
        ("indexerlab.rlp",),
        seeds=(b"\xc8\x83cat\x83dog", b"\xb8\x38" + b"a" * 56, b"\x80", b"\xc0"),
        dictionary=(b"\x80", b"\x81", b"\xb7", b"\xb8", b"\xb9\x00", b"\xc0", b"\xf8", b"\xf9\x00"),
        max_len=1024,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-utxo-tx",
        "indexer-lab",
        "parser",
        "Raw Bitcoin/Litecoin/Dogecoin transaction parse (witness, MWEB flag)",
        _idx_tx,
        IDX_ERR,
        ("indexerlab.utxo",),
        seeds=CHAINLAB[1].seeds,
        dictionary=(b"\xfd", b"\xfe", b"\xff", b"\x00\x01", b"\x00\x08", b"\x00\x09"),
        max_len=2048,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-utxo-block",
        "indexer-lab",
        "parser",
        "Raw block parse (80-byte header, transactions) and merkle root",
        _idx_block,
        IDX_ERR,
        ("indexerlab.utxo",),
        seeds=(b"\x01" + b"\x00" * 79 + b"\x01" + CHAINLAB[1].seeds[0],),
        dictionary=(b"\xfd", b"\x00\x01", b"\x02"),
        max_len=4096,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-script-address",
        "indexer-lab",
        "parser",
        "Output script to address, per network",
        _idx_script,
        IDX_ERR,
        ("indexerlab.utxo",),
        seeds=CHAINLAB[2].seeds,
        dictionary=(b"\x4c", b"\x4d", b"\x4e", b"\x6a", b"\xa9\x14", b"\x87", b"\x51\x20"),
        max_len=512,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-solana-tx",
        "indexer-lab",
        "parser",
        "Solana wire transaction parse (legacy and v0, lookup tables)",
        _idx_solana,
        IDX_ERR,
        ("indexerlab.solana",),
        seeds=(
            b"\x01"
            + b"\x00" * 64
            + b"\x01\x00\x01"
            + b"\x02"
            + b"\x01" * 32
            + b"\x00" * 32
            + b"\x03" * 32
            + b"\x01\x01\x01\x00\x0c"
            + b"\x02\x00\x00\x00"
            + b"\x05"
            + b"\x00" * 7,
            b"\x01" + b"\x00" * 64 + b"\x80\x01\x00\x01\x01" + b"\x01" * 32 + b"\x00" * 32 + b"\x00\x00",
        ),
        dictionary=(b"\x80", b"\x81", b"\xff\xff\x03", b"\x00"),
        max_len=1232,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-token-logs",
        "indexer-lab",
        "parser",
        "ERC-20/721/1155 transfer logs and receipts from a node",
        _idx_logs,
        IDX_ERR,
        ("indexerlab.tokens",),
        seeds=(_LOG, b"[" + b'{"status":"0x1","logs":[' + _LOG + b"]}" + b"]"),
        dictionary=(b'"topics"', b'"data"', b'"logs"', b'"0x"', _TRANSFER.encode(), b'"removed"'),
        max_len=2048,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-traces",
        "indexer-lab",
        "parser",
        "Internal transfers from callTracer and parity traces",
        _idx_traces,
        IDX_ERR,
        ("indexerlab.traces",),
        seeds=(_CALL,),
        dictionary=(b'"calls"', b'"type"', b'"DELEGATECALL"', b'"error"', b'"value"', b'"action"', b'"traceAddress"'),
        max_len=2048,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-node-block",
        "indexer-lab",
        "parser",
        "A recorded geth block and its receipts, edited the way a broken or lying node would",
        _idx_node_block,
        _no_errors,
        ("indexerlab.evm", "indexerlab.tokens", "indexerlab.rlp", "indexerlab.trie"),
        seeds=tuple(bytes([i, w]) + bytes(8) for i in range(2) for w in range(3)),
        max_len=64,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-config",
        "indexer-lab",
        "parser",
        "The indexer config file",
        _idx_config,
        _errors("indexerlab.config:ConfigError"),
        ("indexerlab.config",),
        seeds=(b'{"chain":"ethereum-dev","nodes":["http://127.0.0.1:8545"],"database":"x.db"}',),
        dictionary=(b'"chain"', b'"nodes"', b'"database"', b'"start_block"', b'"batch"', b"-1"),
        max_len=1024,
        requires=("indexerlab",),
    ),
    Target(
        "indexer-evm-tx",
        "indexer-lab",
        "parser",
        "EVM transaction JSON to hash and signing hash (types 0 to 4)",
        _idx_evm_tx,
        IDX_ERR,
        ("indexerlab.evm", "indexerlab.rlp"),
        seeds=(_LEGACY_TX,),
        dictionary=(b'"0x1"', b'"0x2"', b'"0x4"', b'"accessList"', b'"authorizationList"', b'"chainId"', b'"yParity"'),
        max_len=2048,
        requires=("indexerlab",),
    ),
)

# ----------------------------------------------------------------------------- ecdlp-lab


def _ecdlp_point() -> Callable[[bytes], object]:
    curves = _mod("ecdlp.curves")
    encoding = _mod("ecdlp.encoding")
    chosen = (curves.SECP256K1, curves.P256)

    def run(data: bytes) -> None:
        if not data:
            return
        curve = chosen[data[0] & 1]
        point = encoding.decode(curve, data[1:])
        encode = encoding.encode_compressed if data[1:2] in (b"\x02", b"\x03") else encoding.encode_uncompressed
        if encode(curve, point) != data[1:]:
            raise Mismatch("point decodes, but re-encodes to other bytes")

    return run


_G = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

ECDLP = (
    Target(
        "ecdlp-point-decode",
        "ecdlp-lab",
        "roundtrip",
        "SEC1 point decode (compressed and uncompressed) on secp256k1 and P-256",
        _ecdlp_point,
        _errors(),
        ("ecdlp.encoding", "ecdlp.curve", "ecdlp.field"),
        seeds=(b"\x00" + _G, b"\x01" + bytes.fromhex("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")),
        dictionary=(b"\x02", b"\x03", b"\x04", b"\x00", b"\xff" * 32),
        max_len=80,
        requires=("ecdlp",),
    ),
)

# ----------------------------------------------------------------------------- np-lab, pcc-lab


def _np_dimacs() -> Callable[[bytes], object]:
    dimacs = _mod("nplab.dimacs")
    return lambda data: dimacs.loads_dimacs_cnf(_text(data))


def _np_tsplib() -> Callable[[bytes], object]:
    tsplib = _mod("nplab.tsplib")
    return lambda data: tsplib.parse_tsplib(_text(data))


def _pcc_parse() -> Callable[[bytes], object]:
    parser = _mod("pcc.parser")
    return lambda data: parser.parse_source(_text(data))


NP_PCC = (
    Target(
        "nplab-dimacs",
        "np-lab",
        "parser",
        "DIMACS CNF text",
        _np_dimacs,
        _errors(),
        ("nplab.dimacs", "nplab.sat"),
        seeds=(b"c x\np cnf 3 2\n1 -3 0\n2 3 -1 0\n",),
        dictionary=(b"p cnf ", b" 0\n", b"c ", b"%\n", b"-"),
        max_len=1024,
        requires=("nplab",),
    ),
    Target(
        "nplab-tsplib",
        "np-lab",
        "parser",
        "TSPLIB instance text",
        _np_tsplib,
        _errors(),
        ("nplab.tsplib",),
        seeds=(
            b"NAME: t\nTYPE: TSP\nDIMENSION: 3\nEDGE_WEIGHT_TYPE: EUC_2D\nNODE_COORD_SECTION\n1 0 0\n2 3 4\n3 6 0\nEOF\n",
            b"NAME: m\nTYPE: TSP\nDIMENSION: 3\nEDGE_WEIGHT_TYPE: EXPLICIT\nEDGE_WEIGHT_FORMAT: UPPER_ROW\nEDGE_WEIGHT_SECTION\n1 2\n3\nEOF\n",
        ),
        dictionary=(b"DIMENSION: ", b"GEO", b"ATT", b"CEIL_2D", b"FULL_MATRIX", b"LOWER_DIAG_ROW", b"EOF", b"-1", b"1e309", b"nan"),
        max_len=2048,
        requires=("nplab",),
    ),
    Target(
        "pcc-parse",
        "pcc-lab",
        "parser",
        "The PCC source language: lexer and parser",
        _pcc_parse,
        _errors("pcc.errors:PCCError"),
        ("pcc.lexer", "pcc.parser"),
        seeds=(
            b"fn add(a: u64, b: u64) -> u64 requires a < 100 ensures result == a + b { return a + b; }",
            b"fn f(x: i64) -> i64 { let y: i64 = x * 2; if y > 0 { return y; } else { return 0 - y; } }",
        ),
        dictionary=(b"fn ", b"while ", b"invariant ", b"requires ", b"ensures ", b"(", b")", b"{", b"}", b"[", b"]", b"//", b"/*"),
        max_len=1024,
        requires=("pcc",),
    ),
)

TARGETS: tuple[Target, ...] = (*HD_WALLET, *CHAINLAB, *WATCHLAB, *REGISTRY, *RPC_MESH, *INDEXER, *ECDLP, *NP_PCC)

# Silence "imported but unused" for helpers kept for harness authors.
_ = (Provider, base64)
