<p align="center">
  <img src="docs/assets/banner.svg" alt="sec-lab: coverage-guided fuzzing, cross-lab differential testing and timing-leak measurement for the lab repos" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/sec-lab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/simomistralii/sec-lab/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/sec-lab/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/sec-lab/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/sec-lab/actions/workflows/fuzz-long.yml"><img alt="Nightly fuzz" src="https://github.com/simomistralii/sec-lab/actions/workflows/fuzz-long.yml/badge.svg"></a>
  <img alt="Python 3.10 to 3.14" src="https://img.shields.io/badge/python-3.10%20%E2%80%93%203.14-3776ab">
  <img alt="Runtime dependencies: none" src="https://img.shields.io/badge/runtime%20deps-0-34d399">
  <img alt="Typed: mypy strict" src="https://img.shields.io/badge/typing-mypy%20strict-2a6db2">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-found">What it found</a> ·
  <a href="#how-the-fuzzer-works">The fuzzer</a> ·
  <a href="#every-target">Targets</a> ·
  <a href="#timing-does-the-secret-leak">Timing</a> ·
  <a href="#honest-limits">Limits</a>
</p>

# sec-lab

The [lab repos](https://github.com/simomistralii) prove their logic with tests
written by the same hands as the code. **sec-lab** attacks them from outside:

* **Fuzzing.** Every parser in the labs that reads bytes or text it did not
  write (addresses, keys, mnemonics, raw transactions, RLP, ABI data, node
  replies, config files) gets inputs from a coverage-guided fuzzer until it
  either keeps its contract or breaks it.
* **Differential testing.** Where two or more labs implement the same format
  (Base58, Base58Check, bech32, RLP, raw Bitcoin transactions, addresses), the
  same input goes to all of them, and they must agree.
* **Timing.** The code that handles secrets (private scalars, seeds,
  mnemonics, keys being exported) is measured with **dudect**, a statistical
  test of whether running time depends on the secret, and traced with
  **ctflow**, a deterministic check of whether the *path through the code*
  does.

Findings go back to the lab they came from, as a pull request with the
minimized input as a regression test. The numbers on this page are from a real
run, committed in [`results/`](results/), and a test fails if a picture or a
table here stops matching them.

| | |
| --- | --- |
| **Fuzzer** | coverage-guided (edges and hit counts, like AFL), libFuzzer-style mutations, an automatic dictionary from the target's own constants, minimization, replayable seeds |
| **Targets** | 36 fuzz targets over 9 labs, 6 of them differential; 10 timing targets in 3 labs |
| **Found** | 28 distinct findings in indexer-lab and chainlab in the run before the fixes, and one more after; all fixed upstream ([indexer-lab#6](https://github.com/simomistralii/indexer-lab/pull/6), [#8](https://github.com/simomistralii/indexer-lab/pull/8), [chainlab#9](https://github.com/simomistralii/chainlab/pull/9), [#10](https://github.com/simomistralii/chainlab/pull/10)) |
| **Timing** | dudect (Welch's t over percentile crops) and ctflow (line traces compared across secrets) |
| **Depends on** | nothing at runtime: the standard library only |
| **CI** | every target fuzzed on every push, all of them for much longer every night, CodeQL |

## Quick start

sec-lab is not on PyPI. Install it, and the labs it tests at the commits the
committed results come from:

```console
$ pip install git+https://github.com/simomistralii/sec-lab
$ pip install -r https://raw.githubusercontent.com/simomistralii/sec-lab/main/labs.txt
$ sec-lab list
$ sec-lab fuzz --lab indexer-lab --runs 50000
$ sec-lab fuzz diff-segwit --seconds 120
$ sec-lab ctflow
$ sec-lab timing hdw-mnemonic-to-entropy
```

A finding prints its minimized input as base64, and `sec-lab repro <target>
<base64>` replays it. `sec-lab campaign --out results` runs everything and
writes the JSON the figures are drawn from; `python tools/figures.py` redraws
them.

## What it found

<p align="center"><img src="docs/assets/findings.svg" alt="Distinct findings per target before and after the fixes" width="88%"></p>

The run before the fixes, same harnesses, same seed:

<!-- before-table:start -->
| target | what | where (minimized input) |
| --- | --- | --- |
| `chainlab-btc-tx` | transaction deserializes but re-serializes differently | the harness's check, input `AgAAAAABARER/xERERERERERAAAAAAAA…` (88 bytes) |
| `indexer-rlp` | RLP decodes, but re-encodes to other bytes (a non-canonical spelling was accepted) | the harness's check, input `yICAarkAAIAU` (9 bytes) |
| `indexer-token-logs` | AttributeError: 'NoneType' object has no attribute 'get' | `indexerlab/tokens.py:128`, input `e2E=` (2 bytes) |
| `indexer-node-block` | AttributeError: 'NoneType' object has no attribute 'get' | `indexerlab/evm.py:308`, input `Af8BIHRva2VuX2lkaXNSZXA=` (17 bytes) |
| `indexer-node-block` | AttributeError: 'NoneType' object has no attribute 'get' | `indexerlab/evm.py:384`, input `AXN0cg==` (4 bytes) |
| `indexer-node-block` | AttributeError: 'int' object has no attribute 'get' | `indexerlab/tokens.py:128`, input `LCD//////////y1iYXNleW11bGE=` (20 bytes) |
| `indexer-node-block` | AttributeError: 'str' object has no attribute 'get' | `indexerlab/tokens.py:84`, input `LHZhbGlkYXRvckluZGX//w==` (16 bytes) |
| `indexer-node-block` | EncodingError: False is not a quantity | `indexerlab/evm.py:65`, input `cyBh/yBvZGQgbg==` (10 bytes) |
| `indexer-node-block` | EncodingError: None is not a hex quantity | `indexerlab/evm.py:73`, input `AQEgOg==` (4 bytes) |
| `indexer-node-block` | EncodingError: '0x1' has an odd number of hex digits | `indexerlab/evm.py:82`, input `LCD//25ubm4AAAAAZXL/bm5ubm50b2tl…` (33 bytes) |
| `indexer-node-block` | EncodingError: 'None' is not hex data | `indexerlab/evm.py:87`, input `AWNoYWk=` (5 bytes) |
| `indexer-node-block` | KeyError: 'address' | `indexerlab/evm.py:124`, input `KSkpKSkpKSkB` (9 bytes) |
| `indexer-node-block` | KeyError: 'gasPrice' | `indexerlab/evm.py:355`, input `Af8BIGlzIG50eW90IMAgcXRva2VudQ==` (22 bytes) |
| `indexer-node-block` | KeyError: 'maxPriorityFeePerGas' | `indexerlab/evm.py:358`, input `/////14BAABzZW46IGRl` (15 bytes) |
| `indexer-node-block` | KeyError: 'from' | `indexerlab/evm.py:411`, input `Af8BIGlzIHNlbmRlcuBvdGVmZmVjdGl2…` (27 bytes) |
| `indexer-node-block` | RlpError: RLP integers are unsigned | `indexerlab/rlp.py:41`, input `Af8BIGlzIG50eW90IMAgUkxQIM5yc250…` (29 bytes) |
| `indexer-node-block` | TypeError: 'float' object is not iterable | `indexerlab/evm.py:123`, input `Af93aXRoZHI6IGJsb2NrSGFzdGhpcyBi` (24 bytes) |
| `indexer-node-block` | TypeError: 'NoneType' object is not iterable | `indexerlab/evm.py:124`, input `j2NoZWM=` (5 bytes) |
| `indexer-node-block` | TypeError: argument of type 'bool' is not iterable | `indexerlab/evm.py:146`, input `/yD/////VHJhbnNCZXL//2RhbA==` (19 bytes) |
| `indexer-node-block` | TypeError: string indices must be integers, not 'str' | `indexerlab/evm.py:148`, input `//9G////YmxvYlZlaXNhYnRjaF9pbmRl…` (50 bytes) |
| `indexer-node-block` | TypeError: 'NoneType' object is not iterable | `indexerlab/evm.py:174`, input `Af8BdCBhbnM=` (8 bytes) |
| `indexer-node-block` | TypeError: string indices must be integers, not 'str' | `indexerlab/evm.py:233`, input `AAEAADF4MA==` (7 bytes) |
| `indexer-node-block` | TypeError: 'float' object is not iterable | `indexerlab/evm.py:234`, input `LCD//////////2Vy4G90IG5zYWN0aS9u` (24 bytes) |
| `indexer-node-block` | TypeError: 'bool' object is not iterable | `indexerlab/evm.py:302`, input `Af8BIP8AdHJ1bmNhdGVkIFJMmm0=` (20 bytes) |
| `indexer-node-block` | TypeError: 'bool' object is not iterable | `indexerlab/evm.py:339`, input `Af93YXRoZHJhd2Fpb/3/` (15 bytes) |
| `indexer-node-block` | TypeError: 'int' object is not iterable | `indexerlab/tokens.py:128`, input `LGH/////cmVjZWlwdHN0cmFuc2FjdGlv…` (38 bytes) |
| `indexer-node-block` | ValueError: bytes must be in range(0, 256) | `indexerlab/evm.py:238`, input `AQFub25jZW90IGEgcXVhbn///wAAxQ==` (22 bytes) |
| `diff-rlp` | RLP: accepted by indexer-lab, rejected by chainlab | the harness's check, input `gQU=` (2 bytes) |
<!-- before-table:end -->

What they meant, in plain words:

* **indexer-lab stopped syncing on one bad node.** A block or a receipt list
  with a `null`, a string or a number where an object goes, or a receipt type
  above `0xff`, raised a Python error out of the receipt check, and nothing
  caught it. indexer-lab is built to survive a lying node (it quarantines it and
  asks another), but only a node that lies with well-formed data. Now every
  malformed answer is an `EncodingError` and is retried elsewhere
  ([indexer-lab#6](https://github.com/simomistralii/indexer-lab/pull/6)).
* **Two spellings of one value.** indexer-lab's RLP decoder accepted
  non-canonical encodings (`81 05` for `05`), which chainlab's refuses: the
  differential target caught the disagreement. And both chainlab and
  indexer-lab read a Bitcoin CompactSize written longer than needed
  (`fd 01 00` for 1), which Bitcoin Core refuses; chainlab then re-serialized
  it, so the txid it showed was not the hash of the bytes it had been given
  ([chainlab#9](https://github.com/simomistralii/chainlab/pull/9)).
* **One more, after the fixes.** With CompactSize fixed, the same round trip
  found a transaction with the segwit marker and flag but every witness empty:
  chainlab dropped the marker when re-serializing. Bitcoin Core refuses such a
  transaction ("Superfluous witness record"), and so do chainlab and indexer-lab
  now ([chainlab#10](https://github.com/simomistralii/chainlab/pull/10),
  [indexer-lab#8](https://github.com/simomistralii/indexer-lab/pull/8)). In the
  run before the fixes it hid behind the CompactSize finding: both broke the
  same round-trip check, and findings are counted once per check.

Everything else came through clean: hd-wallet-lab's Base58Check, bech32, path,
mnemonic and xpub parsers; watchlab's address detection; registry-lab's
Base58; rpc-mesh's JSON-RPC replies, config and endpoint policy; chainlab's
RLP, script, ABI, units and endpoint parsers; ecdlp-lab's point decoding;
np-lab's DIMACS and TSPLIB readers; pcc-lab's lexer and parser. And the labs
agree with each other on Base58, Base58Check, SegWit addresses, raw
transactions and P2WPKH addresses.

## How the fuzzer works

```
seeds ──► corpus ──pick──► mutate ──► run under coverage ──► new feature? ──yes──► keep
                                                │
                                                └──► exception outside the contract,
                                                     a mismatch, or a hang ──► minimize ──► finding
```

* **Coverage** is recorded only inside the lab under test: on Python 3.12+
  with `sys.monitoring` (PEP 669), where events from every other file are
  switched off at their source; on 3.10 and 3.11 with `sys.settrace`. A
  feature is an edge (the line before, the line now, in which function) with
  a bucket of how often it ran (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+, as
  AFL counts).
* **Mutations** are libFuzzer's: erase, insert, flip, swap, overwrite with a
  boundary integer (0x7f, 0x80, 0xffff, 2^63 ...) in either byte order, copy a
  part, splice with another corpus entry, change an ASCII number, insert a
  dictionary word. The **dictionary** is each target's own, plus every short
  string and bytes constant in the lab's code, so a parser's magic prefixes
  (`bc1`, `xprv`, `0x`) are found by picking, not by chance.
* **Structure.** JSON inputs (node replies, configs, traces) are read as JSON
  when they are JSON, and otherwise *built* from the bytes, so every input gets
  past `json.loads`. The node-reply target goes further: it takes a real geth
  block and its receipts and makes one to four edits to them (a new value of
  any type, a deleted key, a duplicated entry), the way a broken node is
  *almost* right, then runs what indexer-lab runs, in its order.
* **The contract** of a target is the exceptions a caller is expected to
  catch: the lab's own error types and `ValueError`. Anything else
  (`IndexError`, `TypeError`, `KeyError`, `RecursionError`, a run past the time
  limit) escapes a caller that did the right thing, so it is a finding.
* **Findings** are minimized (bytes removed while the same exception happens at
  the same line) and deduplicated by exception type and the deepest line
  inside the lab. `known.py` would list findings that are understood and
  accepted, each with its reason; it is empty.

## Every target

<p align="center"><img src="docs/assets/coverage.svg" alt="Edge coverage over each campaign, one small chart per target" width="100%"></p>

The committed campaign, after the fixes:

<!-- fuzz-table:start -->
| target | lab | kind | runs | edges | findings |
| --- | --- | --- | ---: | ---: | ---: |
| `hdw-base58check` | hd-wallet-lab | roundtrip | 20,000 | 29 | 0 |
| `hdw-segwit-address` | hd-wallet-lab | roundtrip | 20,000 | 69 | 0 |
| `hdw-derivation-path` | hd-wallet-lab | roundtrip | 20,000 | 30 | 0 |
| `hdw-mnemonic` | hd-wallet-lab | roundtrip | 20,000 | 41 | 0 |
| `hdw-extended-key` | hd-wallet-lab | roundtrip | 20,000 | 113 | 0 |
| `chainlab-rlp` | chainlab | roundtrip | 20,000 | 74 | 0 |
| `chainlab-btc-tx` | chainlab | roundtrip | 20,000 | 216 | 0 |
| `chainlab-script` | chainlab | parser | 20,000 | 83 | 0 |
| `chainlab-abi-decode` | chainlab | parser | 20,000 | 132 | 0 |
| `chainlab-units` | chainlab | parser | 20,000 | 21 | 0 |
| `chainlab-endpoint` | chainlab | parser | 20,000 | 13 | 0 |
| `watchlab-address` | watchlab | parser | 20,000 | 177 | 0 |
| `registry-base58` | registry-lab | roundtrip | 20,000 | 18 | 0 |
| `rpcmesh-jsonrpc-reply` | rpc-mesh | parser | 20,000 | 26 | 0 |
| `rpcmesh-config` | rpc-mesh | parser | 20,000 | 83 | 0 |
| `rpcmesh-endpoint-policy` | rpc-mesh | parser | 20,000 | 45 | 0 |
| `indexer-rlp` | indexer-lab | roundtrip | 20,000 | 76 | 0 |
| `indexer-utxo-tx` | indexer-lab | parser | 20,000 | 99 | 0 |
| `indexer-utxo-block` | indexer-lab | parser | 20,000 | 108 | 0 |
| `indexer-script-address` | indexer-lab | parser | 20,000 | 56 | 0 |
| `indexer-solana-tx` | indexer-lab | parser | 20,000 | 75 | 0 |
| `indexer-token-logs` | indexer-lab | parser | 20,000 | 60 | 0 |
| `indexer-traces` | indexer-lab | parser | 20,000 | 69 | 0 |
| `indexer-node-block` | indexer-lab | parser | 20,000 | 482 | 0 |
| `indexer-config` | indexer-lab | parser | 20,000 | 22 | 0 |
| `indexer-evm-tx` | indexer-lab | parser | 20,000 | 84 | 0 |
| `ecdlp-point-decode` | ecdlp-lab | roundtrip | 20,000 | 49 | 0 |
| `nplab-dimacs` | np-lab | parser | 20,000 | 43 | 0 |
| `nplab-tsplib` | np-lab | parser | 20,000 | 144 | 0 |
| `pcc-parse` | pcc-lab | parser | 20,000 | 173 | 0 |
| `diff-base58check` | hd-wallet-lab + chainlab + watchlab | differential | 20,000 | 67 | 0 |
| `diff-base58` | hd-wallet-lab + chainlab + watchlab + registry-lab | differential | 20,000 | 48 | 0 |
| `diff-segwit` | hd-wallet-lab + chainlab + watchlab | differential | 20,000 | 204 | 0 |
| `diff-rlp` | chainlab + indexer-lab | differential | 20,000 | 117 | 0 |
| `diff-btc-tx` | chainlab + indexer-lab | differential | 20,000 | 207 | 0 |
| `diff-p2wpkh-address` | hd-wallet-lab + chainlab + indexer-lab | differential | 20,000 | 53 | 0 |
<!-- fuzz-table:end -->

`parser`: only the contract may escape. `roundtrip`: also, what decodes must
encode back to the same bytes. `differential`: the labs named must agree on
accept or reject, and on the value.

## Timing: does the secret leak?

<p align="center"><img src="docs/assets/timing.svg" alt="dudect |t| per secret-handling target, and whether the code path depends on the secret" width="100%"></p>

<!-- timing-table:start -->
| target | lab | dudect max \|t\| | verdict | mean time, fixed vs random | code path (ctflow) |
| --- | --- | ---: | --- | --- | --- |
| `ecdlp-double-and-add` | ecdlp-lab | 245.2 | leak | 974.9 vs 1525.1 µs | splits at `ecdlp/scalar_mul.py:163` |
| `ecdlp-montgomery-ladder` | ecdlp-lab | 2.2 | no evidence | 2482.8 vs 2481.9 µs | splits at `ecdlp/scalar_mul.py:192` |
| `ecdlp-wnaf` | ecdlp-lab | 48.0 | leak | 1042.7 vs 1237.1 µs | splits at `ecdlp/scalar_mul.py:211` |
| `chainlab-private-to-public` | chainlab | 93.4 | leak | 4035.2 vs 5975.2 µs | splits at `crypto/secp256k1.py:57` |
| `chainlab-ecdsa-sign` | chainlab | 4.8 | inconclusive | 5281.0 vs 5368.0 µs | splits at `crypto/secp256k1.py:58` |
| `hdw-bip32-hardened-child` | hd-wallet-lab | 3.9 | no evidence | 57.2 vs 57.3 µs | one path |
| `hdw-slip10-ed25519` | hd-wallet-lab | 1.6 | no evidence | 188.4 vs 188.1 µs | one path |
| `hdw-xprv-export` | hd-wallet-lab | 12.6 | leak | 15.6 vs 15.6 µs | one path |
| `hdw-mnemonic-to-entropy` | hd-wallet-lab | 71.2 | leak | 90.4 vs 91.8 µs | one path |
| `hdw-ecdsa-sign` | hd-wallet-lab | 3.2 | no evidence | 62.2 vs 62.3 µs | one path |
<!-- timing-table:end -->

How to read it:

* **dudect** runs the code on one *fixed* secret and on *random* secrets,
  interleaved in random order, times every call, and compares the two classes
  with Welch's t-test, after cropping the slow tail at several percentiles
  ([Reparaz, Balasch and Verbauwhede, 2017](https://eprint.iacr.org/2016/1123)).
  |t| above 10 means the time depends on the secret. Below 4.5 means no
  difference was detected *at this number of measurements*; that is not a
  proof of constant time. Each fixed-class call gets a fresh copy of the
  secret, so a hot cache does not pass for a leak.
* **ctflow** traces every Python line the lab runs, for 24 secrets of the same
  size, and compares the traces. Different lines, or the same lines a different
  number of times, is secret-dependent control flow, at the line shown. It is
  deterministic, so it runs in CI on every push. Like ctgrind, it can find a
  leak but not prove there is none: it does not see inside CPython or C
  extensions.

What the results say, against what each lab says about itself:

* **ecdlp-lab** is an attack lab, and its docs say Python integers leak.
  Double-and-add and wNAF leak the scalar plainly. The Montgomery ladder does
  one doubling and one addition for every bit, and dudect saw no difference in
  its time at this sample size; ctflow still shows it *branching* on each bit
  to choose which register to update. The operations are balanced, the code
  path is not.
* **chainlab** says in SECURITY.md that its pure-Python secp256k1 is not
  constant time and must not sign high-value mainnet transactions. Measured:
  turning a private key into a public key leaks the key through a
  double-and-add loop (|t| far above 10). Signing runs the same loop on the
  RFC 6979 nonce: dudect is inconclusive with these two classes, because a
  fixed key's nonce is as random-looking as any other, but ctflow shows the
  nonce's bits steering the loop, and leaked nonce bits are how ECDSA keys are
  recovered. Keep chainlab keys on devnets, as it says.
* **hd-wallet-lab** does its curve arithmetic in libsecp256k1 and its HMACs in
  C, and lists timing as out of scope. Derivation and signing take one code
  path for every secret, and dudect saw no difference in them. Two small,
  consistent differences did show: reading a mnemonic back (about 1.5 % of a
  90 µs call, most likely from the word lengths, through Python's string
  handling) and writing an xprv (well under 1 % of a 16 µs call, most likely
  from the processor's division instruction in the Base58 loop, whose time
  can depend on its operands). Both are real, both are once-per-session
  operations, and neither is practical to measure from outside the machine.

## Honest limits

* No finding is not no bug. The coverage chart shows how much of each parser a
  campaign reached; the nightly job runs far longer than the committed run, with
  a new seed every night.
* Timing results are from one machine (shown on the figure) and change with the
  machine, the Python version and the load. The nightly job measures again on a
  shared GitHub runner and keeps the results as an artifact; it does not fail
  on them.
* walletlab is TypeScript and not covered yet: fuzzing it needs its npm
  dependencies, and no Python lab parses PSBTs (walletlab builds them with
  bitcoinjs-lib).
* On Python 3.14 the CI cannot install hd-wallet-lab today (building its
  `cffi` dependency from source fails there), so its targets are skipped on
  3.14 and run on 3.10 to 3.13.
* The labs are pinned in `labs.txt`. A lab change that is not pinned here yet
  is not tested here yet.

## CI

* **ci.yml**, on every push: tests on Python 3.10 to 3.14 with 90 % coverage,
  ruff, mypy strict, the figure check, and a short fuzz of every target with a
  new seed per run; any finding not in `known.py` fails it. ctflow runs too.
* **fuzz-long.yml**, nightly: each lab fuzzed for 200,000 runs per target, and
  the dudect measurements, as downloadable results.
* **codeql.yml**: CodeQL on the Python and on the workflows.

## License

MIT. `src/seclab/data/geth-block-and-receipts.json` holds two go-ethereum
answers recorded by [ethereum/execution-apis](https://github.com/ethereum/execution-apis)
(directory `tests/`, commit `074c220c`), released under CC0 1.0.
