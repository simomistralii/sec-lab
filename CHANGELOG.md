# Changelog

## 0.1.0 (2026-12-20)

First release.

* A coverage-guided fuzzer in pure Python: edge and hit-count features from
  `sys.monitoring` (3.12+) or `sys.settrace` (3.10, 3.11), libFuzzer-style
  mutations, an automatic dictionary from the target's own constants, per-input
  time limits, minimization and deduplication of findings, replayable seeds.
* 36 targets over 9 labs: parsers (Base58Check, bech32/bech32m, BIP-32 paths,
  BIP-39, xpub/xprv, RLP, Bitcoin transactions, scripts and blocks, Solana
  transactions, Solidity ABI, JSON-RPC replies, configs, token logs, traces,
  SEC1 points, DIMACS, TSPLIB, the PCC language), round trips, and 6
  differential targets that hold labs implementing the same format to each
  other.
* A geth block and its receipts (recorded by ethereum/execution-apis, CC0),
  edited the way a broken node would, run through indexer-lab's own checks in
  its own order.
* dudect (Welch's t-test over percentile crops) and ctflow (line-trace
  comparison between secrets) for 10 pieces of secret-handling code.
* Findings fixed in the labs: indexer-lab#6 (malformed node replies stopped the
  sync; non-canonical RLP and CompactSize accepted), chainlab#9 (non-canonical
  CompactSize accepted), and chainlab#10 and indexer-lab#8 (a segwit flag with
  every witness empty accepted).
