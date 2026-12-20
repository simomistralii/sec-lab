"""Every harness against the labs pinned in labs.txt."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from seclab.engine import Fuzzer, replay
from seclab.known import KNOWN
from seclab.targets import ALL, by_name, for_lab
from seclab.timing.targets import TIMING

ROOT = Path(__file__).resolve().parents[1]
BEFORE = json.loads((ROOT / "results" / "before-fixes" / "fuzz.json").read_text())


def test_names_are_unique() -> None:
    names = [t.name for t in ALL]
    assert len(names) == len(set(names))
    assert len({t.name for t in TIMING}) == len(TIMING)


def test_every_lab_has_targets() -> None:
    for lab in ("hd-wallet-lab", "chainlab", "watchlab", "registry-lab", "rpc-mesh", "indexer-lab", "ecdlp-lab", "np-lab", "pcc-lab"):
        assert for_lab(lab), lab
    with pytest.raises(KeyError):
        by_name("no-such-target")


@pytest.mark.parametrize("target", ALL, ids=lambda t: t.name)
def test_every_seed_keeps_the_contract(target) -> None:  # type: ignore[no-untyped-def]
    if not target.available():
        pytest.skip(f"{target.lab} is not installed")
    fuzzer = Fuzzer(target, seed=0)
    for seed in target.seeds:
        _, failure = fuzzer.execute(seed)
        assert failure is None, f"{target.name}: seed {seed!r} fails with {failure!r}"


@pytest.mark.parametrize(
    "finding",
    [f for c in BEFORE["campaigns"] for f in c["findings"]],
    ids=lambda f: f"{f['target']}:{f['kind']}:{f['location']}",
)
def test_what_was_found_before_the_fixes_stays_fixed(finding: dict) -> None:  # type: ignore[type-arg]
    target = by_name(finding["target"])
    if not target.available():
        pytest.skip(f"{target.lab} is not installed")
    assert replay(target, base64.b64decode(finding["input_b64"])) is None


def test_known_findings_name_real_targets() -> None:
    for known in KNOWN:
        by_name(known.target)
        assert known.reason
