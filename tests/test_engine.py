from __future__ import annotations

import base64

from conftest import toy_target

from seclab.coverage import Recorder, bucket, scope_for_modules
from seclab.engine import Fuzzer, replay, signature_of
from seclab.mutate import Mutator
from seclab.target import Target


def test_bucket_follows_afl() -> None:
    assert [bucket(n) for n in (1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 127, 128, 10_000)] == [1, 2, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8]


def test_coverage_sees_the_branch_taken() -> None:
    import toy

    rec = Recorder(scope_for_modules(["toy"]))
    with rec.recording():
        toy.parse(b"AAAAAA")
    plain = rec.features()
    with rec.recording():
        toy.parse(b"FAAA")
    deeper = rec.features()
    assert plain and deeper and plain != deeper


def test_coverage_ignores_code_outside_the_scope() -> None:
    import json

    rec = Recorder(scope_for_modules(["toy"]))
    with rec.recording():
        json.dumps({"a": [1, 2, 3]})
    assert rec.features() == frozenset()


def test_mutator_is_replayable_and_bounded() -> None:
    import random

    a = Mutator(random.Random(7), dictionary=(b"FUZZ",), max_len=16)
    b = Mutator(random.Random(7), dictionary=(b"FUZZ",), max_len=16)
    xs = [a(b"hello world", [b"seed"]) for _ in range(200)]
    ys = [b(b"hello world", [b"seed"]) for _ in range(200)]
    assert xs == ys
    assert all(len(x) <= 16 for x in xs)
    assert len(set(xs)) > 100


def test_fuzzer_finds_the_planted_bugs_by_coverage(toy: Target) -> None:
    campaign = Fuzzer(toy, seed=1).run(runs=40_000)
    kinds = {f.kind for f in campaign.findings}
    assert "IndexError" in kinds and "ZeroDivisionError" in kinds
    index = next(f for f in campaign.findings if f.kind == "IndexError")
    assert index.data == b"FUZZ"  # minimized to exactly the four bytes that matter
    assert index.location.startswith("tests/toy.py:") or index.location.startswith("toy.py")


def test_same_seed_same_campaign(toy: Target) -> None:
    one = Fuzzer(toy, seed=3).run(runs=3000).to_json()
    two = Fuzzer(toy, seed=3).run(runs=3000).to_json()
    assert one == two


def test_dictionary_words_get_there_faster() -> None:
    plain = Fuzzer(toy_target(), seed=5).run(runs=4000)
    helped = Fuzzer(toy_target(dictionary=(b"FUZZ",)), seed=5).run(runs=4000)
    assert any(f.kind == "IndexError" for f in helped.findings)
    assert len(helped.findings) >= len([f for f in plain.findings if f.kind == "IndexError"])


def test_a_hang_is_a_timeout_finding() -> None:
    target = toy_target("toy-loop", run="loop", seeds=(b"\xde\xad",))
    campaign = Fuzzer(target, seed=0, timeout=0.2).run(runs=1)
    assert [f.kind for f in campaign.findings] == ["Timeout"]


def test_replay_and_signature(toy: Target) -> None:
    assert replay(toy, b"AAAAA") is None
    assert replay(toy, b"FUZZ") is not None
    try:
        [][0]
    except IndexError as exc:
        assert signature_of(exc, ())[0] == "IndexError"


def test_findings_round_trip_as_json(toy: Target) -> None:
    campaign = Fuzzer(toy, seed=1, extra_corpus=[b"FUZZ"]).run(runs=10)
    data = campaign.to_json()
    finding = data["findings"][0]
    assert base64.b64decode(finding["input_b64"]) == b"FUZZ"
    assert "seconds" not in data  # timings would make committed results churn


def test_settrace_fallback_gives_the_same_features(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """3.10 and 3.11 have no sys.monitoring; the settrace path must see the same edges."""
    import toy

    from seclab import coverage

    scope = scope_for_modules(["toy"])
    native = Recorder(scope)
    with native.recording():
        toy.parse(b"FUZA")
    monkeypatch.setattr(coverage, "_HAS_MONITORING", False)
    traced = Recorder(scope, trace=True)
    with traced.recording():
        toy.parse(b"FUZA")
    assert {f for f, _ in traced.features()} == {f for f, _ in native.features()}
    assert traced.lines and all(name.endswith("toy.py") for name, _ in traced.lines)


def test_constants_become_dictionary_words() -> None:
    from seclab.coverage import constants_in

    words = constants_in(["toy", "no.such.module"])
    assert b"F" in words and b"short" in words
