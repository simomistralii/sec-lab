from __future__ import annotations

import json
import random

from seclab.provider import Provider, edit_json, json_value


def test_json_text_is_read_as_json() -> None:
    assert json_value(b'{"a": [1, 2]}') == {"a": [1, 2]}


def test_other_bytes_still_build_a_json_value() -> None:
    for data in (b"", b"\x00", b"\xff" * 40, bytes(range(256))):
        json.dumps(json_value(data))  # always serializable


def test_provider_runs_out_gracefully() -> None:
    p = Provider(b"\x01")
    assert p.byte() == 1 and p.byte() == 0 and p.number(4) == 0 and p.take(3) == b""


def test_edit_json_changes_a_copy_only() -> None:
    template = {"block": {"number": "0x1", "transactions": [{"hash": "0x00"}]}}
    before = json.dumps(template)
    rng = random.Random(0)
    seen = {json.dumps(edit_json(template, rng.randbytes(12))) for _ in range(64)}
    assert json.dumps(template) == before
    assert len(seen) > 10
