from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from seclab.cli import main


def test_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "hdw-base58check" in out and "fuzz targets" in out


def test_fuzz_writes_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "f.json"
    assert main(["fuzz", "pcc-parse", "--runs", "300", "--json", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data[0]["target"] == "pcc-parse" and data[0]["execs"] == 300


def test_fuzz_by_lab_with_a_saved_corpus(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    assert main(["fuzz", "--lab", "registry-lab", "--runs", "200", "--corpus", str(corpus), "--save-corpus"]) == 0
    assert any((corpus / "registry-base58").iterdir())
    assert main(["fuzz", "registry-base58", "--runs", "100", "--corpus", str(corpus)]) == 0


def test_unknown_target(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["fuzz", "nope"]) == 2
    assert main(["repro", "nope", "AA=="]) == 2


def test_repro_from_base64_and_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    g = bytes.fromhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    assert main(["repro", "ecdlp-point-decode", base64.b64encode(b"\x00" + g).decode()]) == 0
    path = tmp_path / "input"
    path.write_bytes(b"\x00" + g)
    assert main(["repro", "ecdlp-point-decode", f"@{path}"]) == 0
    assert "passes" in capsys.readouterr().out


def test_ctflow_and_timing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ctflow", "ecdlp-montgomery-ladder", "--secrets", "4"]) == 0
    assert "secret-dependent" in capsys.readouterr().out
    assert main(["timing", "ecdlp-montgomery-ladder", "--scale", "0.04"]) == 0
    assert "|t|" in capsys.readouterr().out


def test_campaign(tmp_path: Path) -> None:
    assert main(["campaign", "--out", str(tmp_path), "--runs", "40", "--no-timing", "--label", "test"]) == 0
    fuzz = json.loads((tmp_path / "fuzz.json").read_text())
    assert fuzz["label"] == "test" and len(fuzz["campaigns"]) >= 20
    flows = json.loads((tmp_path / "ctflow.json").read_text())["flows"]
    assert {f["verdict"] for f in flows} <= {"same path", "secret-dependent"}
    assert not (tmp_path / "timing.json").exists()
