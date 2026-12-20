from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from seclab.target import Target


def toy_target(name: str = "toy", run: str = "parse", **kw: object) -> Target:
    def build():  # type: ignore[no-untyped-def]
        import toy

        return getattr(toy, run)

    def expected():  # type: ignore[no-untyped-def]
        import toy

        return (toy.ToyError,)

    defaults: dict[str, object] = {"seeds": (b"AAAA",), "max_len": 64}
    defaults.update(kw)
    return Target(name, "toy-lab", "parser", "toy", build, expected, ("toy",), requires=("toy",), **defaults)  # type: ignore[arg-type]


@pytest.fixture
def toy() -> Target:
    return toy_target()
