"""Command line: ``sec-lab list | fuzz | repro | ctflow | timing | campaign``."""

from __future__ import annotations

import argparse
import base64
import json
import platform
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .engine import Campaign, Fuzzer, replay
from .known import KNOWN, is_known
from .target import Target, TargetUnavailable
from .targets import ALL, by_name
from .timing.ctflow import Flow, trace_flow
from .timing.dudect import Result, measure
from .timing.targets import TIMING, TimingTarget, timing_by_name

__all__ = ["main"]


def _pick(names: Sequence[str], lab: str | None) -> list[Target]:
    if names:
        return [by_name(n) for n in names]
    chosen = list(ALL)
    if lab:
        chosen = [t for t in chosen if lab in t.lab.split("+")]
    return chosen


def _corpus(directory: Path | None, target: Target) -> list[bytes]:
    if directory is None:
        return []
    folder = directory / target.name
    if not folder.is_dir():
        return []
    return [p.read_bytes() for p in sorted(folder.iterdir()) if p.is_file()]


def _save_corpus(directory: Path, target: Target, fuzzer: Fuzzer) -> None:
    import hashlib

    folder = directory / target.name
    folder.mkdir(parents=True, exist_ok=True)
    for data in fuzzer.corpus:
        (folder / hashlib.sha1(data).hexdigest()[:16]).write_bytes(data)


def fuzz_many(
    targets: Sequence[Target],
    *,
    runs: int,
    seconds: float | None,
    seed: int,
    timeout: float,
    corpus: Path | None = None,
    save_corpus: bool = False,
    out: Any = None,
) -> list[Campaign]:
    out = out or sys.stdout
    campaigns = []
    for target in targets:
        if not target.available():
            print(f"skip  {target.name:28s} {target.lab} is not installed", file=out)
            continue
        fuzzer = Fuzzer(target, seed=seed, timeout=timeout, extra_corpus=_corpus(corpus, target))
        campaign = fuzzer.run(runs=runs, seconds=seconds)
        campaigns.append(campaign)
        if save_corpus and corpus is not None:
            _save_corpus(corpus, target, fuzzer)
        new = [f for f in campaign.findings if not is_known(f)]
        mark = "FAIL" if new else "ok  "
        print(
            f"{mark}  {target.name:28s} {campaign.execs:>8} runs  {campaign.edges:>5} edges  "
            f"{len(campaign.findings)} finding(s), {len(new)} new  {campaign.seconds:6.1f}s",
            file=out,
        )
        for finding in campaign.findings:
            tag = "known" if is_known(finding) else "NEW  "
            if finding.kind == "Mismatch":
                print(f"      {tag} Mismatch: {finding.message[:140]}", file=out)
            else:
                print(f"      {tag} {finding.kind} at {finding.location}: {finding.message[:110]}", file=out)
            print(f"            input (base64): {finding.input_b64[:120]}", file=out)
    return campaigns


def run_ctflow(targets: Sequence[TimingTarget], *, secrets: int, out: Any = None) -> list[Flow]:
    out = out or sys.stdout
    flows = []
    for t in targets:
        if not t.available():
            print(f"skip  {t.name:28s} {t.lab} is not installed", file=out)
            continue
        call, fixed, rnd = t.prepare()
        flow = trace_flow(t.name, t.lab, call, fixed, rnd, modules=t.modules, secrets=secrets, note=t.note)
        flows.append(flow)
        where = f" first split at {flow.divergence}" if flow.divergence else ""
        print(f"{flow.verdict:17s} {t.name:28s} {flow.distinct_paths:>3} path(s) over {flow.secrets} secrets{where}", file=out)
    return flows


def run_timing(targets: Sequence[TimingTarget], *, scale: float, seed: int, out: Any = None) -> list[Result]:
    out = out or sys.stdout
    results = []
    for t in targets:
        if not t.available():
            print(f"skip  {t.name:28s} {t.lab} is not installed", file=out)
            continue
        call, fixed, rnd = t.prepare()
        n = max(100, int(t.measurements * scale))
        result = measure(t.name, t.lab, call, fixed, rnd, measurements=n, batch=t.batch, seed=seed, note=t.note)
        results.append(result)
        print(
            f"{result.verdict:12s} {t.name:28s} |t| = {abs(result.max_t):7.1f} ({result.crop}), "
            f"{n} measurements, {result.mean_ns[0] / 1e3:.1f} vs {result.mean_ns[1] / 1e3:.1f} us",
            file=out,
        )
    return results


def _environment() -> dict[str, Any]:
    return {
        "sec_lab": __version__,
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "machine": platform.machine(),
        "system": platform.system(),
    }


def _labs() -> dict[str, str]:
    from importlib import metadata

    out = {}
    for dist in ("hd-wallet-lab", "chainlab", "watchlab", "registry-lab", "rpc-mesh", "indexer-lab", "ecdlp-lab", "np-hard-lab", "pcc-lab"):
        try:
            out[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            continue
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sec-lab", description=__doc__)
    parser.add_argument("--version", action="version", version=f"sec-lab {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="every fuzz and timing target, and whether its lab is installed")

    fz = sub.add_parser("fuzz", help="coverage-guided fuzzing of one, some or all targets")
    fz.add_argument("names", nargs="*")
    fz.add_argument("--lab", help="only this lab's targets")
    fz.add_argument("--runs", type=int, default=20_000)
    fz.add_argument("--seconds", type=float, default=None, help="stop each target after this long")
    fz.add_argument("--seed", type=int, default=0)
    fz.add_argument("--timeout", type=float, default=2.0, help="per-input limit; past it is a finding")
    fz.add_argument("--corpus", type=Path, help="extra inputs per target (DIR/<target>/*)")
    fz.add_argument("--save-corpus", action="store_true", help="write the grown corpus back to --corpus")
    fz.add_argument("--json", type=Path, help="write the campaigns as JSON here")

    rp = sub.add_parser("repro", help="run one input against one target")
    rp.add_argument("target")
    rp.add_argument("input", help="base64 of the input, or @path to a file")

    cf = sub.add_parser("ctflow", help="does the code path depend on the secret? (deterministic)")
    cf.add_argument("names", nargs="*")
    cf.add_argument("--secrets", type=int, default=24)

    tm = sub.add_parser("timing", help="dudect: does the running time depend on the secret? (statistical)")
    tm.add_argument("names", nargs="*")
    tm.add_argument("--scale", type=float, default=1.0, help="multiply each target's measurement count")
    tm.add_argument("--seed", type=int, default=0)

    cp = sub.add_parser("campaign", help="fuzz, ctflow and timing for everything; write results JSON")
    cp.add_argument("--out", type=Path, default=Path("results"))
    cp.add_argument("--runs", type=int, default=20_000)
    cp.add_argument("--seed", type=int, default=0)
    cp.add_argument("--timing-scale", type=float, default=1.0)
    cp.add_argument("--no-timing", action="store_true")
    cp.add_argument("--no-fuzz", action="store_true")
    cp.add_argument("--label", default="", help="a note stored with the results, e.g. which lab versions")

    args = parser.parse_args(argv)

    if args.command == "list":
        for target in ALL:
            state = "ready" if target.available() else "lab not installed"
            print(f"fuzz    {target.name:28s} {target.kind:12s} {target.lab:42s} {state}")
        for t in TIMING:
            state = "ready" if t.available() else "lab not installed"
            print(f"timing  {t.name:28s} {'secret':12s} {t.lab:42s} {state}")
        print(f"\n{len(ALL)} fuzz targets, {len(TIMING)} timing targets, {len(KNOWN)} known finding(s) on record")
        return 0

    if args.command == "fuzz":
        try:
            targets = _pick(args.names, args.lab)
        except KeyError as exc:
            print(f"sec-lab: no fuzz target {exc}", file=sys.stderr)
            return 2
        campaigns = fuzz_many(
            targets,
            runs=args.runs,
            seconds=args.seconds,
            seed=args.seed,
            timeout=args.timeout,
            corpus=args.corpus,
            save_corpus=args.save_corpus,
        )
        if args.json:
            args.json.write_text(json.dumps([c.to_json() for c in campaigns], indent=1) + "\n")
        new = [f for c in campaigns for f in c.findings if not is_known(f)]
        if new:
            print(f"\n{len(new)} new finding(s). Reproduce one with: sec-lab repro <target> <base64>", file=sys.stderr)
        return 1 if new else 0

    if args.command == "repro":
        try:
            target = by_name(args.target)
        except KeyError:
            print(f"sec-lab: no fuzz target {args.target!r}", file=sys.stderr)
            return 2
        data = Path(args.input[1:]).read_bytes() if args.input.startswith("@") else base64.b64decode(args.input)
        try:
            signature = replay(target, data)
        except TargetUnavailable as exc:
            print(f"sec-lab: {exc}", file=sys.stderr)
            return 2
        if signature is None:
            print(f"passes: {target.name} handled the input within its contract")
            return 0
        print(f"fails: {signature[0]} at {signature[1]}")
        return 1

    if args.command == "ctflow":
        chosen = [timing_by_name(n) for n in args.names] if args.names else list(TIMING)
        run_ctflow(chosen, secrets=args.secrets)
        return 0

    if args.command == "timing":
        chosen = [timing_by_name(n) for n in args.names] if args.names else list(TIMING)
        run_timing(chosen, scale=args.scale, seed=args.seed)
        return 0

    if args.command == "campaign":
        args.out.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        if not args.no_fuzz:
            campaigns = fuzz_many(list(ALL), runs=args.runs, seconds=None, seed=args.seed, timeout=2.0)
            fuzz = {"environment": _environment(), "labs": _labs(), "label": args.label, "runs": args.runs, "seed": args.seed}
            fuzz["campaigns"] = [c.to_json() for c in campaigns]
            (args.out / "fuzz.json").write_text(json.dumps(fuzz, indent=1) + "\n")
        flows = run_ctflow(list(TIMING), secrets=24)
        (args.out / "ctflow.json").write_text(
            json.dumps({"environment": _environment(), "labs": _labs(), "flows": [f.to_json() for f in flows]}, indent=1) + "\n"
        )
        if not args.no_timing:
            results = run_timing(list(TIMING), scale=args.timing_scale, seed=args.seed)
            (args.out / "timing.json").write_text(
                json.dumps(
                    {"environment": _environment(), "labs": _labs(), "scale": args.timing_scale, "results": [r.to_json() for r in results]},
                    indent=1,
                )
                + "\n"
            )
        print(f"\nwrote {args.out}/ in {time.monotonic() - started:.0f}s")
        return 0

    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
