"""Draw the README's figures and tables from the campaign results in results/.

Nothing here is typed by hand. ``sec-lab campaign`` writes what a real run
found and measured into ``results/`` (and ``results/before-fixes/`` holds the
run against the lab versions before the fixes it led to). This script turns
those files into:

* ``docs/assets/banner.svg``   the headline numbers of the committed run;
* ``docs/assets/coverage.svg`` edge coverage growing over each campaign;
* ``docs/assets/findings.svg`` distinct findings per target, before and after the fixes;
* ``docs/assets/timing.svg``   dudect |t| per secret-handling target, with the
                               ctflow verdict beside it;

and the tables between the ``<!-- name:start -->`` / ``<!-- name:end -->``
markers in README.md.

    python tools/figures.py           # rewrite the figures and the README tables
    python tools/figures.py --check   # exit 1 if anything committed is stale

``tests/test_figures.py`` runs the check, so results and pictures cannot drift
apart.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from html import escape
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
ASSETS = ROOT / "docs" / "assets"
README = ROOT / "README.md"

BG_0, BG_1 = "#060a14", "#0e1730"
GRID = "#15213b"
INK = "#eef2ff"
INK_2 = "#97a3c2"
INK_3 = "#5d6a8c"
CYAN = "#22d3ee"
VIOLET = "#a78bfa"
GREEN = "#34d399"
RED = "#fb7185"
AMBER = "#fbbf24"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
SANS = "-apple-system, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"

LAB_COLOR = {
    "hd-wallet-lab": "#22d3ee",
    "chainlab": "#a78bfa",
    "watchlab": "#34d399",
    "registry-lab": "#f472b6",
    "rpc-mesh": "#e879f9",
    "indexer-lab": "#fb7185",
    "ecdlp-lab": "#fbbf24",
    "np-lab": "#60a5fa",
    "pcc-lab": "#a3e635",
}
VERDICT_COLOR = {"leak": RED, "inconclusive": AMBER, "no evidence": GREEN}


def load(name: str) -> Any:
    return json.loads((RESULTS / name).read_text())


def lab_color(lab: str) -> str:
    return LAB_COLOR.get(lab.split("+")[0], CYAN) if "+" not in lab else VIOLET


def head(width: int, height: int, title: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">',
        f"<title>{escape(title)}</title>",
        "<defs>",
        f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG_0}"/><stop offset="1" stop-color="{BG_1}"/></linearGradient>',
        f'<linearGradient id="sweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="{CYAN}" stop-opacity="0"/>'
        f'<stop offset=".5" stop-color="{CYAN}" stop-opacity=".35"/><stop offset="1" stop-color="{CYAN}" stop-opacity="0"/></linearGradient>',
        "</defs>",
        "<style>",
        "@keyframes draw{from{stroke-dashoffset:1}to{stroke-dashoffset:0}}",
        "@keyframes sweep{from{transform:translateX(-400px)}to{transform:translateX(1400px)}}",
        "@keyframes pulse{0%,100%{opacity:.35}50%{opacity:1}}",
        "@keyframes grow{from{transform:scaleX(0)}to{transform:scaleX(1)}}",
        ".draw{stroke-dasharray:1;stroke-dashoffset:1;animation:draw 2.4s ease-out forwards}",
        ".sweep{animation:sweep 6s linear infinite}",
        ".pulse{animation:pulse 2.2s ease-in-out infinite}",
        ".grow{transform-box:fill-box;transform-origin:left;animation:grow 1.6s ease-out both}",
        "@media (prefers-reduced-motion:reduce){.draw{stroke-dashoffset:0;animation:none}.sweep{display:none}.pulse,.grow{animation:none;opacity:1}}",
        "</style>",
        f'<rect width="{width}" height="{height}" rx="18" fill="url(#bg)"/>',
    ]


def text(x: float, y: float, body: str, *, size: int = 14, fill: str = INK, anchor: str = "start", weight: str = "400", mono: bool = False) -> str:
    family = MONO if mono else SANS
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" '
        f'font-weight="{weight}" font-family="{family}">{escape(body)}</text>'
    )


# ----------------------------------------------------------------------------- figures
def banner(fuzz: dict[str, Any], before: dict[str, Any], timing: dict[str, Any], flows: dict[str, Any]) -> str:
    campaigns = fuzz["campaigns"]
    labs = sorted({lab for c in campaigns for lab in c["lab"].split("+")})
    runs = sum(c["execs"] for c in campaigns)
    found = sum(len(c["findings"]) for c in before["campaigns"])
    left = sum(len(c["findings"]) for c in campaigns)
    leaks = sum(1 for r in timing["results"] if r["verdict"] == "leak")
    split = sum(1 for f in flows["flows"] if f["verdict"] == "secret-dependent")
    w, h = 1200, 300
    out = head(w, h, "sec-lab: fuzzing, differential testing and timing-leak measurement for the lab repos")
    for i in range(0, w, 40):
        out.append(f'<line x1="{i}" y1="0" x2="{i}" y2="{h}" stroke="{GRID}" stroke-width="1" opacity=".5"/>')
    out.append(f'<rect class="sweep" x="0" y="0" width="300" height="{h}" fill="url(#sweep)" opacity=".5"/>')
    out.append(text(48, 86, "sec-lab", size=54, weight="800"))
    out.append(text(50, 118, "Coverage-guided fuzzing, cross-lab differential testing and timing-leak measurement", size=17, fill=INK_2))
    from seclab import __version__

    out.append(text(1152, 84, f"v{__version__}", size=15, fill=INK_3, anchor="end", mono=True))
    chips = [
        (f"{len(campaigns)} fuzz targets", CYAN),
        (f"{len(labs)} labs", VIOLET),
        (f"{runs:,} runs in the committed campaign", GREEN),
        (f"{found} distinct findings before the fixes, {left} after", RED),
        (f"{leaks} timing leaks measured", AMBER),
        (f"{split} secret-dependent code paths", AMBER),
    ]
    x, y = 48, 168
    for i, (label, color) in enumerate(chips):
        width = 22 + 8.2 * len(label)
        if x + width > w - 48:
            x, y = 48, y + 46
        out.append(f'<rect x="{x}" y="{y}" width="{width:.0f}" height="32" rx="16" fill="#0b1328" stroke="{color}" stroke-opacity=".6"/>')
        out.append(f'<circle class="pulse" style="animation-delay:{i * 0.3:.1f}s" cx="{x + 16}" cy="{y + 16}" r="4.5" fill="{color}"/>')
        out.append(text(x + 28, y + 21, label, size=14, fill=INK))
        x += width + 14
    out.append(text(48, 278, "every number on this page comes from results/, written by sec-lab campaign", size=13, fill=INK_3, mono=True))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def coverage(fuzz: dict[str, Any]) -> str:
    campaigns = fuzz["campaigns"]
    cols, cell_w, cell_h = 6, 186, 92
    rows = math.ceil(len(campaigns) / cols)
    w, h = 48 + cols * cell_w + 12, 96 + rows * cell_h + 24
    out = head(w, h, "Edge coverage over each fuzzing campaign")
    out.append(text(40, 46, "Edge coverage over each campaign", size=22, weight="700"))
    out.append(text(40, 72, f"features found (y) per run (x), {fuzz['runs']:,} runs per target, seed {fuzz['seed']}", size=13, fill=INK_2))
    for i, c in enumerate(campaigns):
        col, row = i % cols, i // cols
        x0, y0 = 40 + col * cell_w, 96 + row * cell_h
        color = lab_color(c["lab"])
        out.append(f'<rect x="{x0}" y="{y0}" width="{cell_w - 12}" height="{cell_h - 12}" rx="10" fill="#0b1328" stroke="{GRID}"/>')
        out.append(text(x0 + 10, y0 + 18, c["target"], size=11, fill=INK, mono=True))
        bad = len(c["findings"])
        tail = f"{c['edges']} edges" + (f" · {bad} finding{'s' if bad != 1 else ''}" if bad else "")
        out.append(text(x0 + cell_w - 22, y0 + 72, tail, size=10, fill=RED if bad else INK_3, anchor="end", mono=True))
        growth = c["growth"]
        top = max(1, max(f for _, f in growth))
        last = max(1, growth[-1][0])
        pts = []
        for e, f in growth:
            px = x0 + 10 + (cell_w - 32) * e / last
            py = y0 + 62 - 36 * f / top
            pts.append(f"{px:.1f},{py:.1f}")
        delay = (i % 12) * 0.08
        out.append(
            f'<polyline class="draw" pathLength="1" style="animation-delay:{delay:.2f}s" points="{" ".join(pts)}" '
            f'fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round"/>'
        )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def findings_figure(fuzz: dict[str, Any], before: dict[str, Any]) -> str:
    after = {c["target"]: len(c["findings"]) for c in fuzz["campaigns"]}
    rows = [(c["target"], c["lab"], len(c["findings"]), after.get(c["target"], 0)) for c in before["campaigns"] if c["findings"]]
    w = 1000
    h = 120 + 34 * max(1, len(rows)) + 40
    out = head(w, h, "Distinct findings per target, before and after the fixes")
    out.append(text(40, 46, "Distinct findings, before and after the fixes", size=22, weight="700"))
    out.append(text(40, 72, f"same harnesses, same seed, {before['runs']:,} runs each; before: {before.get('label', '')[:70]}", size=12, fill=INK_2))
    top = max([b for _, _, b, _ in rows] + [1])
    scale = 520 / top
    for i, (target, _lab, b, a) in enumerate(rows):
        y = 110 + 34 * i
        out.append(text(40, y + 15, target, size=13, fill=INK, mono=True))
        out.append(
            f'<rect class="grow" style="animation-delay:{i * 0.12:.2f}s" x="300" y="{y}" '
            f'width="{max(4, b * scale):.1f}" height="12" rx="6" fill="{RED}" opacity=".85"/>'
        )
        out.append(
            f'<rect class="grow" style="animation-delay:{0.6 + i * 0.12:.2f}s" x="300" y="{y + 14}" '
            f'width="{max(4, a * scale):.1f}" height="8" rx="4" fill="{GREEN}"/>'
        )
        out.append(text(300 + b * scale + 12, y + 11, f"{b} before", size=12, fill=RED, mono=True))
        out.append(text(300 + max(4, a * scale) + 12, y + 23, f"{a} after", size=12, fill=GREEN, mono=True))
    out.append(
        text(
            40,
            h - 22,
            "a finding: an exception outside the parser's contract, a hang, a second spelling accepted, or two labs disagreeing",
            size=12,
            fill=INK_3,
        )
    )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def timing_figure(timing: dict[str, Any], flows: dict[str, Any]) -> str:
    flow = {f["target"]: f for f in flows["flows"]}
    results = timing["results"]
    w = 1180
    h = 150 + 40 * len(results) + 30
    out = head(w, h, "dudect |t| per secret-handling target, and whether the code path depends on the secret")
    out.append(text(40, 46, "Does the time, or the path, depend on the secret?", size=22, weight="700"))
    env = timing["environment"]
    out.append(
        text(
            40,
            72,
            f"dudect max |t| over percentile crops (log scale); measured on {env['implementation']} {env['python']}, {env['machine']}",
            size=12,
            fill=INK_2,
        )
    )
    x0, span = 330, 480
    top = 1000.0

    def px(t: float) -> float:
        return x0 + span * math.log10(1 + min(abs(t), top)) / math.log10(1 + top)

    y_axis = 104
    for mark in (1, 4.5, 10, 100, 1000):
        out.append(f'<line x1="{px(mark):.1f}" y1="{y_axis}" x2="{px(mark):.1f}" y2="{h - 40}" stroke="{GRID}" stroke-width="1"/>')
        out.append(text(px(mark), y_axis - 6, f"{mark:g}", size=11, fill=INK_3, anchor="middle", mono=True))
    out.append(f'<line x1="{px(10):.1f}" y1="{y_axis}" x2="{px(10):.1f}" y2="{h - 40}" stroke="{RED}" stroke-dasharray="4 4" opacity=".7"/>')
    out.append(f'<line x1="{px(4.5):.1f}" y1="{y_axis}" x2="{px(4.5):.1f}" y2="{h - 40}" stroke="{GREEN}" stroke-dasharray="4 4" opacity=".7"/>')
    out.append(text(840, y_axis - 6, "code path over 24 secrets (ctflow)", size=11, fill=INK_3, mono=True))
    for i, r in enumerate(results):
        y = 120 + 40 * i
        t = float(r["max_t"]) if not isinstance(r["max_t"], str) else top
        color = VERDICT_COLOR[r["verdict"]]
        out.append(text(40, y + 13, r["target"], size=13, fill=INK, mono=True))
        out.append(text(40, y + 28, r["lab"], size=11, fill=INK_3))
        out.append(
            f'<rect class="grow" style="animation-delay:{i * 0.1:.2f}s" x="{x0}" y="{y + 2}" '
            f'width="{max(3.0, px(t) - x0):.1f}" height="16" rx="8" fill="{color}" opacity=".85"/>'
        )
        out.append(text(px(t) + 8, y + 15, f"|t| {abs(t):.1f} {r['verdict']}", size=12, fill=color, mono=True))
        f = flow.get(r["target"])
        if f is not None:
            split = f["verdict"] == "secret-dependent"
            label = f"splits at {f['divergence']}" if split else f"one path ({f['lines_per_run'][0]} lines)"
            out.append(f'<circle class="pulse" cx="848" cy="{y + 10}" r="5" fill="{AMBER if split else GREEN}"/>')
            out.append(text(862, y + 15, label, size=12, fill=AMBER if split else GREEN, mono=True))
    out.append(
        text(
            40,
            h - 16,
            "|t| > 10: the timing depends on the secret. |t| < 4.5: no difference detected at this sample size, which is not a proof.",
            size=12,
            fill=INK_3,
        )
    )
    out.append("</svg>")
    return "\n".join(out) + "\n"


# ----------------------------------------------------------------------------- README tables
def fuzz_table(fuzz: dict[str, Any]) -> str:
    lines = ["| target | lab | kind | runs | edges | findings |", "| --- | --- | --- | ---: | ---: | ---: |"]
    from seclab.targets import by_name

    for c in fuzz["campaigns"]:
        kind = by_name(c["target"]).kind
        lines.append(f"| `{c['target']}` | {c['lab'].replace('+', ' + ')} | {kind} | {c['execs']:,} | {c['edges']} | {len(c['findings'])} |")
    return "\n".join(lines)


def before_table(before: dict[str, Any]) -> str:
    lines = ["| target | what | where (minimized input) |", "| --- | --- | --- |"]
    for c in before["campaigns"]:
        for f in c["findings"]:
            what = f"{f['kind']}: {f['message'][:90]}" if f["kind"] != "Mismatch" else f["message"][:110]
            where = f"`{f['location']}`" if f["kind"] != "Mismatch" else "the harness's check"
            data = f["input_b64"] if f["input_len"] <= 24 else f["input_b64"][:32] + "…"
            lines.append(f"| `{c['target']}` | {what.replace('|', '/')} | {where}, input `{data}` ({f['input_len']} bytes) |")
    return "\n".join(lines)


def timing_table(timing: dict[str, Any], flows: dict[str, Any]) -> str:
    flow = {f["target"]: f for f in flows["flows"]}
    lines = [
        "| target | lab | dudect max \\|t\\| | verdict | mean time, fixed vs random | code path (ctflow) |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for r in timing["results"]:
        f = flow.get(r["target"])
        path = "—" if f is None else (f"splits at `{f['divergence']}`" if f["verdict"] == "secret-dependent" else "one path")
        mean = f"{r['mean_ns'][0] / 1000:.1f} vs {r['mean_ns'][1] / 1000:.1f} µs"
        lines.append(f"| `{r['target']}` | {r['lab']} | {abs(float(r['max_t'])):.1f} | {r['verdict']} | {mean} | {path} |")
    return "\n".join(lines)


def replace_block(readme: str, name: str, body: str) -> str:
    pattern = re.compile(rf"(<!-- {name}:start -->\n)(.*?)(<!-- {name}:end -->)", re.S)
    if not pattern.search(readme):
        raise SystemExit(f"README.md has no {name} markers")
    return pattern.sub(lambda m: m.group(1) + body + "\n" + m.group(3), readme)


def build() -> dict[Path, str]:
    fuzz = load("fuzz.json")
    before = load("before-fixes/fuzz.json")
    timing = load("timing.json")
    flows = load("ctflow.json")
    readme = README.read_text()
    readme = replace_block(readme, "fuzz-table", fuzz_table(fuzz))
    readme = replace_block(readme, "before-table", before_table(before))
    readme = replace_block(readme, "timing-table", timing_table(timing, flows))
    return {
        ASSETS / "banner.svg": banner(fuzz, before, timing, flows),
        ASSETS / "coverage.svg": coverage(fuzz),
        ASSETS / "findings.svg": findings_figure(fuzz, before),
        ASSETS / "timing.svg": timing_figure(timing, flows),
        README: readme,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    sys.path.insert(0, str(ROOT / "src"))
    files = build()
    stale = [p for p, body in files.items() if not p.exists() or p.read_text() != body]
    if args.check:
        if stale:
            print("stale: " + ", ".join(str(p.relative_to(ROOT)) for p in stale) + " (run python tools/figures.py)")
            return 1
        print("figures and README tables match results/")
        return 0
    ASSETS.mkdir(parents=True, exist_ok=True)
    for path, body in files.items():
        path.write_text(body)
    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
