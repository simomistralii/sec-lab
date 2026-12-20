"""Edge coverage of Python code, restricted to the code under test.

A fuzzer is only as good as its feedback. This module watches which lines run,
in which order, inside the files that belong to the lab being fuzzed, and turns
that into a set of *features*: an edge (the line before, the line now, in which
function) together with a bucket of how many times it ran, the way AFL counts
hits. A new feature means the input reached behaviour the corpus had not, so
the input is kept.

On Python 3.12 and later it uses :mod:`sys.monitoring` (PEP 669): events from
files outside the scope are switched off at their source, so the cost falls on
the code under test only. On 3.10 and 3.11 it falls back to :func:`sys.settrace`,
which is slower and gives the same features.

The same recorder also gives the exact sequence of lines, which
:mod:`seclab.timing.ctflow` compares between secrets.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import CodeType, FrameType
from typing import Any

__all__ = ["Recorder", "bucket", "constants_in", "scope_for_modules", "short_path"]

_HAS_MONITORING = sys.version_info >= (3, 12)
_LOCK = threading.Lock()


def bucket(count: int) -> int:
    """AFL's hit-count buckets: 1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+."""
    if count <= 3:
        return count
    if count < 8:
        return 4
    if count < 16:
        return 5
    if count < 32:
        return 6
    if count < 128:
        return 7
    return 8


def short_path(filename: str) -> str:
    """``.../src/indexerlab/evm.py`` -> ``indexerlab/evm.py``: package and file."""
    parts = Path(filename).parts
    return "/".join(parts[-2:]) if len(parts) >= 2 else filename


def scope_for_modules(names: Iterable[str]) -> tuple[str, ...]:
    """The source directories (or single files) of the named, importable modules."""
    roots: list[str] = []
    for name in names:
        module = sys.modules.get(name) or __import__(name, fromlist=["_"])
        file = getattr(module, "__file__", None)
        if not file:
            continue
        path = Path(file).resolve()
        roots.append(str(path.parent if path.name == "__init__.py" else path))
    return tuple(sorted(set(roots)))


def constants_in(module_names: Iterable[str], *, limit: int = 256) -> list[bytes]:
    """The short string and bytes constants in the modules' code: an automatic dictionary.

    A parser compares its input against magic values (a prefix, a keyword, a
    version byte). Random mutation finds a four-byte magic value about once in
    four billion tries; putting the parser's own constants in the dictionary
    makes it one pick in a few hundred. AFL calls this an auto-dictionary.
    """
    found: dict[bytes, None] = {}

    def walk(code: CodeType) -> None:
        for const in code.co_consts:
            if isinstance(const, CodeType):
                walk(const)
            elif isinstance(const, str) and 0 < len(const) <= 32 and "\n" not in const:
                found.setdefault(const.encode("utf-8", "replace"), None)
            elif isinstance(const, bytes) and 0 < len(const) <= 32:
                found.setdefault(const, None)

    import importlib
    import inspect

    for name in module_names:
        try:
            module = importlib.import_module(name)
            source = inspect.getsource(module)
        except (ImportError, OSError, TypeError):
            continue
        walk(compile(source, getattr(module, "__file__", name) or name, "exec"))
    return list(found)[:limit]


class Recorder:
    """Records edges, or the full line trace, of code whose file is in ``scope``.

    ``scope`` is a tuple of directory or file paths. ``trace=True`` also keeps
    the ordered list of ``(file, line)`` events, for control-flow comparison.
    One recorder runs at a time per process.
    """

    def __init__(self, scope: tuple[str, ...], *, trace: bool = False) -> None:
        if not scope:
            raise ValueError("an empty coverage scope would watch nothing")
        self.scope = scope
        self.trace = trace
        self.hits: dict[tuple[int, int, int], int] = {}
        self.lines: list[tuple[str, int]] = []
        self._prev = 0
        self._in_scope: dict[str, bool] = {}
        self._codes: dict[int, CodeType] = {}
        self._tool: int | None = None
        self._labels: dict[int, tuple[str, int]] = {}
        self._saved_trace: Any = None

    # -- scope ---------------------------------------------------------------
    def _wanted(self, filename: str) -> bool:
        known = self._in_scope.get(filename)
        if known is None:
            try:
                resolved = str(Path(filename).resolve())
            except (OSError, ValueError):
                resolved = filename
            known = any(resolved == root or resolved.startswith(root + "/") for root in self.scope)
            self._in_scope[filename] = known
        return known

    # -- recording -------------------------------------------------------------
    def _line(self, code: CodeType, line: int) -> None:
        key = id(code)
        self._codes[key] = code
        edge = (key, self._prev, line)
        self.hits[edge] = self.hits.get(edge, 0) + 1
        self._prev = line
        if self.trace:
            self.lines.append((code.co_filename, line))

    def features(self) -> frozenset[tuple[tuple[str, int, int, int], int]]:
        """Each edge (function, line before, line) with its hit-count bucket."""
        labels = self._labels
        out = set()
        for (key, prev, line), count in self.hits.items():
            label = labels.get(key)
            if label is None:
                code = self._codes[key]
                label = labels[key] = (f"{code.co_filename}:{code.co_name}", code.co_firstlineno)
            out.add(((label[0], label[1], prev, line), bucket(count)))
        return frozenset(out)

    def edges(self) -> frozenset[tuple[str, int, int, int]]:
        return frozenset(feature for feature, _ in self.features())

    def reset(self) -> None:
        self.hits.clear()
        self.lines.clear()
        self._prev = 0

    @contextmanager
    def recording(self) -> Iterator[Recorder]:
        """Record while the block runs. Data from earlier blocks is cleared first."""
        self.reset()
        with _LOCK:
            if _HAS_MONITORING:
                self._start_monitoring()
            else:
                self._start_settrace()
            try:
                yield self
            finally:
                if _HAS_MONITORING:
                    self._stop_monitoring()
                else:
                    sys.settrace(self._saved_trace)

    # -- sys.monitoring (3.12+) ------------------------------------------------
    def _start_monitoring(self) -> None:
        mon: Any = sys.monitoring  # type: ignore[attr-defined,unused-ignore]
        for tool in (3, 4, 1, 2, 5):
            if mon.get_tool(tool) is None:
                mon.use_tool_id(tool, "seclab")
                self._tool = tool
                break
        else:  # pragma: no cover - every slot taken by other tools
            raise RuntimeError("no free sys.monitoring tool id")
        disable = mon.DISABLE
        wanted = self._wanted
        record = self._line

        def on_line(code: CodeType, line: int) -> Any:
            if not wanted(code.co_filename):
                return disable
            record(code, line)
            return None

        mon.register_callback(self._tool, mon.events.LINE, on_line)
        mon.set_events(self._tool, mon.events.LINE)
        mon.restart_events()

    def _stop_monitoring(self) -> None:
        mon: Any = sys.monitoring  # type: ignore[attr-defined,unused-ignore]
        if self._tool is None:
            return
        mon.set_events(self._tool, 0)
        mon.register_callback(self._tool, mon.events.LINE, None)
        mon.free_tool_id(self._tool)
        self._tool = None

    # -- sys.settrace (3.10, 3.11) ----------------------------------------------
    def _start_settrace(self) -> None:
        wanted = self._wanted
        record = self._line

        def local(frame: FrameType, event: str, arg: Any) -> Any:
            if event == "line":
                record(frame.f_code, frame.f_lineno)
            return local

        def global_(frame: FrameType, event: str, arg: Any) -> Any:
            if event == "call" and wanted(frame.f_code.co_filename):
                return local
            return None

        # Only one sys.settrace tracer runs at a time: another one (a debugger,
        # or coverage.py's tracer on 3.10 and 3.11) pauses while recording and
        # is put back after.
        self._saved_trace = sys.gettrace()
        sys.settrace(global_)
