# Contributing

Thank you for helping.

1. `pip install -e ".[dev]"` and `pip install -r labs.txt` (the labs, pinned).
2. A new fuzz target goes in `src/seclab/targets/`: a function of bytes, the
   exceptions that are its contract, a few real seeds and the modules whose
   lines count as coverage. Run it with `sec-lab fuzz <name> --runs 50000`.
3. A new timing target goes in `src/seclab/timing/targets.py`: the call, a
   fresh copy of the fixed secret each time, and a source of random secrets of
   the same type and size.
4. `python -m pytest`, `ruff check src tests tools`, `ruff format src tests tools`, `mypy`.
5. If you re-run the campaign (`sec-lab campaign`), run `python tools/figures.py`
   and commit `results/`, the figures and the README together; CI checks they match.

Ground rules:

* No runtime dependencies: the standard library only. The labs are what is
  tested, not what sec-lab needs.
* A finding in a lab is fixed in that lab, with the minimized input as a
  regression test. `known.py` is for findings that are understood and, for a
  stated reason, not fixed.
* Write results the way they were measured. A timing result says what it
  detected at what sample size, on which machine, never "constant time".
