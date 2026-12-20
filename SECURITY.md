# Security

## Reporting

Please use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability). That button is the only reporting channel: there is no
security email address. Do not open a
public issue for a vulnerability. The
[shared security policy](https://github.com/simomistralii/.github/blob/main/SECURITY.md) says what happens next.

A vulnerability *found with* sec-lab in one of the other labs belongs to that
lab: report it there, privately, the same way.

## What sec-lab promises

* It runs only the labs' own code, in process, with inputs it generates. It
  opens no network connection, and no harness writes outside a temporary
  directory.
* A finding it reports is reproducible: `sec-lab repro <target> <base64>`
  replays the minimized input.
* A fuzzing run with a given seed and number of runs is the same run every
  time on the same code.

## What it does not promise

* That a parser with no finding has no bug. Fuzzing finds what it reaches;
  the coverage figure shows how far that was.
* That a "no evidence" timing result means constant time. dudect detects a
  difference or fails to at the sample size used; it never proves absence.
  Python's big integers, `pow`, hashing and dictionaries all take time that
  depends on their values, and none of the labs claims constant time.
* That the control-flow check (ctflow) sees C code. It sees the Python lines
  of the lab; C extensions (coincurve, cryptography) are measured only by
  dudect.
