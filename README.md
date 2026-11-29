# rust-rewrite-referee

The referee for [`rust-rewrite-speedup-study`](https://github.com/danielpuri1901/rust-rewrite-speedup-study).

It installs a candidate version of a library without the original, runs the upstream tests unmodified, compares the candidate with the original on generated inputs with fresh seeds, and writes a verdict.
It also holds the timing workloads and the benchmark job.

Status: `referee-v8` is the latest tag.
It holds verified oracles for the pilot `mdurl` and the five main libraries `h11`, `docstring-parser`, `sortedcontainers`, `hyperframe` and `jmespath`.
The study judged its arms with `referee-v7`; `referee-v8` changes only the benchmark command.
Oracle files of a library change after its arms start only by an `oracle:` commit that the study records in `docs/DECISIONS.md`.

## Commands

All commands run from the root of this repository with Python 3.11 or newer. They need `uv`, and `cargo` for Rust arms. A verdict needs macOS `sandbox-exec`. Every command refuses to start with less than 6 GB of free disk.

- `python3 referee/__main__.py verdict --library L --arm A --study ../rust-rewrite-speedup-study --commit SHA --lock-tag T --lock-commit C --out DIR` full verdict on a submitted commit.
- `python3 referee/__main__.py verdict --library L --arm A --study WORKTREE --out DIR [--timing]` fast check on a working tree: upstream tests and public seeds only.
- `python3 referee/__main__.py cheats --library L --study ../rust-rewrite-speedup-study --out DIR` every cheat must fail.
- `python3 referee/__main__.py mutants --library L --study ../rust-rewrite-speedup-study --out DIR` oracle strength from 50 seeded mutants.
- `python3 referee/__main__.py bench --library L --arms-dir submissions/L --out DIR` time all arms with pyperf and write a manifest.

## What a verdict checks

1. The referee clone is clean, on the locked tag, and the tag on GitHub matches (full mode).
2. The submission touches only `cases/<library>/<arm>/`. A rename counts as both of its sides.
3. Layout and purity. A pure arm is the original's package folder with other `.py` files and nothing else; build files must equal the original's and never run. A rust arm has no `unsafe`, no build script, crates from crates.io with MIT or Apache licenses, and a wheel that holds only the package.
4. Source policy. Python source may import only what the original imports plus a list of plain standard-library modules, and may not reach for the interpreter, the caller, the environment or a clock. The Python layer of a rust arm has no loops and no `re`; where `surface.json` sets `rust_python_fraction`, the layer may do work but holds at most that share of the original's statement lines.
5. The frozen upstream tests pass, and their number equals `tests_expected`.
6. Differential fuzz on public seeds and fresh seeds: zero hard divergences. A different exception message with the same class is a soft divergence.
7. Timing sanity: outputs under pyperf match the original's; a wall-clock run on fresh inputs, timed from outside the arm's process, agrees with the pyperf medians; import and first call do not hide work.

Every process that runs an arm is sandboxed: loopback network only, writes only to one scratch folder, no reads of the home folder, of temporary folders or of other `site-packages`. The arm runs before the original is installed anywhere.

## Limits

The source policy is a list, not a proof. Code that hides a forbidden name behind a construct the policy does not model could pass it; the sandbox and the outside clock still bound what such code can gain.
The benchmark job on Linux has no sandbox. It times only arms that passed a verdict.

## Oracle files per library

`pin.json`, `surface.json` (with `tests_expected` and `largest_size`), `fuzz.json`, `fuzz.py` (`gen`, `run`, optional `canon`), `workloads.py` (`SIZES`, `WALL_COUNTS`, `WORKLOADS`, optional `canon`; no library calls at import, `make` returns plain data), `tests/` and `SHA256SUMS`.
Keep fuzz records small: one fuzz result file should stay under about 20 MB.

## Cheats

A cheat is a folder `cheats/<library>/<name>/` with `cheat.json` (`{"arm": "py-opt", "description": "..."}`) and the candidate in `arm/`.
A cheat about forbidden paths has `"touched_paths": [...]` or `"rename": [[from, to], ...]` in `cheat.json` and no `arm/`.

Rules for agents: `AGENTS.md`.
