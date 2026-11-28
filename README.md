# rust-rewrite-referee

The referee for `rust-rewrite-speedup-study`.

It installs a candidate version of a library without the original, runs the upstream tests unmodified, compares the candidate with the original on generated inputs with fresh seeds, and writes a verdict.
It also holds the timing workloads and the benchmark job.

Status: v1 covers the pilot library `mdurl`.

## Commands

All commands run from the root of this repository with any Python 3.11 or newer; they need `uv`, and `cargo` for Rust arms.

- `python3 referee/__main__.py verdict --library L --arm A --study ../rust-rewrite-speedup-study --commit SHA --lock-tag T --lock-commit C --out DIR` full verdict on a submitted commit.
- `python3 referee/__main__.py verdict --library L --arm A --study WORKTREE --out DIR` fast check on a working tree: upstream tests and public seeds only.
- `python3 referee/__main__.py cheats --library L --study ../rust-rewrite-speedup-study --out DIR` every cheat must fail.
- `python3 referee/__main__.py mutants --library L --study ../rust-rewrite-speedup-study --out DIR` oracle strength from 50 seeded mutants.
- `python3 referee/__main__.py bench --library L --arms-dir submissions/L --out DIR` time all arms with pyperf and write a manifest.

A cheat is a folder `cheats/<library>/<name>/` with `cheat.json` (`{"arm": "py-opt", "description": "..."}`) and the candidate in `arm/`.
A cheat that only touches forbidden paths has `"touched_paths": [...]` in `cheat.json` and no `arm/`.
Rules for agents: `AGENTS.md`.
