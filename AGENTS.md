# Agent map for rust-rewrite-referee

This repository is the referee for `../rust-rewrite-speedup-study`.
It decides whether a candidate arm of a library behaves like the original, and it holds the timing workloads.
The design is in `../rust-rewrite-speedup-study/docs/superpowers/specs/2026-11-28-rust-rewrite-speedup-design.md`, section "Referee".

## Rules

1. Only the study's orchestrator writes here, or a helper it starts for referee work. An implementer of a library never touches this repository.
2. The red team may add folders under `cheats/` and nothing else.
3. A run of the referee first checks that this clone is clean, that it sits on the tag named in the study's `oracle.lock`, and that the tag matches the GitHub remote.
4. Changing what counts as correct needs a commit that starts with `oracle:` and a matching entry in the study's `docs/DECISIONS.md`. During an unattended run it does not change.
5. Seeds for the hidden part of the fuzz are drawn fresh in each run and written into `verdict.json`. No seed is stored ahead of a run.
6. The referee prints at most ten lines. Details go to a log file. Errors start with `ERROR` on one line.
7. Pass or fail is the exit code and `verdict.json`. Never parse printed text for a verdict.
8. Every cheat in `cheats/` is a permanent test: the referee must reject each one.
9. Never add an AI or an agent as commit co-author.

## Layout

- `oracle/<library>/tests/` upstream tests at the pinned commit, with `SHA256SUMS`.
- `oracle/<library>/surface.json` the public callables under test.
- `oracle/<library>/fuzz.py` generators and the differential comparison.
- `oracle/<library>/workloads.py` timing workloads.
- `cheats/<library>/` candidates that must fail.
- `referee/` the runner, shared by all libraries.
- `.github/workflows/` the benchmark job.
