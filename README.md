# rust-rewrite-referee

The referee for `rust-rewrite-speedup-study`.

It installs a candidate version of a library without the original, runs the upstream tests unmodified, compares the candidate with the original on generated inputs with fresh seeds, and writes a verdict.
It also holds the timing workloads and the benchmark job.

Status: skeleton. The study's orchestrator builds it in milestone M1.
Rules for agents: `AGENTS.md`.
