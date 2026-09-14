# Research foundations & integration notes

This project builds on three openly-licensed research artifacts. We do **not**
copy or rename them; we adopt their *patterns*, adapt their ideas to a Python
MVP, preserve licenses/citations, and build a substantially different system
around them.

## Testing

Run from the repo root with `python3 -m pytest` (backend on `PYTHONPATH` via
`pyproject.toml`). The 160-test suite is intentionally offline:

- unit — AST model, taint engine (intra/interprocedural, subprocess shell-flag,
  parameterization), specs, ingest/analyzer/graph, the three agents, evidence
  verification, regression + patch application, reporting, metrics, benchmark
  and SEC-bench adapters, sandbox, config, ORM.
- integration — full `run_audit` pipeline on a local vulnerable repo with the
  LLM stubbed, the REST API via `TestClient` with the audit runner stubbed, and
  static-mode evaluation over a scratch benchmark.

Tests set `DATABASE_URL`, `SANDBOX_MODE=local`, and `PATCH_ENABLED=false` before
any application import (see `tests/conftest.py`) so the suite needs no network,
Docker, or an LLM key.

## 1. IRIS — neurosymbolic vulnerability detection
- Repo: https://github.com/iris-sast/iris — License: MIT
- Paper: "IRIS: A Neurosymbolic Framework for Vulnerability Detection"
- Core insight (adopted): an **LLM proposes source/sink specifications**, a
  **static engine resolves the actual paths**, and an **LLM filters false
  positives** against project context.
- Original implementation is CodeQL/Java-centric (Semgrep also supported) and
  needs conda + CodeQL + Java. Not usable as a hard dependency for our Python
  MVP on this machine.
- What we take: the neurosymbolic *architecture*. Our MVP implements:
  - declarative source/sink/sanitizer **specification files** (YAML),
  - a Python-AST taint/dataflow engine that resolves source→sink paths, and
  - an LLM security reasoner that filters candidates with evidence.
- Attribution: `THIRD_PARTY.md`, citation in `README.md`, LICENSE file kept.
- Optional integration point: `static_analysis/iris_adapter.py` shells out to
  IRIS/CodeQL when `codeql` and a built IRIS env are present (feature flag
  `IRIS_BACKEND_ENABLED`).

## 2. SEC-bench — real-world security task benchmark (INTERMEDIATE target)
- Repo: https://github.com/SEC-bench/SEC-bench — License: MIT
- Paper: arXiv:2506.11791 (NeurIPS 2025)
- Dataset: https://hf.co/datasets/SEC-bench/SEC-bench ; Leaderboard:
  sec-bench.github.io
- Structure: Docker vulnerability instances from OSV/CVE records; evaluation
  types `patch` and `poc`; agents `swea | oh | aider | smolagent`; images
  `hwiwonlee/secb.eval.x86_64.<project>.<id>`.
- Environment note: requires Docker (+conda, GitHub/GitLab tokens). This
  machine has **no Docker engine**, so we ship a **SEC-bench-format adapter**
  (`evaluation/secbench_adapter.py`) and a **curated local MVP benchmark**
  of intentionally-vulnerable Python repos that runs in the local sandbox
  fallback. The adapter can drive the real benchmark where Docker exists.
- What we adopt: the *evaluation task framing* — given a vulnerable repo,
  detect the vulnerability (findings + proof/verification) and produce a
  patch; grading on `patch`/`poc` semantics. We define our own metrics
  (precision, recall, FPR, localization, verification, patch success...).

## 3. SEC-bench Pro — long-horizon security tasks (FUTURE / documented only)
- Repo: https://github.com/SEC-bench/SEC-bench-Pro — License: MIT
- Paper: arXiv:2605.26548 (2026); 344 verified cases: Chromium V8 (103),
  SpiderMonkey (104), Linux kernel (137).
- Requires Docker + `/dev/kvm` (nested virtualization) for Linux cases —
  out of scope for this MVP. Documented as a follow-up evaluation target.
- Stored in `README.md` / report as future work with citation.

## MVP integration decisions
- Language: Python 3.12 (host 3.12, macOS). Java deferred.
- Vulnerability classes (MVP): SQL Injection (CWE-89), Command Injection
  (CWE-78), Path Traversal (CWE-22), Cross-Site Scripting (CWE-79).
- Sandbox: Docker when available; otherwise per-repo local `uv venv` with CPU
  + wall-clock limits and temp workspaces (pattern re-used from adaptive-swe).
- LLM: OpenRouter (`openai/gpt-4o-mini` default), same client pattern as
  adaptive-swe (`agents/llm.py`). No chain-of-thought exposed — reasoner
  returns structured JSON (is_vulnerable, cwe, confidence, source, sink,
  reason, evidence).
- Stance: defensive research only; execution restricted to clones of repos the
  user provides, benchmark images, and controlled temp workspaces.