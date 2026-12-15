<div align="center">

<img src="docs/assets/hero-banner.png" alt="AI Security Auditor Hero Banner" width="100%" />

<br />

# AI Security Auditor

**Neurosymbolic vulnerability detection that proves every finding with a real exploit test and a sandbox-verified patch.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?style=for-the-badge&logo=fastapi&logoColor=white)](backend/app/main.py)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](frontend/package.json)
[![Tests](https://img.shields.io/badge/Tests-178%20Passing-10B981?style=for-the-badge&logo=pytest&logoColor=white)](tests/)
[![Ruff](https://img.shields.io/badge/Lint-Ruff%20Clean-D7FF64?style=for-the-badge&logo=ruff&logoColor=black)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38BDF8?style=for-the-badge)](LICENSE)

[Live Walkthrough](#-live-ui-walkthrough) •
[Architecture](#-6-stage-neurosymbolic-pipeline) •
[Benchmark Results](#-false-positive-reduction-benchmark) •
[Auto-Patching](#-automated-patching--sandbox-verification) •
[Quickstart](#-quickstart) •
[API Reference](#-api-reference)

</div>

---

## Why AI Security Auditor?

Traditional SAST scanners drown teams in false positives. Standalone LLM code reviewers hallucinate fixes or accept unexploitable paths.

**AI Security Auditor** combines **AST-level interprocedural taint analysis** with **LLM reasoning**, **deterministic evidence gates**, and **isolated sandbox execution**. Every surviving vulnerability is dynamically reproduced with a generated security regression test, patched, and re-tested to prove the exploit is blocked—before it ever reaches your report.

> **Core research result:** On the curated `vulnapp` benchmark, adding the deterministic verification stage boosts precision from **66.7% → 100.0%** and slashes the false-positive rate from **100.0% → 0.0%**.

---

## 🎬 Live UI Walkthrough

Full end-to-end flow: Dashboard overview → ZIP / GitHub repo ingestion → Verified findings & score → Source-to-sink trace & patch diff → Baseline evaluation charts.

<div align="center">

![AI Security Auditor Live UI Walkthrough](docs/assets/demo-walkthrough.gif)

**[▶ Watch HD MP4 Video (1280×760)](docs/assets/demo-walkthrough.mp4)**

</div>

---

## 🧠 6-Stage Neurosymbolic Pipeline

<div align="center">
<img src="docs/assets/pipeline-architecture.png" alt="6-Stage Neurosymbolic Audit Pipeline" width="100%" />
</div>

| Stage | Module | Deterministic? | What Happens |
|---|---|---|---|
| **1. AST Index** | `backend/app/repository/analyzer.py` | ✅ Yes | Extracts Python modules, functions, imports, entrypoints, dependencies, and call graph |
| **2. Taint Engine** | `backend/app/static_analysis/taint.py` | ✅ Yes | Matches declarative `specs.yaml` sources/sinks/sanitizers across intra- and interprocedural calls (`depth ≤ 2`) |
| **3. LLM Reasoner** | `backend/app/agents/security_reasoner.py` | 🤖 Optional | IRIS-style structured triage (`is_vulnerable`, confidence, evidence); instant deterministic fallback without an API key |
| **4. Evidence Gate** | `backend/app/verification/evidence.py` | ✅ Yes | Validates HTTP user-input control, absence of parameterization/sanitization, and web handler context |
| **5. Sandbox Test** | `backend/app/verification/regression.py` | ✅ Yes | Generates & executes a standalone Python exploit regression test inside Docker or an isolated `venv` |
| **6. Auto-Patch** | `backend/app/agents/patch_generator.py` | ✅ / 🤖 | Applies minimal fixes (SQL `?`, `shlex.quote`, `os.path.basename`, `html.escape`) on an isolated copy & re-verifies |

> The verifier only **downgrades** unverified candidates to `false_positive`—it never fabricates a finding.

---

## 📊 False-Positive Reduction Benchmark

<div align="center">
<img src="docs/assets/fp-reduction-visual.png" alt="Static and LLM Alone vs Deterministic Verification Layer" width="100%" />
</div>

### CLI Evaluation Demo

<div align="center">

![CLI Evaluation Benchmark Demo](docs/assets/demo-cli.gif)

**[▶ Watch CLI Demo MP4](docs/assets/demo-cli.mp4)**

</div>

Running `evaluate.py --bench vulnapp --mode all` compares three baselines over `benchmarks/vulnapp` (`4` real vulnerabilities + `2` plausible XSS decoy candidates):

| Baseline | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `static` | 0.667 | 1.000 | 0.800 | 1.000 | 4 | 2 | 0 | 0 |
| `static + LLM` (`llm_triage`) | 0.667 | 1.000 | 0.800 | 1.000 | 4 | 2 | 0 | 0 |
| **`proposed` (with verification)** | **1.000** | **1.000** | **1.000** | **0.000** | **4** | **0** | **0** | **2** |

Both `static` and `llm_triage` accept the two decoy XSS candidates (`login` SQL concatenation & `download` path concatenation). The deterministic regression + evidence verification stage rejects both false positives while keeping 100% recall.

---

## 🛠 Automated Patching & Sandbox Verification

When a vulnerability reproduces on the original workspace, the auditor clones the workspace into an isolated copy, applies the patch, and proves two things:
1. The security regression test **no longer triggers** (`blocked_by_patch = True`).
2. The repository's existing test suite (`pytest`) **still passes**.

<div align="center">

![Finding Evidence, Patch Diff & Sandbox Regression Verification](docs/assets/demo-patching.gif)

**[▶ Watch Patching & Verification MP4](docs/assets/demo-patching.mp4)**

</div>

---

## 🖼 Dashboard Gallery

<table>
  <tr>
    <td width="50%">
      <div align="center"><strong>Security Overview &amp; Baselines</strong></div>
      <img src="docs/assets/screen-dashboard.png" alt="Dashboard Overview" width="100%" />
    </td>
    <td width="50%">
      <div align="center"><strong>Upload ZIP or GitHub URL</strong></div>
      <img src="docs/assets/screen-new-audit.png" alt="New Audit Upload UI" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <div align="center"><strong>Audit Detail &amp; Findings Table</strong></div>
      <img src="docs/assets/screen-audit-detail.png" alt="Audit Detail Findings" width="100%" />
    </td>
    <td width="50%">
      <div align="center"><strong>Evidence Checks &amp; Before/After Diff</strong></div>
      <img src="docs/assets/screen-finding-diff.png" alt="Finding Evidence and Patch Diff" width="100%" />
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <div align="center"><strong>Evaluation Charts &amp; Confusion Matrix</strong></div>
      <img src="docs/assets/screen-evaluation.png" alt="Evaluation Metrics Charts" width="100%" />
    </td>
  </tr>
</table>

---

## ⚡ Quickstart

### Option 1: Local Development (No Docker Required)

```bash
# 1. Backend (:8000)
cd backend
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env            # optional: set LLM_API_KEY, LLM_MODEL
.venv/bin/python -m uvicorn app.main:app --port 8000

# 2. Frontend (:3000) — separate terminal
cd frontend
npm ci
NEXT_PUBLIC_API_BASE=http://localhost:8000 npm run dev
```

Open **http://localhost:3000/audits/new**, upload a `.zip` archive or paste a Git URL, and watch the pipeline execute end-to-end. Without an `LLM_API_KEY`, the pipeline runs completely offline via its deterministic fallback.

### Option 2: Docker Compose

```bash
docker compose up --build
# backend → http://localhost:8000
# frontend → http://localhost:3000
```

### Run Evaluation Benchmarks

```bash
cd backend
.venv/bin/python evaluate.py --bench vulnapp --mode all
```

---

## 🔌 API Reference

Interactive Swagger docs are served at `http://localhost:8000/docs`.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/audits` | Start an audit from JSON (`repo_url` + `branch`) |
| `POST` | `/api/audits/upload` | Start an audit from an uploaded `.zip` archive |
| `GET` | `/api/audits` | List audits ordered by creation time |
| `GET` | `/api/audits/{id}` | Audit status, summary counts, and security score |
| `GET` | `/api/audits/{id}/timeline` | Stage-by-stage execution timeline events |
| `GET` | `/api/audits/{id}/findings` | All findings for an audit |
| `GET` | `/api/audits/{id}/findings/{fid}` | Finding detail (source→sink paths, evidence checks, patches, regression tests) |
| `GET` | `/api/audits/{id}/report` | Markdown report (`{"markdown": ...}`) |
| `GET` | `/api/audits/{id}/export` | Full JSON bundle (audit, findings, verifications, patches, report) |
| `GET` | `/api/evaluations/latest` | Latest benchmark evaluation report |
| `GET` | `/api/health` | Health probe (`status`, `llm_model`, `sandbox_mode`) |

---

## ⚙ Configuration

Configured via `backend/.env` or environment variables (see [`backend/app/config.py`](backend/app/config.py)):

| Variable | Default | Description |
|---|---|---|
| `LLM_API_KEY` | `""` | Optional OpenAI-compatible API key (empty = instant deterministic fallback) |
| `LLM_MODEL` | `openai/gpt-4o-mini` | Model identifier for reasoner/fallback generators |
| `LLM_BASE_URL` | `https://openrouter.ai/api/v1` | OpenAI-compatible base URL |
| `SANDBOX_MODE` | `auto` | `auto`, `docker`, or `local` isolated `venv` |
| `VERIFICATION_ENABLED` | `true` | Enable deterministic evidence + dynamic verification |
| `PATCH_ENABLED` | `true` | Enable automated patch generation and re-verification |
| `IRIS_BACKEND_ENABLED` | `false` | Optional CodeQL/IRIS adapter |
| `API_KEY` | `""` | Optional key required on mutating endpoints (`X-API-Key` / Bearer) |
| `NEXT_PUBLIC_API_BASE` | `http://localhost:8000` | Frontend API base URL |

---

## 🧪 Testing & Linting

```bash
# Install with dev dependencies (from repo root)
python3 -m venv .venv && .venv/bin/pip install -e .[dev]

# Lint + run the full 178-test suite (offline)
.venv/bin/ruff check backend tests
.venv/bin/python -m pytest -q
```

The **178-test suite** covers the AST model, intra- and interprocedural taint engine, declarative specs, repository ingestion (zip-slip/zip-bomb guards), analyzer & security graph, LLM client & fallback agents, evidence verification, regression runner & patch verification, markdown reporting, evaluation metrics/SEC-bench adapter, sandbox runner, ORM models, and integration tests for the full pipeline and REST API.

---

## 📁 Repository Layout

```text
ai-security-auditor/
├─ backend/                 FastAPI app (pipeline, REST API, evaluation CLI)
│  ├─ app/
│  │  ├─ static_analysis/   AST extraction, taint engine, specs.yaml, IRIS adapter
│  │  ├─ agents/            LLM client, security reasoner, test & patch generators
│  │  ├─ verification/      Deterministic evidence checks & sandbox regression runner
│  │  ├─ evaluation/        Benchmark runner, precision/recall/FPR metrics, SEC-bench adapter
│  │  ├─ sandbox/           Isolated execution (Docker or local rlimited venv)
│  │  └─ api/               FastAPI REST endpoints & optional API key auth
│  ├─ evaluate.py           CLI for multi-baseline benchmark evaluation
│  └─ Dockerfile
├─ frontend/                Next.js 15 + Tailwind + Recharts dashboard
├─ benchmarks/vulnapp/      Curated synthetic Flask benchmark (4 real vulns + 2 decoys)
├─ docs/
│  ├─ foundations.md        Architecture & research design deep-dive
│  └─ assets/               Hero visuals, screenshots, animated GIFs & MP4 demos
├─ tests/                   178 unit + integration tests (fully offline)
└─ docker-compose.yml
```

---

## 🗺 Roadmap

- [x] Deterministic verification pipeline (reproduce → patch → re-verify) on Python apps
- [x] Evaluation mode with 3 baselines (`static`, `llm_triage`, `proposed`) + metrics
- [x] Next.js 15 dashboard (source→sink view, before/after diffs, evidence checks, charts)
- [x] Interprocedural taint propagation (`call-chain depth ≤ 2`)
- [x] Docker packaging + CI workflow (Ruff + Pytest) + 178 offline tests
- [ ] More curated benchmark cases across frameworks and libraries
- [ ] Full SEC-bench execution against local dataset snapshots
- [ ] Cross-language (`JS/TS`) taint specifications

---

## 📄 License & Acknowledgements

MIT — see [LICENSE](LICENSE). Third-party research & dataset acknowledgements in [THIRD_PARTY.md](THIRD_PARTY.md).
