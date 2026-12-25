# AI Security Auditor

Static taint analysis, optional LLM triage, deterministic evidence checks, and sandboxed patch verification for Python and JavaScript/TypeScript repositories.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-193%20passed-2ea44f?style=flat-square)](tests/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.141.1-009688?style=flat-square)](backend/app/main.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-555555?style=flat-square)](LICENSE)

[Pipeline](#pipeline) · [Benchmarks](#benchmarks) · [Quickstart](#quickstart) · [Real repositories](#try-it-on-real-repositories) · [API](#api) · [Configuration](#configuration)

---

Most static scanners report candidate flows that are not exploitable; standalone LLM reviewers can accept unverified paths or propose broken fixes. AI Security Auditor runs a deterministic verification stage after triage: for Python repositories it generates an exploit regression test, runs it in an isolated workspace, applies a minimal patch on a copy, and re-runs both the regression test and existing tests before reporting a patch as verified.

Without an `LLM_API_KEY`, the pipeline runs offline using deterministic fallbacks.

![Walkthrough of the dashboard, audit upload, findings detail, and evaluation views](docs/assets/demo-walkthrough.gif)

[Download walkthrough MP4](docs/assets/demo-walkthrough.mp4)

---

## Pipeline

```mermaid
flowchart LR
    A["1. AST Index"] --> B["2. Taint Engine"]
    B --> C["3. LLM Triage (optional)"]
    C --> D["4. Evidence Gate"]
    D --> E["5. Sandbox Test (Python)"]
    E --> F["6. Patch and Re-verify (Python)"]
```

| Stage | Module | Mode | Responsibility |
|---|---|---|---|
| 1. AST Index | `backend/app/repository/analyzer.py` | Deterministic | Extracts Python modules, functions, imports, entrypoints, dependencies, and call graph. |
| 2. Taint Engine | `backend/app/static_analysis/taint.py`, `js_scan.py` | Deterministic | Matches `specs.yaml` sources, sinks, and sanitizers across Python intra- and interprocedural calls (`depth <= 2`). Runs 12 static rules on JS/TS files. |
| 3. LLM Triage | `backend/app/agents/security_reasoner.py` | Optional LLM | Structured triage (`is_vulnerable`, confidence, rationale). Falls back to deterministic rules if no API key is configured. |
| 4. Evidence Gate | `backend/app/verification/evidence.py` | Deterministic | Checks HTTP user-input control, missing parameterization or sanitization, and handler context. |
| 5. Sandbox Test | `backend/app/verification/regression.py` | Deterministic | Generates and runs a standalone exploit regression test inside Docker or an isolated local venv (Python only). |
| 6. Patch and Re-verify | `backend/app/agents/patch_generator.py` | Deterministic / LLM | Applies minimal fixes (`?` SQL params, `shlex.quote`, `os.path.basename`, `html.escape`) on a cloned workspace copy and verifies the exploit is blocked while `pytest` still passes. |

The verifier only downgrades unverified candidates to `false_positive`; it does not invent new findings.

### Scope and limitations

- **Python vs. JS/TS:** Python repositories run the full loop (static taint, optional LLM triage, evidence checks, dynamic regression tests, and auto-patching). JS/TS repositories run static rules plus triage and evidence checks only.
- **Unsupported repositories:** Repositories with neither Python nor JS/TS files complete with security score `N/A` and an explanatory banner.
- **Runtime model:** Uploaded audits run in a background thread backed by local SQLite and filesystem storage rather than a durable job queue.
- **Benchmarks:** The bundled benchmarks are small curated apps for regression testing and baseline comparison. Results on them should not be treated as general real-world accuracy.
- **SEC-bench:** The CLI reads a local JSON/JSONL snapshot via `--secbench`; no external dataset snapshot is bundled.

---

## Benchmarks

`backend/evaluate.py` compares three modes against ground truth:

- `static`: reports every scanner candidate.
- `llm_triage`: filters static candidates with LLM triage (or deterministic fallback when offline).
- `proposed`: `llm_triage` plus deterministic evidence checks, regression testing, and sandboxed patch verification.

| Benchmark | Stack | Size | `static` (P / R / FPR) | `llm_triage` (P / R / FPR) | `proposed` (P / R / FPR) | Notes |
|---|---|---|---:|---:|---:|---|
| `vulnapp` | Python (Flask) | 4 real, 2 XSS decoys | 0.667 / 1.000 / 1.000 | 0.667 / 1.000 / 1.000 | **1.000 / 1.000 / 0.000** | 4/4 patches verified |
| `stdlib_api` | Python (stdlib) | 4 real, 2 decoys, 3 safe | 0.667 / 1.000 / 1.000 | — | **1.000 / 1.000 / 0.000** | Offline; 4/4 patches verified |
| `safe_app` | Python (hardened) | Safe controls | 0 FP | — | **0 FP (score 100)** | Parameterized SQL, arg-list subprocess, basename, `html.escape` |
| `node_express` | TS / Express + React | 5 vulns, safe controls | 1.000 / 1.000 / 0.000 | 1.000 / 1.000 / 0.000 | 1.000 / 0.800 / 0.000 | Prop-based `UnsafeBanner` rated `possible` by evidence check |

On the two Python decoy benchmarks (`vulnapp` and `stdlib_api`), both `static` and `llm_triage` (on `vulnapp`) accept the two decoy XSS candidates (`login` SQL concatenation and `download` path concatenation). The deterministic verification stage rejects both while keeping 100% recall on those suites.

![Running the evaluation CLI against vulnapp](docs/assets/demo-cli.gif)

[Download CLI demo MP4](docs/assets/demo-cli.mp4)

### Run locally

```bash
cd backend

# Curated benchmarks (stdlib_api runs fully offline)
.venv/bin/python evaluate.py --bench vulnapp --mode all
.venv/bin/python evaluate.py --bench stdlib_api,safe_app,node_express --mode all

# Local SEC-bench JSON or JSONL snapshot
.venv/bin/python evaluate.py --secbench path/to/secbench.jsonl --secbench-repo path/to/repo --mode all
```

---

## Patch verification

When a Python finding reproduces on the original code, the auditor copies the workspace, applies the patch, and checks that:

1. The exploit regression test no longer triggers (`blocked_by_patch = True`).
2. The repository's existing `pytest` suite still passes.

![Evidence checks, before/after patch diff, and regression result](docs/assets/demo-patching.gif)

[Download patching demo MP4](docs/assets/demo-patching.mp4)

---

## Dashboard views

| Overview & baseline comparison | New audit (ZIP or Git URL) |
|---|---|
| ![Dashboard overview](docs/assets/screen-dashboard.png) | ![New audit upload form](docs/assets/screen-new-audit.png) |
| **Audit detail & findings table** | **Evidence checks & patch diff** |
| ![Audit detail findings](docs/assets/screen-audit-detail.png) | ![Finding evidence and diff](docs/assets/screen-finding-diff.png) |

<details>
<summary>Evaluation charts screenshot</summary>

![Evaluation metrics and confusion matrix](docs/assets/screen-evaluation.png)

</details>

---

## Quickstart

### Local development

```bash
# Backend (http://localhost:8000)
cd backend
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env            # optional: set LLM_API_KEY and LLM_MODEL
.venv/bin/python -m uvicorn app.main:app --port 8000
```

```bash
# Frontend (http://localhost:3000) in a second terminal
cd frontend
npm ci
NEXT_PUBLIC_API_BASE=http://localhost:8000 npm run dev
```

Open `http://localhost:3000/audits/new`, upload a `.zip` archive or paste a Git URL, and leave **Branch** blank to auto-detect the remote default branch.

### Docker Compose

```bash
docker compose up --build
# backend:  http://localhost:8000
# frontend: http://localhost:3000
```

---

## Try it on real repositories

Paste any URL below into **New audit** (`/audits/new`) with **Branch** left blank.

| Repository | Stack | Coverage | Status |
|---|---|---|---|
| [`galoget/breaking-python-lab`](https://github.com/galoget/breaking-python-lab) | Python (Flask) | SQLi, CMDi, path traversal, XSS, triage, sandbox & patching | Live-tested (11 findings) |
| [`OWASP/NodeGoat`](https://github.com/OWASP/NodeGoat) | JavaScript (Express) | Static JS/TS rules (`eval`, XSS) + evidence triage | Live-tested (48 JS/TS files, 4 findings, score 53) |
| [`adeyosemanputra/pygoat`](https://github.com/adeyosemanputra/pygoat) | Python (Django) | OWASP Top 10 Django lab (static + triage) | Recommended target |
| [`snyk-labs/nodejs-goof`](https://github.com/snyk-labs/nodejs-goof) | JavaScript (Node.js) | Deliberately vulnerable Express app | Recommended target |
| [`juice-shop/juice-shop`](https://github.com/juice-shop/juice-shop) | TypeScript (Node + Angular) | Large full-stack vulnerable target | Recommended target |
| `benchmarks/vulnapp` | Python (Flask) | Bundled regression benchmark (4 real + 2 decoys) | Bundled & verified |

---

## API

OpenAPI docs are served at `http://localhost:8000/docs`.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/audits` | Start an audit from JSON (`repo_url`, optional `branch`) |
| `POST` | `/api/audits/upload` | Start an audit from a `.zip` archive (`API_KEY` applies if set) |
| `GET` | `/api/audits` | List audits ordered by creation time |
| `GET` | `/api/audits/{id}` | Audit status, summary counts, and security score |
| `GET` | `/api/audits/{id}/timeline` | Stage-by-stage execution events |
| `GET` | `/api/audits/{id}/findings` | Findings for an audit |
| `GET` | `/api/audits/{id}/findings/{fid}` | Finding detail (source-to-sink paths, evidence checks, patches, regression tests) |
| `GET` | `/api/audits/{id}/report` | Markdown report (`{"markdown": ...}`) |
| `GET` | `/api/audits/{id}/export` | Full JSON bundle (audit, findings, verifications, patches, report) |
| `GET` | `/api/evaluations/latest` | Latest benchmark evaluation report |
| `GET` | `/api/health` | Health probe (`status`, `llm_model`, `sandbox_mode`) |

---

## Configuration

Set values in `backend/.env` or environment variables (defaults from [`backend/app/config.py`](backend/app/config.py)):

| Variable | Default | Description |
|---|---|---|
| `LLM_API_KEY` | `""` | Optional OpenAI-compatible API key (empty uses deterministic fallback) |
| `LLM_MODEL` | `openai/gpt-4o-mini` | Model ID for the reasoner and fallback generators |
| `LLM_BASE_URL` | `https://openrouter.ai/api/v1` | OpenAI-compatible API base URL |
| `SANDBOX_MODE` | `auto` | `auto`, `docker`, or `local` isolated venv |
| `VERIFICATION_ENABLED` | `true` | Run deterministic evidence and dynamic verification |
| `PATCH_ENABLED` | `true` | Generate and re-verify patches for reproduced findings |
| `IRIS_BACKEND_ENABLED` | `false` | Optional CodeQL/IRIS adapter |
| `API_KEY` | `""` | Optional key required on mutating endpoints (`X-API-Key` or Bearer) |
| `NEXT_PUBLIC_API_BASE` | `http://localhost:8000` | Backend URL used by the frontend |

---

## Testing

```bash
python3 -m venv .venv && .venv/bin/pip install -e .[dev]
.venv/bin/ruff check backend tests
.venv/bin/python -m pytest -q
```

The 193-test suite runs offline and covers the AST model, intra- and interprocedural Python taint analysis, JS/TS static rules, declarative specs, zip-slip/zip-bomb and branch-fallback ingestion, analyzer and security graph, LLM client and fallbacks, evidence checks, regression runner and patch verification, reporting, evaluation metrics and SEC-bench loading, sandbox execution, ORM models, pipeline integration, and the REST API.

---

## Layout

```text
ai-security-auditor/
├─ backend/
│  ├─ app/
│  │  ├─ static_analysis/   AST model, Python taint engine, js_scan.py, specs.yaml, IRIS adapter
│  │  ├─ agents/            LLM client, security reasoner, test and patch generators
│  │  ├─ verification/      Evidence checks and sandboxed regression runner
│  │  ├─ evaluation/        Benchmark runner, metrics, SEC-bench adapter
│  │  ├─ sandbox/           Docker or local rlimited venv runner
│  │  └─ api/               FastAPI routes and optional API key auth
│  ├─ evaluate.py           CLI for baseline evaluation
│  └─ Dockerfile
├─ frontend/                Next.js 15, React 19, Tailwind, Recharts
├─ benchmarks/
│  ├─ vulnapp/              Flask benchmark (4 real, 2 XSS decoys)
│  ├─ stdlib_api/           Offline stdlib benchmark (4 real, 2 decoys, 3 safe)
│  ├─ safe_app/             Hardened Python control app (0 FP)
│  └─ node_express/         TS/Express + React benchmark (5 vulns, safe controls)
├─ docs/
│  ├─ foundations.md        Architecture and design notes
│  └─ assets/               Screenshots, GIFs, and MP4 demos
├─ tests/                   193 unit and integration tests
└─ docker-compose.yml
```

---

## Roadmap

- [x] Deterministic verification pipeline (reproduce, patch, re-verify) for Python apps
- [x] Evaluation mode with three baselines (`static`, `llm_triage`, `proposed`)
- [x] Next.js 15 dashboard (source-to-sink view, diffs, evidence checks, charts)
- [x] Interprocedural taint propagation (`depth <= 2`)
- [x] Docker packaging, CI workflow (Ruff + Pytest), and 193 offline tests
- [x] Cross-language JS/TS static security rules
- [x] Curated multi-benchmark suite (`vulnapp`, `stdlib_api`, `safe_app`, `node_express`)
- [x] SEC-bench local snapshot CLI (`evaluate.py --secbench <path> --secbench-repo <dir>`)

---

## License

MIT — see [LICENSE](LICENSE). Research and dataset attributions are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
