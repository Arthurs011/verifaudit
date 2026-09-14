# AI Security Auditor

A research prototype that turns a codebase into an **evidence-based
vulnerability assessment**: static taint analysis → LLM reasoning → dynamic
verification with a real regression test → a patch that is automatically applied
and re-tested in an isolated sandbox.

The core research question: *does adding a deterministic verification stage
dramatically reduce false positives compared to static analysis or LLM triage
alone?* The included evaluation mode shows it does on the curated benchmark
(details below).

## How it works

```
repository (zip upload or path)
        │
        ▼
┌─────────────────────┐   Extract Python modules, functions, imports,
│ 1. Index (AST)      │   call graph, deps. Interprocedural call edges
└─────────────────────┘   resolved for the taint engine.
        │
        ▼
┌─────────────────────┐   Declarative source/sink/sanitizer specs matched
│ 2. Taint candidates │   over the AST. Supports intra- AND interprocedural
└─────────────────────┘   propagation through repo-internal calls, depth ≤ 2.
        │
        ▼
┌─────────────────────┐   LLM reasoner filters candidates (IRIS-style
│ 3. Reasoning        │   triage). Fully deterministic fallback keeps the
└─────────────────────┘   pipeline working without a key.
        │
        ▼
┌─────────────────────┐   For each surviving candidate: static evidence
│ 4. Evidence checks  │   (user-control, source validity, sink typing…).
└─────────────────────┘
        │
        ▼
┌─────────────────────┐   Auto-generate a Python security test, run it in an
│ 5. Verify (dynamic) │   isolated venv sandbox. Reproduced marker ⇒ real,
│                     │   still-vulnerable behavior (or false positive).
└─────────────────────┘
        │
        ▼
┌─────────────────────┐   Deterministic parameterized patch templates
│ 6. Patch + re-check │  (SQli → `?`, cmd → shlex.quote, path → basename,
└─────────────────────┘   XSS → html.escape), applied & re-tested.
        │
        ▼
   Structured DB (findings/statuses/patches/test cases) + markdown report
   + Next.js dashboard (source→sink graph, before/after diff, results)
```

Stages 1, 2, 5, and 6 are entirely deterministic; stage 3 uses the LLM when a
key is configured and falls back to conservative heuristics otherwise. The
verifier only *downgrades* candidates — it never fabricates a finding.

## Repository layout

```
ai-security-auditor/
├─ backend/          FastAPI app (pipeline, API, evaluation CLI)
│  ├─ app/
│  │  ├─ static_analysis/  AST extraction + taint engine (+ optional IRIS adapter)
│  │  ├─ agents/           LLM reasoner, regression-test generator, patch generator
│  │  ├─ verification/     evidence checks, regression runner, patch verification
│  │  ├─ evaluation/       benchmark runner, metrics, SEC-bench schema adapter
│  │  ├─ sandbox/          isolated execution (local venv; Docker optional)
│  │  └─ api/              REST endpoints
│  ├─ evaluate.py          evaluation CLI
│  └─ Dockerfile
├─ frontend/         Next.js 15 dashboard (works against backend :8000)
│  └─ Dockerfile
├─ benchmarks/       curated synthetic benchmark (vulnapp: 4 real vulns,
│                    app.py + benchmark.json + requirements.txt)
├─ docker-compose.yml
├─ docs/foundations.md   design deep-dive
└─ THIRD_PARTY.md        IRIS / SEC-bench / CodeQL notices
tests/             pytest suite (160 tests across unit + integration)
```

## Quickstart (no Docker)

```bash
# 1. Backend
cd backend
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env            # optional: set LLM_API_KEY, LLM_MODEL
.venv/bin/python -m uvicorn app.main:app --port 8000

# 2. Frontend (separate terminal)
cd frontend
npm ci
NEXT_PUBLIC_API_BASE=http://localhost:8000 npm run dev   # → http://localhost:3000
```

Upload a repository as a `.zip` on the dashboard and the pipeline runs to
completion. Without an LLM key the pipeline still runs end-to-end via the
deterministic fallback.

## With Docker

```bash
docker compose up --build
# backend → :8000, frontend → :3000
```

## Evaluation mode

```bash
cd backend
.venv/bin/python evaluate.py --bench ../benchmarks/vulnapp --mode all
```

Runs three baselines over a benchmark and reports precision/recall/F1/FPR. On
the `vulnapp` benchmark (`4` real vulnerabilities + `2` decoy finds surfaced by
the scanner):

| baseline       | precision | recall | F1   | FPR  | TP | FP | FN | TN |
|----------------|-----------|--------|------|------|----|----|----|----|
| static         | 0.667     | 1.000  | 0.800| 1.000| 4  | 2  | 0  | 0  |
| static + LLM   | 0.667     | 1.000  | 0.800| 1.000| 4  | 2  | 0  | 0  |
| **proposed**   | **1.000** | **1.000** | **1.000** | **0.000** | 4 | 0 | 0 | 2 |

The deterministic verification stage is what removes the two false positives
(the LLM triage alone, like static analysis, accepts both). Results are the
research claim: verification adds more precision than an LLM reasoner alone.

## API (backend :8000)

| Method | Path | Description |
|--------|------|-------------|
| POST   | `/api/audits` | start an audit (multipart zip + repo name) |
| GET    | `/api/audits` | list audits |
| GET    | `/api/audits/{id}` | audit summary + timeline |
| GET    | `/api/audits/{id}/report.md` | markdown report |
| GET    | `/api/audits/{id}/findings/{fid}` | finding detail (paths, evidence, patches, tests) |
| GET    | `/api/evaluations/latest` | latest evaluation run |
| GET    | `/health` | health probe |

Interactive docs at `http://localhost:8000/docs`.

## Configuration

Backend env vars (see `backend/app/config.py`): `LLM_API_KEY`, `LLM_MODEL`,
`LLM_BASE_URL`, `SANDBOX_MODE` (`auto|docker|local`), `VERIFICATION_ENABLED`,
`IRIS_BACKEND_ENABLED`. Frontend: `NEXT_PUBLIC_API_BASE`.

## Testing

```bash
cd backend && python3 -m venv .venv && .venv/bin/pip install -e ..[dev]
python3 -m pytest          # run from repo root
```

The suite (160 tests) covers the AST model, taint engine (incl. interprocedural
and shell-flag cases), specs, repository ingest/analyzer/graph, all three
agents, evidence verification, regression runner + patch application, report
generation, evaluation metrics/benchmark/SEC-bench adapter, sandbox, ORM, and
three integration paths (full pipeline off-line with a fake LLM, the REST API,
and static evaluation on a local benchmark). Unit tests run fully offline;
integration tests stub the LLM and patch verification so no network or Docker
is required.

## Roadmap

- [x] Deterministic MVP pipeline (reproduce → patch → re-verify) on Python flask-style apps
- [x] Evaluation mode with 3 baselines + metrics
- [x] Next.js dashboard (graphs, diffs, evidence)
- [x] Interprocedural taint propagation (call-chain depth ≤ 2)
- [x] Docker packaging + docs
- [x] Test suite (160 unit + integration tests, offline)
- [ ] More curated benchmark cases (frameworks, generators, libs)
- [ ] SEC-bench integration (schema adapter ready; needs local benchmark data)
- [ ] Cross-language (JS/TS) taint specs

## License

MIT — see [LICENSE](LICENSE). Third-party acknowledgements in
[THIRD_PARTY.md](THIRD_PARTY.md).