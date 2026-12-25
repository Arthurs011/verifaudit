import json

from app.database import SessionLocal, init_db
from app.evaluation.runner import collect_static, run_benchmark, summarize
from tests.helpers import CMDI_SRC, SQLI_SRC


def _make_benchmark(tmp_path, bench_id="b-sqli-cmdi") -> dict:
    root = tmp_path / bench_id
    root.mkdir(parents=True)
    (root / "app.py").write_text(SQLI_SRC + "\n" + CMDI_SRC.split("\n\n", 1)[1])
    (root / "benchmark.json").write_text(json.dumps({
        "id": bench_id,
        "name": "sqli + cmdi",
        "ground_truth": [
            {"file": "app.py", "func": "login", "category": "sqli"},
            {"file": "app.py", "func": "run", "category": "cmdi"},
        ],
    }))
    return {"id": bench_id, "name": "sqli + cmdi", "root": root,
            "ground_truth": [
                {"file": "app.py", "func": "login", "category": "sqli"},
                {"file": "app.py", "func": "run", "category": "cmdi"},
            ]}


def test_collect_static_claims_all_candidates(tmp_path):
    manifest = _make_benchmark(tmp_path)
    col = collect_static(manifest)
    assert col["mode"] == "static"
    assert col["llm_calls"] == 0
    claims = [p for p in col["predictions"] if p["status"] == "claimed"]
    cats = {c["category"] for c in claims}
    assert "sqli" in cats and "cmdi" in cats


def test_run_benchmark_static_and_summarize(tmp_path):
    init_db()
    manifest = _make_benchmark(tmp_path, "bench-z")
    db = SessionLocal()
    try:
        results = run_benchmark(manifest, ["static"], db)
        assert results["benchmark"] == "bench-z"
        assert "static" in results["modes"]
        summary = summarize(results)
        m = summary["modes"]["static"]
        assert m["tp"] >= 2
        assert m["precision"] > 0
        assert m["recall"] == 1.0
    finally:
        db.close()


def test_summarize_reports_all_modes():
    results = {
        "benchmark": "x",
        "ground_truth": [("app.py", "login", "sqli")],
        "candidates": [("app.py", "login", "sqli")],
        "modes": {
            "static": {"mode": "static", "predictions": [{"file": "app.py", "func": "login", "category": "sqli", "status": "claimed"}]},
        },
    }
    s = summarize(results)
    assert s["modes"]["static"]["tp"] == 1
    assert s["modes"]["static"]["fn"] == 0


def test_curated_benchmarks_discover_and_score():
    from app.evaluation.benchmark import discover_benchmarks

    benches = {b["id"]: b for b in discover_benchmarks()}
    assert {"vulnapp", "stdlib_api", "safe_app", "node_express"} <= set(benches)

    init_db()
    db = SessionLocal()
    try:
        # Hardened app: 0 true positives, 0 false positives
        safe_res = summarize(run_benchmark(benches["safe_app"], ["static"], db))
        assert safe_res["modes"]["static"]["fp"] == 0
        assert safe_res["modes"]["static"]["tp"] == 0

        # JS/TS benchmark: 5/5 recall, 0 false positives
        node_res = summarize(run_benchmark(benches["node_express"], ["static"], db))
        assert node_res["modes"]["static"]["recall"] == 1.0
        assert node_res["modes"]["static"]["fp"] == 0

        # stdlib_api benchmark: 4/4 recall
        py_res = summarize(run_benchmark(benches["stdlib_api"], ["static"], db))
        assert py_res["modes"]["static"]["recall"] == 1.0
    finally:
        db.close()