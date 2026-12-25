import json

from app.evaluation.secbench_adapter import export_valuation, import_ground_truth, load_secbench_manifest


def test_import_ground_truth_json_list(tmp_path):
    p = tmp_path / "gt.json"
    p.write_text(json.dumps([{"file": "x/app.py", "func": "login", "cwe": "CWE-89", "category": "SQL Injection"}]))
    entries = import_ground_truth(p)
    assert entries[0]["file"] == "x/app.py"
    assert entries[0]["func"] == "login"
    assert entries[0]["category"] == "sql_injection"


def test_import_ground_truth_path_only_filename(tmp_path):
    p = tmp_path / "gt.json"
    p.write_text(json.dumps({"cases": [{"path": "src/views.py", "sink": "execute", "vuln_type": ["sqli"]}]}))
    entries = import_ground_truth(p)
    assert entries[0]["file"] in ("views.py", "src/views.py")
    assert entries[0]["func"] == "execute"
    assert entries[0]["category"] == "sqli"


def test_import_ground_truth_jsonl(tmp_path):
    p = tmp_path / "gt.jsonl"
    p.write_text('{"file": "a.py", "func": "run", "vuln_type": "command_injection"}\n{"file": "b.py", "func": "go", "category": "xss"}\n')
    entries = import_ground_truth(p)
    assert len(entries) == 2
    assert entries[1]["category"] == "xss"


def test_import_ground_truth_single_object(tmp_path):
    p = tmp_path / "gt.json"
    p.write_text(json.dumps({"file": "a.py", "function": "main", "category": "cmdi"}))
    entries = import_ground_truth(p)
    assert entries[0]["func"] == "main"


def test_export_valuation_writes_cases(tmp_path):
    report = {
        "benchmark": "b1",
        "ground_truth": [("app.py", "login", "sqli")],
        "modes": {
            "static": {"tp_set": [("app.py", "login", "sqli")], "fp_set": [], "fn_set": [],
                       "precision": 1.0, "recall": 1.0, "f1": 1.0},
        },
    }
    out = export_valuation(report, tmp_path / "val.json")
    data = json.loads(out.read_text())
    assert data["tool"] == "AI-Security-Auditor"
    assert data["cases"][0]["mode"] == "static"
    assert "sqli@app.py::login" in data["cases"][0]["true_cwes"]


def test_load_secbench_manifest_builds_runner_manifest(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def login():\n    return 'ok'\n")
    snap = tmp_path / "secbench_sample.jsonl"
    snap.write_text('{"file": "app.py", "func": "login", "category": "sqli", "cwe": "CWE-89"}\n')
    manifest = load_secbench_manifest(snap, repo, bench_id="sb-demo")
    assert manifest["id"] == "sb-demo"
    assert manifest["source"] == "secbench"
    assert manifest["root"] == repo.resolve()
    assert manifest["ground_truth"][0]["category"] == "sqli"