import json

from app.evaluation.benchmark import (
    BENCHMARKS_DIR,
    candidate_tuple,
    discover_benchmarks,
    ground_truth_tuples,
    load_benchmark,
)


def _manifest(tmp_path, bench_id="b1"):
    root = tmp_path / bench_id
    root.mkdir()
    (root / "benchmark.json").write_text(json.dumps({
        "id": bench_id,
        "name": "N",
        "ground_truth": [
            {"file": "app.py", "func": "login", "category": "sqli"},
            {"file": "app.py", "function": "run", "vuln_type": "command_injection"},
        ],
    }))
    (root / "app.py").write_text("def login():\n    pass\n")
    return root


def test_discover_benchmarks_finds_manifests(tmp_path):
    _manifest(tmp_path, "b1")
    _manifest(tmp_path, "b2")
    found = discover_benchmarks(tmp_path)
    assert [m["id"] for m in found] == ["b1", "b2"]
    assert all(m["root"].is_dir() for m in found)


def test_discover_benchmarks_missing_dir():
    assert discover_benchmarks(tmp_path_nonexistent := __import__("pathlib").Path("/nope")) == []


def test_load_benchmark_sets_root(tmp_path):
    _manifest(tmp_path, "b1")
    m = load_benchmark("b1", tmp_path)
    assert m["id"] == "b1"
    assert m["root"].exists()


def test_ground_truth_tuples_normalizes(tmp_path):
    root = _manifest(tmp_path, "b1")
    m = load_benchmark("b1", tmp_path)
    gt = ground_truth_tuples(m)
    assert ("app.py", "login", "sqli") in gt
    assert ("app.py", "run", "command_injection") in gt


def test_ground_truth_skips_incomplete():
    assert ground_truth_tuples({"ground_truth": [{"file": "a", "func": "", "category": "x"}]}) == set()


def test_candidate_tuple_uses_target_func():
    t = candidate_tuple({"file": "src/..\\main.py", "func": "", "target_func": "go", "category": "cmdi"})
    assert t == ("src/../main.py", "go", "cmdi")


def test_candidate_tuple_defaults():
    assert candidate_tuple({}) == ("", "", "")


def test_benchmarks_dir_is_path():
    assert str(BENCHMARKS_DIR).endswith("benchmarks")