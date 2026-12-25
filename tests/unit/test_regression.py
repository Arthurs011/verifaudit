from app.verification.regression import (
    RegressionOutcome,
    SecurityRegressionRunner,
    _find_function_node,
    apply_patch_to_copy,
)
from tests.helpers import SQLI_SRC, modules_from_sources
from app.sandbox.runner import RunResult


def _outcome(original=None, reproduced=False, blocked=False):
    return RegressionOutcome(
        reproduced_on_original=reproduced,
        blocked_by_patch=blocked,
        original_run=original,
        patched_run=original,
    )


def test_dynamic_verified_none_when_untested():
    assert _outcome().dynamic_verified is None


def test_dynamic_verified_false_when_not_reproduced():
    assert _outcome(original=RunResult(0, "", "", 0.1), reproduced=False).dynamic_verified is False


def test_dynamic_verified_true_when_reproduced_and_blocked():
    assert _outcome(original=RunResult(0, "", "", 0.1), reproduced=True, blocked=True).dynamic_verified is True


def test_dynamic_verified_false_when_not_blocked():
    out = _outcome(original=RunResult(0, "", "", 0.1), reproduced=True, blocked=False)
    assert out.dynamic_verified is False


def test_find_function_node_returns_span():
    loc = _find_function_node(SQLI_SRC, "app.py", "login")
    assert loc is not None
    start, end, indent = loc
    assert start >= 1 and end >= start
    assert indent == ""


def test_find_function_node_missing_func():
    assert _find_function_node(SQLI_SRC, "app.py", "nope") is None


def test_find_function_node_syntax_error():
    assert _find_function_node("def broken(:\n", "x.py", "broken") is None


def test_find_function_node_class_method():
    src = "class A:\n    def m(self):\n        return 1\n"
    loc = _find_function_node(src, "x.py", "A.m")
    assert loc[0] == 2


def test_apply_patch_to_copy_replaces_function(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(SQLI_SRC)
    (repo / "other.py").write_text("pass")
    dest = tmp_path / "patched"
    ok = apply_patch_to_copy(repo, dest, "app.py", "login", "def login():\n    return None")
    assert ok
    patched = (dest / "app.py").read_text()
    assert "SELECT *" not in patched
    assert "return None" in patched
    assert (dest / "other.py").exists()
    assert not (dest / ".venv").exists()


def test_apply_patch_false_when_file_missing(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    ok = apply_patch_to_copy(repo, tmp_path / "patched", "missing.py", "login", "x")
    assert ok is False


def test_apply_patch_completes(tmp_path):
    repo = tmp_path / "repo2"
    repo.mkdir()
    (repo / "app.py").write_text("def a():\n    return 1\n\ndef b():\n    return a()\n")
    ok = apply_patch_to_copy(repo, tmp_path / "patched2", "app.py", "b", "def b():\n    return 2")
    assert ok
    assert "return 2" in (tmp_path / "patched2" / "app.py").read_text()


def test_security_regression_runner_reproduces_with_template(tmp_path):
    src = (
        "import sqlite3\n"
        "\n"
        "def f(user):\n"
        "    cur = sqlite3.connect('app.db').cursor()\n"
        "    cur.execute(\"SELECT * FROM users WHERE name = '\" + user + \"'\")\n"
    )
    (tmp_path / "app.py").write_text(src)
    modules, func_index = modules_from_sources({"app.py": src})
    model = type("M", (), {"path": "app.py", "functions": modules["app.py"]})()
    idx = type("Idx", (), {"files": {"app.py": model}, "function_index": func_index})()

    class FakeRunner:
        def run_python_script(self, script, cwd, **kw):
            return RunResult(exit_code=0, stdout="SECURITY_TEST_REPRODUCED", stderr="", duration_seconds=0.1)

    cand = {"file": "app.py", "func": "f", "target_func": "f", "category": "sqli",
            "source_expr": "request.args.get('x')", "sink_expr": "cur.execute(q)",
            "checks": {}, "cwe": "CWE-89"}
    runner = SecurityRegressionRunner(idx, tmp_path, runner=FakeRunner())
    out = runner.run_for_candidate(cand, patch_after=None)
    assert out.reproduced_on_original is True
    assert out.script is not None
    assert out.dynamic_verified is False


def test_run_result_timeout_flag():
    r = RunResult(exit_code=124, stdout="", stderr="", duration_seconds=1.0, timeout=True)
    assert r.timeout is True
    assert r.exit_code == 124


def test_dynamic_verified_none_when_skipped_missing_dep():
    out = RegressionOutcome(
        reproduced_on_original=False,
        original_run=RunResult(3, "SKIP: ModuleNotFoundError('flask')", "", 0.1),
        details={"skip_reason": "SKIP: ModuleNotFoundError('flask')"},
    )
    assert out.dynamic_verified is None
