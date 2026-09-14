from app.agents.patch_generator import Patch, build_patch, generate_patch
from tests.helpers import CMDI_SRC, FakeLLM, PT_SRC, SQLI_SRC, XSS_SRC, modules_from_sources


def _index_for(src):
    modules, func_index = modules_from_sources({"app.py": src})
    model = type("M", (), {"path": "app.py", "functions": modules["app.py"]})()
    idx = type("Idx", (), {"files": {"app.py": model}, "function_index": func_index})()
    return idx


def test_build_patch_sqli_parameterizes():
    idx = _index_for(SQLI_SRC)
    patch = build_patch({"file": "app.py", "func": "login", "category": "sqli"}, idx)
    assert patch is not None
    assert "?" in patch.after
    assert "execute(query, (user,))" in patch.after
    assert patch.imports == []


def test_build_patch_cmdi_os_shlex_quotes():
    idx = _index_for(CMDI_SRC)
    patch = build_patch({"file": "app.py", "func": "run", "category": "cmdi"}, idx)
    assert patch is not None
    assert "shlex.quote" in patch.after
    assert "import shlex" in patch.imports


def test_build_patch_path_traversal_basename():
    idx = _index_for(PT_SRC)
    patch = build_patch({"file": "app.py", "func": "download", "category": "path_traversal"}, idx)
    assert patch is not None
    assert "os.path.basename" in patch.after
    assert "import os" in patch.imports


def test_build_patch_xss_escapes():
    idx = _index_for(XSS_SRC)
    patch = build_patch({"file": "app.py", "func": "echo", "category": "xss"}, idx)
    assert patch is not None
    assert "html.escape" in patch.after
    assert "import html" in patch.imports


def test_build_patch_unsupported_category_returns_none(tmp_path):
    idx = _index_for("def ok():\n    return 1\n")
    assert build_patch({"file": "app.py", "func": "ok", "category": "unknown"}, idx) is None


def test_build_patch_missing_function_returns_none(tmp_path):
    idx = _index_for(SQLI_SRC)
    assert build_patch({"file": "app.py", "func": "not_here", "category": "sqli"}, idx) is None


def test_patch_diff_contains_before_after(tmp_path):
    idx = _index_for(SQLI_SRC)
    patch = build_patch({"file": "app.py", "func": "login", "category": "sqli"}, idx)
    assert "--- app.py" in patch.diff
    assert "+" in patch.diff
    assert "-" in patch.diff
    assert any(line.startswith("+") and "execute(query, (user,))" in line for line in patch.diff.splitlines())


def test_generate_patch_uses_llm_when_no_template():
    idx = _index_for("def f():\n    return 1\n")
    client = FakeLLM(r'{"after_code": "def f():\n    return 2\n"}')
    patch = generate_patch({"file": "app.py", "func": "f", "category": "unknown", "sink_expr": ""}, idx, client)
    assert patch is not None
    assert "f" in patch.after


def test_generate_patch_invalid_llm_returns_none():
    idx = _index_for(SQLI_SRC)
    client = FakeLLM("not json")
    assert generate_patch({"file": "app.py", "func": "login", "category": "sqli", "sink_expr": ""}, idx, client) is None


def test_patch_to_dict():
    p = Patch(diff="d", before="b", after="a", description="desc")
    d = p.to_dict()
    assert d == {"diff": "d", "before": "b", "after": "a", "description": "desc"}