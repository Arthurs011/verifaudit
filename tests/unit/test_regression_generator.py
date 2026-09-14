from app.agents.regression_test_generator import (
    MARKER,
    _first_param,
    _module_name,
    _request_field,
    build_security_test,
    generate_security_test,
    _by_template,
)
from tests.helpers import CMDI_SRC, FakeLLM, PARAM_SAFE_SRC, PT_SRC, SQLI_SRC, XSS_SRC, modules_from_sources


def _index_for(src):
    modules, func_index = modules_from_sources({"app.py": src})
    model = type("M", (), {"path": "app.py", "functions": modules["app.py"]})()
    idx = type("Idx", (), {"files": {"app.py": model}, "function_index": func_index})()
    return idx


def _sqli_candidate(func="login"):
    return {"file": "app.py", "func": func, "target_func": func, "category": "sqli",
            "source_expr": "x", "sink_expr": "y", "cwe": "CWE-89", "cwe_name": "SQL Injection", "checks": {}}


def test_build_security_test_sqli_contains_marker_and_payload():
    idx = _index_for(SQLI_SRC)
    script = build_security_test(_sqli_candidate(), idx)
    assert script is not None
    assert MARKER in script


def test_build_security_test_parameterized_covered_by_template():
    idx = _index_for(PARAM_SAFE_SRC)
    script = build_security_test(_sqli_candidate("login"), idx)
    assert script is not None  # template self-guards: marker only fires when payload unbound


def test_build_security_test_cmdi_script():
    idx = _index_for(CMDI_SRC)
    cand = {"file": "app.py", "func": "run", "target_func": "run", "category": "cmdi",
            "source_expr": "x", "cwe": "CWE-78", "cwe_name": "OS Command Injection"}
    script = build_security_test(cand, idx)
    assert script is not None
    assert MARKER in script


def test_build_security_test_path_traversal():
    idx = _index_for(PT_SRC)
    cand = {"file": "app.py", "func": "download", "target_func": "download", "category": "path_traversal",
            "source_expr": "x", "cwe": "CWE-22", "cwe_name": "Path Traversal"}
    script = build_security_test(cand, idx)
    assert script is not None
    assert MARKER in script


def test_build_security_test_xss():
    idx = _index_for(XSS_SRC)
    cand = {"file": "app.py", "func": "echo", "target_func": "echo", "category": "xss",
            "source_expr": "x", "cwe": "CWE-79", "cwe_name": "Cross-Site Scripting"}
    script = build_security_test(cand, idx)
    assert script is not None
    assert MARKER in script


def test_build_security_test_unsupported_returns_none():
    src = "def f():\n    return sqlalchemy.func().count()\n"
    idx = _index_for(src)
    script = build_security_test(_sqli_candidate("f"), idx)
    assert script is None


def test_module_name_normalization():
    assert _module_name("app.py") == "app"
    assert _module_name("src/main.py") == "src__main"
    assert _module_name("my-module.py") == "my_module"


def test_request_field_detection():
    assert _request_field("user = request.args.get('user')") == "user"
    assert _request_field("x = request.form['q']") == "q"
    assert _request_field("x = 1") is None


def test_first_param():
    assert _first_param("def f(cmd):\n    pass") == "cmd"
    assert _first_param("def f():\n    pass") == "value"


def test_generate_security_test_script_with_marker():
    idx = _index_for(SQLI_SRC)
    client = FakeLLM('{"script": "import os\\nprint(SECURITY_TEST_REPRODUCED)"}')
    script, feedback = generate_security_test(_sqli_candidate(), idx, client)
    assert script is not None
    assert MARKER in script
    assert feedback == ""


def test_generate_security_test_missing_marker_returns_feedback():
    idx = _index_for(SQLI_SRC)
    client = FakeLLM('{"script": "print(1)"}')
    script, feedback = generate_security_test(_sqli_candidate(), idx, client)
    assert script is None
    assert feedback


def test_generate_security_test_llm_error_returns_feedback():
    idx = _index_for(SQLI_SRC)

    class BoomLLM:
        total_tokens = 0

        def chat(self, *a, **k):
            raise RuntimeError("down")

    script, feedback = generate_security_test(_sqli_candidate(), idx, BoomLLM())
    assert script is None
    assert "LLM generation failed" in feedback


def test_by_template_applies_web_aware():
    out = _by_template("xss", XSS_SRC, "echo", "app.py")
    assert out is not None