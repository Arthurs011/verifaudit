from app.agents.security_reasoner import (
    ReasonerVerdict,
    _build_prompt,
    _fmt_checks,
    reason_over_candidate,
    snippet,
)
from tests.helpers import FakeLLM, SQLI_SRC, modules_from_sources


def _index():
    modules, func_index = modules_from_sources({"app.py": SQLI_SRC})
    return modules, func_index


def test_build_prompt_includes_candidate_context():
    _, func_index = _index()
    idx = type("Idx", (), {"function_index": func_index})()
    cand = {
        "category": "sqli", "cwe": "CWE-89", "cwe_name": "SQL Injection",
        "severity": "critical", "file": "app.py", "func": "login",
        "line": 7, "source_expr": "request.args.get('user')",
        "sink_expr": "cur.execute(query)", "path_repr": "a -> b", "checks": {},
    }
    prompt = _build_prompt(cand, idx)
    assert "sqli" in prompt
    assert "app.py" in prompt
    assert "login" in prompt
    assert "cur.execute(query)" in prompt


def test_reason_over_candidate_vulnerable():
    _, func_index = _index()
    idx = type("Idx", (), {"function_index": func_index})()
    client = FakeLLM('{"is_vulnerable": true, "cwe": "CWE-89", "confidence": 0.9, "reason": "taint", "evidence": [], "exploitable": true}')
    verdict = reason_over_candidate({"category": "sqli", "cwe": "CWE-89", "line": 1}, idx, client)
    assert verdict.is_vulnerable is True
    assert verdict.cwe == "CWE-89"
    assert verdict.confidence == 0.9


def test_reason_over_candidate_not_vulnerable():
    _, func_index = _index()
    idx = type("Idx", (), {"function_index": func_index})()
    client = FakeLLM('{"is_vulnerable": false, "cwe": "", "confidence": 0.1, "reason": "safe", "evidence": [], "exploitable": false}')
    verdict = reason_over_candidate({}, idx, client)
    assert verdict.is_vulnerable is False


def test_reason_over_candidate_keeps_candidate_on_llm_error():
    _, func_index = _index()
    idx = type("Idx", (), {"function_index": func_index})()

    class BoomLLM:
        total_tokens = 0

        def chat(self, *a, **k):
            raise RuntimeError("down")

    verdict = reason_over_candidate({"category": "sqli", "cwe": "CWE-89"}, idx, BoomLLM())
    assert verdict.is_vulnerable is True
    assert "reasoner unavailable" in verdict.reason


def test_reasoner_verdict_to_dict():
    v = ReasonerVerdict(is_vulnerable=True, cwe="CWE-89", confidence=0.8, reason="r", evidence=["e"], raw="x" * 5000)
    d = v.to_dict()
    assert d["is_vulnerable"] is True
    assert len(d["raw"]) <= 2000


def test_snippet_short_context_unmodified():
    ctx = "a\nb\nc\n"
    assert snippet("expr", ctx, 100) == ctx


def test_snippet_sliding_window_long():
    ctx = "\n".join(str(i) for i in range(20))
    out = snippet("expr", ctx, 5)
    assert len(out.splitlines()) <= 6


def test_fmt_checks_empty_and_populated():
    assert _fmt_checks({}) == "none recorded"
    assert "shell_flag" in _fmt_checks({"shell_flag": True})


def test_reasoner_skips_network_when_api_key_empty(monkeypatch):
    import httpx
    from app.agents.llm import LLMClient
    from app.config import Settings

    def boom(*a, **k):
        raise AssertionError("httpx.post must not be called when API key is empty")

    monkeypatch.setattr(httpx, "post", boom)
    _, func_index = _index()
    idx = type("Idx", (), {"function_index": func_index})()
    client = LLMClient(Settings(llm_api_key=""))
    verdict = reason_over_candidate({"category": "sqli", "cwe": "CWE-89", "line": 1}, idx, client)
    assert verdict.is_vulnerable is True
    assert "not configured" in verdict.reason
