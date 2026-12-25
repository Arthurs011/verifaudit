from app.reporting.report import (
    build_summary,
    compute_score,
    render_markdown,
    severity_weight,
    write_report,
)

F = [
    {"verification_status": "confirmed", "severity": "critical", "category": "sqli",
     "cwe": "CWE-89", "cwe_name": "SQL Injection", "title": "SQLi", "confidence": 0.9,
     "affected_file": "app.py", "affected_function": "login", "source": "request.args",
     "sink": "cur.execute", "description": "x", "has_patch": True, "patch_verified": True,
     "paths": [{"path_repr": "a -> b"}]},
    {"verification_status": "likely", "severity": "high", "category": "xss", "title": "XSS",
     "cwe": "CWE-79", "cwe_name": "XSS", "confidence": 0.8, "affected_file": "a.py"},
    {"verification_status": "possible", "severity": "medium", "category": "cmdi", "title": "CMDI",
     "cwe": "CWE-78", "cwe_name": "CMDI", "confidence": 0.5, "affected_file": "b.py"},
    {"verification_status": "false_positive", "severity": "low", "category": "xss", "title": "FP",
     "cwe": "CWE-79", "cwe_name": "XSS", "confidence": 0.1, "affected_file": "c.py"},
]


def test_severity_weights():
    assert severity_weight("critical") == 25
    assert severity_weight("high") == 15
    assert severity_weight("medium") == 8
    assert severity_weight("low") == 3
    assert severity_weight("unknown") == 1


def test_compute_score_base_100():
    assert compute_score([], {"counts": {}}) == 100


def test_compute_score_penalizes_verified():
    summary = build_summary(F)
    score = compute_score(F, summary)
    assert score < 100
    assert score == 100 - 25 - 15 - 2  # confirmed(critical 25) + likely(high 15) + 2*possible


def test_build_summary_counts():
    s = build_summary(F)
    assert s["counts"]["confirmed"] == 1
    assert s["counts"]["likely"] == 1
    assert s["counts"]["possible"] == 1
    assert s["counts"]["false_positive"] == 1
    assert s["counts"]["patched"] == 1
    assert s["counts"]["verified"] == 1
    assert s["by_category"]["sqli"] == 1
    assert s["by_severity"]["critical"] == 1


def test_render_markdown_includes_sections():
    md = render_markdown("demo", "http://x", 57, build_summary(F), F)
    assert "# Security Audit Report — demo" in md
    assert "Security Score: 57/100" in md
    assert "SQLi" in md
    assert "CWE-89" in md
    assert "**Patch**:" in md
    assert "diff" in md
    assert "## Method" in md


def test_render_markdown_handles_empty():
    md = render_markdown("empty", None, 100, build_summary([]), [])
    assert "empty" in md


def test_write_report_monkeypatched_dir(tmp_path, monkeypatch):
    import app.reporting.report as rpt

    monkeypatch.setattr(rpt, "REPORT_DIR", tmp_path)
    p = write_report("demo", None, 90, build_summary([F[0]]), [F[0]])
    assert p.exists()
    assert "demo" in p.name
    assert "# Security Audit Report" in p.read_text()


def test_compute_score_caps_possible_penalty():
    noisy = [{"verification_status": "possible", "severity": "medium", "category": "xss"} for _ in range(55)]
    summary = build_summary(noisy)
    assert compute_score(noisy, summary) == 80


def test_render_markdown_handles_none_score():
    md = render_markdown("nonpy", None, None, build_summary([]), [])
    assert "Security Score: N/A" in md
