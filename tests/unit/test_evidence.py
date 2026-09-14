from app.agents.security_reasoner import ReasonerVerdict
from app.repository.analyzer import RepoIndex
from app.verification.evidence import EvidenceResult, classify_final, verify_candidate


def _idx(fn_source="", func_name="login"):
    idx = RepoIndex(root=__import__("pathlib").Path("."))
    idx.function_index[func_name] = {"source": fn_source}
    return idx


def _verdict(vuln=True):
    return ReasonerVerdict(is_vulnerable=vuln, cwe="CWE-89", confidence=0.9, reason="r", evidence=[], raw="x")


def test_verify_confirmed_with_dynamic():
    cand = {"source_expr": "request.args.get('x')", "checks": {}, "sink_expr": "cur.execute(q)", "func": "login"}
    res = verify_candidate(cand, _verdict(), _idx(), dynamic_ok=True)
    assert res.classification == "confirmed"
    assert res.checks["user_input_control"]["pass"]
    assert res.checks["web_context"]["pass"]
    assert "dynamic security test reproduced" in res.rationale


def test_verify_likely_without_dynamic():
    cand = {"source_expr": "request.form['q']", "checks": {}, "func": "login"}
    res = verify_candidate(cand, _verdict(), _idx())
    assert res.classification == "likely"


def test_verify_false_positive_when_reasoner_says_no():
    cand = {"source_expr": "request.args.get('x')", "checks": {}, "func": "login"}
    res = verify_candidate(cand, _verdict(vuln=False), _idx())
    assert res.classification == "false_positive"


def test_verify_possible_when_source_not_http():
    cand = {"source_expr": "os.environ['X']", "checks": {}, "func": "internal"}
    res = verify_candidate(cand, _verdict(), _idx(func_name="internal"))
    assert res.classification == "possible"
    assert not res.checks["user_input_control"]["pass"]


def test_verify_parameterized_not_injectable():
    cand = {"source_expr": "request.args.get('x')", "checks": {"parameterized": True}, "func": "login"}
    res = verify_candidate(cand, _verdict(), _idx())
    assert res.classification == "possible"
    assert not res.checks["no_sanitization"]["pass"]


def test_verify_sanitized_candidate():
    cand = {"source_expr": "request.args.get('x')", "checks": {}, "sanitized": True, "func": "login"}
    res = verify_candidate(cand, _verdict(), _idx())
    assert res.classification == "possible"


def test_false_positive_classified_negative_by_dynamic():
    res = EvidenceResult(classification="likely", rationale="r", checks={})
    assert classify_final(res, False) == "false_positive"


def test_false_positive_not_overridden():
    res = EvidenceResult(classification="false_positive", rationale="r", checks={})
    assert classify_final(res, True) == "false_positive"


def test_evidence_to_dict():
    e = EvidenceResult(classification="likely", rationale="r", checks={"a": {"pass": True}})
    assert e.to_dict() == {"classification": "likely", "rationale": "r", "checks": {"a": {"pass": True}}}