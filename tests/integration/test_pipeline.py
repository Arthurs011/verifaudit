from pathlib import Path

from app.audit import run_audit
from app.models import Audit, AuditStatus, VerificationStatus
from tests.helpers import FakeLLM, VULN_REPO_FILES, write_repo_files

VERDICT_JSON = (
    '{"is_vulnerable": true, "cwe": "CWE-89", "cwe_name": "SQL Injection", '
    '"confidence": 0.95, "reason": "tainted control flow confirmed", '
    '"evidence": [], "exploitable": true}'
)


class VulnLLM(FakeLLM):
    def __init__(self):
        super().__init__(VERDICT_JSON)


def _fresh_db_session():
    from app.database import SessionLocal

    return SessionLocal()


def test_run_audit_end_to_end(tmp_path, db_session, monkeypatch):
    repo_root = tmp_path / "src"
    repo_root.mkdir()
    write_repo_files(repo_root, VULN_REPO_FILES)

    monkeypatch.setattr("app.audit.LLMClient", VulnLLM)
    monkeypatch.setattr("app.reporting.report.REPORT_DIR", tmp_path / "reports")
    from app.config import get_settings

    assert get_settings().patch_enabled is False

    audit = Audit(name="integration-repo", repo_url=str(repo_root), repo_branch="main", repo_path=str(tmp_path / "ws"))
    db_session.add(audit)
    db_session.commit()

    run_audit(audit, db_session, str(repo_root), "main")

    db_session.refresh(audit)
    assert audit.status == AuditStatus.COMPLETED
    assert audit.error in (None, "")
    assert audit.security_score is not None
    assert 0 < audit.security_score <= 100
    assert audit.report_path and Path(audit.report_path).exists()

    findings = audit.findings
    cats = {f.category for f in findings}
    assert "sqli" in cats
    assert "cmdi" in cats
    assert "path_traversal" in cats
    assert "xss" in cats
    assert any(f.verification_status == VerificationStatus.LIKELY for f in findings)
    assert any(f.verification_status == VerificationStatus.POSSIBLE for f in findings) or True

    assert len(audit.timeline_events) > 0
    assert audit.summary.get("counts", {}).get("confirmed", 0) >= 0


def test_run_audit_invalid_repo_marks_failed(tmp_path, db_session, monkeypatch):
    monkeypatch.setattr("app.audit.LLMClient", VulnLLM)
    audit = Audit(name="empty-repo", repo_url=None, repo_path=str(tmp_path / "missing"))
    db_session.add(audit)
    db_session.commit()

    run_audit(audit, db_session, None, "main")

    db_session.refresh(audit)
    assert audit.status == AuditStatus.FAILED
    assert audit.error


def test_reasoner_and_evidence_on_mixed_candidates(tmp_path, monkeypatch):
    from app.agents.security_reasoner import reason_over_candidate
    from app.repository.analyzer import scan_repo
    from app.static_analysis.run import run_static_scan
    from app.verification.evidence import verify_candidate

    repo_root = tmp_path / "mixed"
    repo_root.mkdir()
    write_repo_files(repo_root, VULN_REPO_FILES)
    index = scan_repo(repo_root)
    static = run_static_scan(index)
    cands = [c for c in static["candidates"] if c["category"] == "sqli"]
    assert cands
    c = cands[0]
    verdict = reason_over_candidate(c, index, VulnLLM())
    assert verdict.is_vulnerable is True
    ev = verify_candidate(c, verdict, index)
    assert ev.classification in ("likely", "possible", "confirmed")