from app.models import (
    Audit,
    AuditStatus,
    Confidence,
    EvaluationResult,
    EvaluationRun,
    Patch,
    SecurityFinding,
    VerificationStatus,
)
from app.database import SessionLocal


def _seed(db) -> tuple[Audit, SecurityFinding]:
    audit = Audit(
        name="t", repo_path="/tmp/repo", repo_url="https://example.invalid/x",
        status=AuditStatus.PENDING,
    )
    db.add(audit)
    db.commit()
    finding = SecurityFinding(
        audit_id=audit.id, category="sqli", cwe="CWE-89", cwe_name="SQL Injection",
        title="SQLi in login", description="d", confidence=Confidence.SUPPORTED,
        verification_status=VerificationStatus.LIKELY, affected_file="app.py",
        affected_function="login",
    )
    audit.findings.append(finding)
    finding.patches.append(Patch(diff="d", before="b", after="a", applied=False, verified=False))
    db.add(finding)
    db.commit()
    db.refresh(audit)
    return audit, finding


def test_audit_roundtrip(db_session):
    audit, finding = _seed(db_session)
    assert audit.id
    assert audit.status == AuditStatus.PENDING
    assert len(finding.patches) == 1
    assert finding.audit_id == audit.id


def test_finding_defaults_drop_to_enum_members(db_session):
    _, finding = _seed(db_session)
    assert finding.severity.value == "low"
    assert finding.verification_status.value == "likely"


def test_cascade_delete_removes_children(db_session):
    audit, finding = _seed(db_session)
    finding_id = finding.id
    db_session.delete(audit)
    db_session.commit()
    assert db_session.get(SecurityFinding, finding_id) is None


def test_timeline_events_on_audit(db_session):
    audit = Audit(name="t2", repo_path="/tmp/repo")
    audit.timeline_events = [__import__("app.models", fromlist=["TimelineEvent"]).TimelineEvent(stage="analyzing", message="m")]
    db_session.add(audit)
    db_session.commit()
    assert len(db_session.get(Audit, audit.id).timeline_events) == 1


def test_evaluation_models_roundtrip(db_session):
    run = EvaluationRun(name="eval", status="running")
    run.results.append(EvaluationResult(sample_key="r:sqli", ground_truth_categories=["sqli"]))
    db_session.add(run)
    db_session.commit()
    loaded = db_session.get(EvaluationRun, run.id)
    assert loaded.metrics == {}
    assert loaded.results[0].sample_key == "r:sqli"