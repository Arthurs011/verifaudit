"""REST API routes for the security auditor."""

from __future__ import annotations

import threading
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from sqlalchemy.orm import Session

from ..audit import run_audit
from ..config import REPOS_DIR, get_settings
from ..database import SessionLocal
from ..models import Audit, AuditStatus, SecurityFinding
from ..repository.ingest import IngestionError, ingest_zip
from ..schemas import AuditCreate, AuditOut, FindingOut, AuditTimeline
from .auth import require_api_key

router = APIRouter()


def _db() -> Session:
    return SessionLocal()


def _read_upload(file: UploadFile) -> bytes:
    """Read the upload body with a hard cap (never trust client headers)."""
    limit = get_settings().max_upload_mb * 1024 * 1024
    chunks = []
    total = 0
    while True:
        chunk = file.file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail=f"Upload exceeds {get_settings().max_upload_mb} MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _background(audit_id: str, url: str, branch: str) -> None:
    db = SessionLocal()
    audit = db.get(Audit, audit_id)
    if audit:
        run_audit(audit, db, url, branch)
    db.close()


@router.post("/api/audits")
def create_audit(body: AuditCreate, _: None = Depends(require_api_key)) -> dict:
    import uuid
    db = SessionLocal()
    try:
        audit_id = uuid.uuid4().hex
        audit = Audit(
            id=audit_id,
            name=f"audit-{audit_id[:8]}",
            repo_url=body.repo_url,
            repo_branch=body.branch,
            repo_path=str(REPOS_DIR / audit_id / "repo"),
            status=AuditStatus.PENDING,
        )
        db.add(audit)
        db.commit()
        threading.Thread(target=_background, args=(audit.id, body.repo_url, body.branch), daemon=True).start()
        return {"id": audit.id, "status": audit.status.value}
    finally:
        db.close()


@router.post("/api/audits/upload")
def upload_audit(file: UploadFile, branch: str = "main", _: None = Depends(require_api_key)) -> dict:
    import uuid
    db = SessionLocal()
    try:
        audit_id = uuid.uuid4().hex
        content = _read_upload(file)
        repo_path = REPOS_DIR / audit_id / "repo"
        ingest_zip(audit_id, content, repo_path)
        audit = Audit(
            id=audit_id,
            name=f"audit-{audit_id[:8]}",
            repo_url="(upload)",
            repo_branch=branch,
            repo_path=str(repo_path),
            status=AuditStatus.PENDING,
        )
        db.add(audit)
        db.commit()
        threading.Thread(target=_background, args=(audit.id, "(upload)", branch), daemon=True).start()
        return {"id": audit.id, "status": audit.status.value}
    except IngestionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        db.close()


@router.get("/api/audits")
def list_audits(limit: int = 50) -> list[dict]:
    db = SessionLocal()
    try:
        rows = db.query(Audit).order_by(Audit.created_at.desc()).limit(limit).all()
        return [AuditOut.model_validate(r, from_attributes=True).model_dump() for r in rows]
    finally:
        db.close()


@router.get("/api/audits/{audit_id}")
def get_audit(audit_id: str) -> dict:
    db = SessionLocal()
    try:
        a = db.get(Audit, audit_id)
        if not a:
            raise HTTPException(status_code=404, detail="Audit not found")
        return AuditOut.model_validate(a, from_attributes=True).model_dump()
    finally:
        db.close()


@router.get("/api/audits/{audit_id}/timeline")
def get_timeline(audit_id: str) -> list[dict]:
    db = SessionLocal()
    try:
        a = db.get(Audit, audit_id)
        if not a:
            raise HTTPException(status_code=404, detail="Audit not found")
        events = a.timeline_events
        return [AuditTimeline.model_validate(e, from_attributes=True).model_dump() for e in sorted(events, key=lambda e: e.at)]
    finally:
        db.close()


@router.get("/api/audits/{audit_id}/findings")
def list_findings(audit_id: str) -> list[dict]:
    db = SessionLocal()
    try:
        a = db.get(Audit, audit_id)
        if not a:
            raise HTTPException(status_code=404, detail="Audit not found")
        return [FindingOut.model_validate(f, from_attributes=True).model_dump() for f in a.findings]
    finally:
        db.close()


@router.get("/api/audits/{audit_id}/findings/{finding_id}")
def get_finding(audit_id: str, finding_id: str) -> dict:
    db = SessionLocal()
    try:
        f = db.get(SecurityFinding, finding_id)
        if not f or f.audit_id != audit_id:
            raise HTTPException(status_code=404, detail="Finding not found")
        base = FindingOut.model_validate(f, from_attributes=True).model_dump()
        base["evidence"] = f.evidence or {}
        base["source_sink_paths"] = [{"id": p.id, "path_repr": p.path_repr, "nodes": p.nodes, "edges": p.edges} for p in f.source_sink_paths]
        base["verifications"] = [{"id": v.id, "classification": v.classification.value, "rationale": v.rationale, "checks": v.checks} for v in f.verifications]
        base["patches"] = [{"id": p.id, "diff": p.diff, "before": p.before, "after": p.after, "verified": p.verified, "description": p.description} for p in f.patches]
        base["test_cases"] = [{"id": t.id, "file_name": t.file_name, "content": t.content, "result_on_original": t.result_on_original.value if t.result_on_original else None, "result_on_patched": t.result_on_patched.value if t.result_on_patched else None, "attempted": t.attempted} for t in f.test_cases]
        return base
    finally:
        db.close()


@router.get("/api/audits/{audit_id}/report")
def get_report(audit_id: str) -> dict:
    db = SessionLocal()
    try:
        a = db.get(Audit, audit_id)
        if not a:
            raise HTTPException(status_code=404, detail="Audit not found")
        if a.report_path and Path(a.report_path).exists():
            return {"markdown": Path(a.report_path).read_text()}
        return {"markdown": "# Report pending\n"}
    finally:
        db.close()


@router.get("/api/audits/{audit_id}/export")
def export_audit(audit_id: str) -> dict:
    db = SessionLocal()
    try:
        a = db.get(Audit, audit_id)
        if not a:
            raise HTTPException(status_code=404, detail="Audit not found")
        findings = []
        for f in a.findings:
            item = FindingOut.model_validate(f, from_attributes=True).model_dump()
            item["evidence"] = f.evidence or {}
            item["verifications"] = [{"id": v.id, "classification": v.classification.value, "rationale": v.rationale, "checks": v.checks} for v in f.verifications]
            item["patches"] = [{"id": p.id, "diff": p.diff, "before": p.before, "after": p.after, "verified": p.verified, "description": p.description} for p in f.patches]
            findings.append(item)
        md = Path(a.report_path).read_text() if a.report_path and Path(a.report_path).exists() else "# Report pending\n"
        return {"audit": AuditOut.model_validate(a, from_attributes=True).model_dump(), "findings": findings, "report_markdown": md}
    finally:
        db.close()


@router.get("/api/evaluations/latest")
def latest_evaluation() -> dict:
    """Return the most recent evaluation report (a parsed eval_*.json) or a 404."""
    here = Path(__file__).resolve().parent.parent.parent  # backend/
    candidates = [
        here / "storage" / "results" / "evaluation",
        here.parent / "storage" / "results" / "evaluation",
    ]
    files = sorted({f for base in candidates for f in base.glob("eval_*.json")}, key=lambda p: p.stat().st_mtime)
    if not files:
        raise HTTPException(status_code=404, detail="No evaluation report found yet")
    import json
    return json.loads(files[-1].read_text())