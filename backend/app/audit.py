"""Full audit pipeline orchestration.

Stages run in order: ingest → analyze → static scan → security graph →
LLM reasoner → evidence verification → patch + regression test (sandbox) →
security report. Every stage persists to the DB so the dashboard reflects
real evidence as it accumulates.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from .agents.llm import LLMClient
from .agents.patch_generator import build_patch, generate_patch
from .agents.security_reasoner import reason_over_candidate
from .config import REPOS_DIR, get_settings
from .models import (
    Audit,
    AuditStatus,
    Confidence,
    EvidenceVerification,
    Patch,
    SecurityFinding,
    SecurityTestCase,
    Severity,
    SourceSinkPath,
    TestOutcome,
    VerificationRun,
    VerificationStatus,
)
from .repository.analyzer import scan_repo
from .repository.graph import build_security_graph
from .repository.ingest import IngestionError, ingest
from .reporting.report import build_summary, compute_score, write_report
from .sandbox.runner import SandboxRunner
from .static_analysis.js_scan import scan_js_ts_repo
from .static_analysis.run import run_static_scan
from .verification.evidence import verify_candidate
from .verification.regression import SecurityRegressionRunner


def _title(candidate: dict) -> str:
    name = candidate.get("cwe_name", "")
    fn = candidate.get("func") or candidate.get("target_func", "")
    return f"{name} in {candidate.get('file', '')}::{fn}"


def _description(candidate: dict, verdict) -> str:
    reason = getattr(verdict, "reason", "") or ""
    return (
        f"Static analysis found a candidate path where user-controlled input "
        f"({candidate.get('source_expr')}) flows to a dangerous sink "
        f"({candidate.get('sink_expr')}). Evidence check: {reason}"
    )


def _severity(candidate: dict) -> Severity:
    try:
        return Severity(candidate.get("severity", "low"))
    except ValueError:
        return Severity.LOW


def _log(audit: Audit, db: Session, stage: str, message: str, detail: dict | None = None) -> None:
    from .models import TimelineEvent

    db.add(TimelineEvent(audit_id=audit.id, stage=stage, message=message, detail=detail or {}))
    db.commit()


def run_audit(audit: Audit, db: Session, repo_url: str | None, branch: str) -> Audit:
    client = LLMClient()
    settings = get_settings()

    audit.status = AuditStatus.INGESTING
    audit.started_at = datetime.now(timezone.utc)
    db.commit()
    try:
        if not audit.repo_path or not Path(audit.repo_path).is_absolute():
            audit.repo_path = str(REPOS_DIR / audit.id / "repo")
        repo_path = Path(audit.repo_path)
        repo_path.parent.mkdir(parents=True, exist_ok=True)
        if repo_url == "(upload)":
            if not repo_path.is_dir():
                raise IngestionError(f"Uploaded workspace not found at {repo_path}")
            dest = repo_path
        else:
            dest = ingest(audit.id, repo_url, branch, repo_path)
        repo_path = dest
        audit.repo_path = str(repo_path)
        _log(audit, db, "ingest", f"Workspace prepared at {repo_path}")

        audit.status = AuditStatus.ANALYZING
        db.commit()
        index = scan_repo(repo_path)
        js_files, js_candidates = scan_js_ts_repo(repo_path)
        _log(
            audit,
            db,
            "analyze",
            f"Analyzed {len(index.files)} python files ({len(index.function_index)} functions) and {len(js_files)} JS/TS files",
        )

        audit.status = AuditStatus.STATIC_ANALYSIS
        db.commit()
        static = run_static_scan(index)
        py_candidates = static.get("candidates", [])
        candidates = py_candidates + js_candidates
        backend_label = static.get("backend") if not js_files else f"{static.get('backend')}+js_ts"
        _log(
            audit,
            db,
            "static_analysis",
            f"Static pass produced {len(candidates)} candidates ({len(py_candidates)} python, {len(js_candidates)} js/ts; backend={backend_label})",
            {"backend": backend_label, "iris": static.get("iris"), "js_ts_candidates": len(js_candidates)},
        )

        audit.status = AuditStatus.GRAPHING
        db.commit()
        graph = build_security_graph(index)
        graph_json = graph.finalize()
        stat = graph_json["statistics"]
        _log(audit, db, "graph", f"Built security graph: {stat.get('node_count')} nodes, "
                                 f"{stat.get('edge_count')} edges", stat)

        audit.status = AuditStatus.REASONING
        db.commit()
        findings: list[SecurityFinding] = []
        reg_runner = SecurityRegressionRunner(index, repo_path, SandboxRunner())

        for c in candidates:
            verdict = reason_over_candidate(c, index, client)
            ev = verify_candidate(c, verdict, index)
            finding = SecurityFinding(
                audit_id=audit.id,
                category=c.get("category", "other"),
                cwe=c.get("cwe", ""),
                cwe_name=c.get("cwe_name", ""),
                severity=_severity(c),
                title=_title(c),
                description=_description(c, verdict),
                confidence=_to_confidence(ev.classification),
                verification_status=_to_status(ev.classification),
                affected_file=c.get("file", ""),
                affected_function=c.get("func") or c.get("target_func", ""),
                source=c.get("source_expr"),
                sink=c.get("sink_expr"),
                source_snippet=c.get("source_snippet"),
                sink_snippet=c.get("sink_snippet"),
                evidence={"verdict": verdict.to_dict(), "static": c.get("evidence", {}), "checks": c.get("checks", {})},
            )
            db.add(finding)
            db.flush()
            db.add(SourceSinkPath(
                finding_id=finding.id,
                path_repr=c.get("path_repr", ""),
                nodes=[],
                edges=[],
            ))
            db.add(EvidenceVerification(
                finding_id=finding.id,
                classification=_to_status(ev.classification),
                rationale=ev.rationale,
                checks=ev.checks,
            ))
            findings.append(finding)

        db.commit()
        _log(audit, db, "reason", f"Reasoned over {len(candidates)} candidates; "
                                  f"{sum(1 for f in findings if f.verification_status != VerificationStatus.FALSE_POSITIVE)} kept")

        # Patch + regression for non-false-positive findings
        audit.status = AuditStatus.PATCHING
        db.commit()
        for f in findings:
            if f.verification_status == VerificationStatus.FALSE_POSITIVE:
                continue
            ev_static = (f.evidence or {}).get("checks") or {}
            if ev_static.get("language") == "js_ts":
                # Dynamic sandbox runner & deterministic patch templates are Python-only for now.
                continue
            if not settings.patch_enabled and not settings.verification_enabled:
                continue
            _log(audit, db, "patching", f"Generating fix + regression test for {f.cwe} in {f.affected_file}")
            try:
                patch = None
                if settings.patch_enabled:
                    pcand = {"file": f.affected_file, "func": f.affected_function or "", "cwe": f.cwe,
                             "cwe_name": f.cwe_name, "sink_expr": f.sink or "", "category": f.category}
                    patch = build_patch(pcand, index)
                    if patch is None:
                        patch = generate_patch(pcand, index, client)
                    if patch is not None:
                        db.add(Patch(finding_id=f.id, diff=patch.diff, before=patch.before, after=patch.after,
                                     description=patch.description))
                        f.has_patch = True
                        db.commit()

                if not settings.verification_enabled:
                    continue

                audit.status = AuditStatus.TESTING
                db.commit()
                outcome = reg_runner.run_for_candidate(
                    {"file": f.affected_file, "func": f.affected_function or f.affected_file,
                     "cwe": f.cwe, "cwe_name": f.cwe_name, "sink_expr": f.sink or "", "source_expr": f.source or "",
                     "category": f.category},
                    patch.after if patch is not None else None,
                    (patch.imports or None) if patch is not None else None,
                )
                if outcome.details.get("generation_errors"):
                    _log(audit, db, "testing", f"Regression test generation retried for {f.cwe}",
                         {"detail": outcome.details["generation_errors"][-1][:400]})
                if outcome.script:
                    db.add(SecurityTestCase(
                        finding_id=f.id,
                        file_name="security_regression.py",
                        content=outcome.script,
                        attempted=outcome.original_run is not None,
                        result_on_original=TestOutcome.PASSED if outcome.reproduced_on_original else (TestOutcome.FAILED if outcome.original_run is not None else None),
                        result_on_patched=TestOutcome.FAILED if outcome.blocked_by_patch else (TestOutcome.PASSED if (outcome.patched_run is not None and outcome.reproduced_on_original) else None),
                        notes=outcome.existing_run.exit_code if outcome.existing_run else None,
                    ))
                if outcome.original_run:
                    db.add(VerificationRun(finding_id=f.id, kind="security_test_original",
                                           sandbox_mode=outcome.original_run.mode, exit_code=outcome.original_run.exit_code,
                                           stdout=(outcome.original_run.stdout or "")[-2000:], stderr=(outcome.original_run.stderr or "")[-2000:],
                                           duration_seconds=outcome.original_run.duration_seconds, timeout=outcome.original_run.timeout,
                                           passed=outcome.reproduced_on_original))
                if outcome.patched_run:
                    db.add(VerificationRun(finding_id=f.id, kind="security_test_patched",
                                           sandbox_mode=outcome.patched_run.mode, exit_code=outcome.patched_run.exit_code,
                                           stdout=(outcome.patched_run.stdout or "")[-2000:], stderr=(outcome.patched_run.stderr or "")[-2000:],
                                           duration_seconds=outcome.patched_run.duration_seconds, timeout=outcome.patched_run.timeout,
                                           passed=outcome.blocked_by_patch))
                if outcome.existing_run:
                    db.add(VerificationRun(finding_id=f.id, kind="existing_tests_patched",
                                           sandbox_mode=outcome.existing_run.mode, exit_code=outcome.existing_run.exit_code,
                                           stdout=(outcome.existing_run.stdout or "")[-2000:], stderr=(outcome.existing_run.stderr or "")[-2000:],
                                           duration_seconds=outcome.existing_run.duration_seconds, timeout=outcome.existing_run.timeout,
                                           passed=outcome.existing_run.exit_code == 0))
                dynamic = outcome.dynamic_verified
                if dynamic is True and f.verification_status != VerificationStatus.FALSE_POSITIVE:
                    f.verification_status = VerificationStatus.CONFIRMED
                    f.confidence = Confidence.REPRODUCED
                    f.patch_verified = True
                    for p in f.patches:
                        p.verified = True
                elif dynamic is False and f.verification_status != VerificationStatus.FALSE_POSITIVE:
                    f.verification_status = VerificationStatus.FALSE_POSITIVE
                    f.confidence = Confidence.SUSPECTED
                    f.has_patch = False
                    f.patch_verified = False
                    for p in list(f.patches):
                        db.delete(p)
                    _log(audit, db, "verification", f"{f.cwe} flagged false positive: regression test did not reproduce")
                db.commit()
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                _log(audit, db, "patching", f"Patch/regression error for {f.cwe}: {exc}", {"detail": str(exc)})

        audit.status = AuditStatus.REPORTING
        db.commit()

        fdicts = [_finding_dict(f) for f in findings]
        summary = build_summary(fdicts)
        summary["python_files"] = len(index.files)
        summary["js_ts_files"] = len(js_files)
        summary["functions_indexed"] = len(index.function_index)
        if len(index.files) == 0 and len(js_files) == 0:
            summary["unsupported_reason"] = (
                "No Python (.py) or JavaScript/TypeScript (.js, .jsx, .ts, .tsx) source files were found. "
                "No security score was computed."
            )
            audit.security_score = None
        else:
            audit.security_score = compute_score(fdicts, summary)
        audit.summary = summary

        report_path = write_report(audit.name, repo_url, audit.security_score, summary, fdicts)
        audit.report_path = str(report_path)

        audit.status = AuditStatus.COMPLETED
        audit.completed_at = datetime.now(timezone.utc)
        db.commit()
        return audit
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        audit.status = AuditStatus.FAILED
        audit.error = str(exc)
        db.commit()
        return audit


def _to_confidence(classification: str) -> Confidence:
    mapping = {"confirmed": Confidence.REPRODUCED, "likely": Confidence.SUPPORTED,
               "possible": Confidence.SUSPECTED, "false_positive": Confidence.SUSPECTED}
    return mapping.get(classification, Confidence.SUSPECTED)


def _to_status(classification: str) -> VerificationStatus:
    mapping = {"confirmed": VerificationStatus.CONFIRMED, "likely": VerificationStatus.LIKELY,
               "possible": VerificationStatus.POSSIBLE, "false_positive": VerificationStatus.FALSE_POSITIVE}
    return mapping.get(classification, VerificationStatus.POSSIBLE)


def _finding_dict(f: SecurityFinding) -> dict:
    paths = [{"path_repr": p.path_repr} for p in f.source_sink_paths]
    patches = [{"diff": p.diff, "description": p.description, "verified": p.verified} for p in f.patches]
    return {
        "id": f.id,
        "category": f.category,
        "cwe": f.cwe,
        "cwe_name": f.cwe_name,
        "severity": f.severity.value,
        "title": f.title,
        "description": f.description,
        "verification_status": f.verification_status.value,
        "confidence": f.confidence.value,
        "affected_file": f.affected_file,
        "affected_function": f.affected_function,
        "source": f.source,
        "sink": f.sink,
        "source_snippet": f.source_snippet,
        "sink_snippet": f.sink_snippet,
        "has_patch": f.has_patch,
        "patch_verified": f.patch_verified,
        "paths": paths,
        "patch_diff": patches[0]["diff"] if patches else "",
    }