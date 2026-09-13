"""SQLAlchemy ORM models for the security auditor pipeline."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


class URNBase(Base):
    __abstract__ = True

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditStatus(str, enum.Enum):
    PENDING = "pending"
    INGESTING = "ingesting"
    ANALYZING = "analyzing"
    STATIC_ANALYSIS = "static_analysis"
    GRAPHING = "graphing"
    REASONING = "reasoning"
    VERIFYING = "verifying"
    PATCHING = "patching"
    TESTING = "testing"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class DiscoveryStage(str, enum.Enum):
    """How far a finding advanced through the evidence pipeline."""

    MULTI = "multi"


class VerificationStatus(str, enum.Enum):
    CONFIRMED = "confirmed"          # evidence + (dynamic) verification passed
    LIKELY = "likely"                # source controlled + tainted reach + sanitizers absent
    POSSIBLE = "possible"            # static-only candidate, not yet verified
    FALSE_POSITIVE = "false_positive"


class Confidence(str, enum.Enum):
    SUSPECTED = "suspected"
    SUPPORTED = "supported"
    REPRODUCED = "reproduced"
    PATCHED = "patched"


class TestOutcome(str, enum.Enum):
    PASSED = "passed"  # means test PASSES (i.e., the exploit succeeded / vuln reproduced)
    FAILED = "failed"  # test FAILS (i.e., behavior absent / patch blocked the exploit)


class Audit(URNBase):
    __tablename__ = "audits"

    name: Mapped[str] = mapped_column(String(255))
    repo_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    repo_branch: Mapped[str] = mapped_column(String(128), default="main")
    repo_path: Mapped[str] = mapped_column(String(2048))
    status: Mapped[AuditStatus] = mapped_column(
        Enum(AuditStatus, name="audit_status"), default=AuditStatus.PENDING
    )
    security_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    report_path: Mapped[str | None] = mapped_column(Text, nullable=True)

    findings: Mapped[list["SecurityFinding"]] = relationship(
        back_populates="audit", cascade="all, delete-orphan"
    )
    timeline_events: Mapped[list["TimelineEvent"]] = relationship(
        back_populates="audit", cascade="all, delete-orphan"
    )


class TimelineEvent(URNBase):
    __tablename__ = "timeline_events"

    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"))
    stage: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    audit: Mapped[Audit] = relationship(back_populates="timeline_events")


class SecurityFinding(URNBase):
    __tablename__ = "security_findings"

    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"))
    category: Mapped[str] = mapped_column(String(64))  # sqli|cmdi|path_traversal|xss|...
    cwe: Mapped[str] = mapped_column(String(16))
    cwe_name: Mapped[str] = mapped_column(String(255))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), default=Severity.LOW)
    title: Mapped[str] = mapped_column(String(1024))
    description: Mapped[str] = mapped_column(Text)
    confidence: Mapped[Confidence] = mapped_column(
        Enum(Confidence, name="confidence"), default=Confidence.SUSPECTED
    )
    verification_status: Mapped[VerificationStatus] = mapped_column(
        Enum(VerificationStatus, name="verification_status"),
        default=VerificationStatus.POSSIBLE,
    )
    affected_file: Mapped[str] = mapped_column(String(2048))
    affected_function: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    source: Mapped[str | None] = mapped_column(Text, nullable=True)
    sink: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    sink_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    has_patch: Mapped[bool] = mapped_column(Boolean, default=False)
    patch_verified: Mapped[bool] = mapped_column(Boolean, default=False)

    audit: Mapped[Audit] = relationship(back_populates="findings")
    source_sink_paths: Mapped[list["SourceSinkPath"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    verifications: Mapped[list["EvidenceVerification"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    patches: Mapped[list["Patch"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    test_cases: Mapped[list["SecurityTestCase"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class SourceSinkPath(URNBase):
    __tablename__ = "source_sink_paths"

    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id"))
    path_repr: Mapped[str] = mapped_column(Text)  # human readable A -> B -> C -> sink
    nodes: Mapped[list] = mapped_column(JSON, default=list)
    edges: Mapped[list] = mapped_column(JSON, default=list)

    finding: Mapped[SecurityFinding] = relationship(back_populates="source_sink_paths")


class EvidenceVerification(URNBase):
    __tablename__ = "evidence_verifications"

    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id"))
    classification: Mapped[VerificationStatus] = mapped_column(
        Enum(VerificationStatus, name="verification_status")
    )
    rationale: Mapped[str] = mapped_column(Text)
    checks: Mapped[dict] = mapped_column(JSON, default=dict)  # per-check pass/fail + notes

    finding: Mapped[SecurityFinding] = relationship(back_populates="verifications")


class Patch(URNBase):
    __tablename__ = "patches"

    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id"))
    diff: Mapped[str] = mapped_column(Text)  # unified diff
    before: Mapped[str] = mapped_column(Text)
    after: Mapped[str] = mapped_column(Text)
    applied: Mapped[bool] = mapped_column(Boolean, default=False)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    finding: Mapped[SecurityFinding] = relationship(back_populates="patches")


class SecurityTestCase(URNBase):
    __tablename__ = "security_test_cases"

    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id"))
    file_name: Mapped[str] = mapped_column(String(255))
    content: Mapped[str] = mapped_column(Text)
    result_on_original: Mapped[TestOutcome | None] = mapped_column(
        Enum(TestOutcome, name="test_outcome"), nullable=True
    )
    result_on_patched: Mapped[TestOutcome | None] = mapped_column(
        Enum(TestOutcome, name="test_outcome"), nullable=True
    )
    attempted: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    finding: Mapped[SecurityFinding] = relationship(back_populates="test_cases")


class VerificationRun(URNBase):
    """A sandboxed execution of a test / patch verification."""

    __tablename__ = "verification_runs"

    finding_id: Mapped[str | None] = mapped_column(ForeignKey("security_findings.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(64))  # security_test|existing_tests|patch_test|syntax_check
    sandbox_mode: Mapped[str] = mapped_column(String(32), default="local")
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout: Mapped[str | None] = mapped_column(Text, nullable=True)
    stderr: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    timeout: Mapped[bool] = mapped_column(Boolean, default=False)
    passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class EvaluationRun(URNBase):
    __tablename__ = "evaluation_runs"

    name: Mapped[str] = mapped_column(String(255))
    baseline: Mapped[str] = mapped_column(String(64), default="proposed")  # llm_only|static_only|proposed
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32), default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)

    results: Mapped[list["EvaluationResult"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class EvaluationResult(URNBase):
    __tablename__ = "evaluation_results"

    evaluation_run_id: Mapped[str] = mapped_column(ForeignKey("evaluation_runs.id"))
    sample_key: Mapped[str] = mapped_column(String(255))  # repo:vuln_category
    ground_truth_categories: Mapped[list] = mapped_column(JSON, default=list)
    true_positive_count: Mapped[int] = mapped_column(Integer, default=0)
    false_positive_count: Mapped[int] = mapped_column(Integer, default=0)
    false_negative_count: Mapped[int] = mapped_column(Integer, default=0)
    localized: Mapped[bool] = mapped_column(Boolean, default=False)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    patched: Mapped[bool] = mapped_column(Boolean, default=False)
    regression_passed: Mapped[bool] = mapped_column(Boolean, default=False)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    audit_id: Mapped[str | None] = mapped_column(ForeignKey("audits.id"), nullable=True)

    run: Mapped[EvaluationRun] = relationship(back_populates="results")


class AuditJob(URNBase):
    """Long-running job handle for the API / frontend."""

    __tablename__ = "audit_jobs"

    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"))
    task_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)