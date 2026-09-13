"""Pydantic schemas for the API surface."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class AuditCreate(BaseModel):
    repo_url: str | None = None
    branch: str = "main"


class FindingOut(BaseModel):
    id: str
    category: str
    cwe: str
    cwe_name: str
    severity: str
    title: str
    description: str
    confidence: str
    verification_status: str
    affected_file: str
    affected_function: str | None = None
    source: str | None = None
    sink: str | None = None
    source_snippet: str | None = None
    sink_snippet: str | None = None
    has_patch: bool = False
    patch_verified: bool = False


class SourceSinkPathOut(BaseModel):
    id: str
    path_repr: str
    nodes: list
    edges: list


class FindingDetailOut(FindingOut):
    source_sink_paths: list[SourceSinkPathOut] = []
    evidence: dict = {}
    verifications: list[dict] = []
    patches: list[dict] = []
    test_cases: list[dict] = []


class AuditOut(BaseModel):
    id: str
    name: str
    repo_url: str | None = None
    repo_branch: str
    status: str
    security_score: int | None = None
    summary: dict = {}
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime


class AuditTimeline(BaseModel):
    stage: str
    message: str
    detail: dict = {}
    at: datetime


class EvaluationRunOut(BaseModel):
    id: str
    name: str
    baseline: str
    status: str
    metrics: dict = {}
    started_at: datetime
    completed_at: datetime | None = None


class EvaluationResultOut(BaseModel):
    id: str
    sample_key: str
    ground_truth_categories: list = []
    true_positive_count: int = 0
    false_positive_count: int = 0
    false_negative_count: int = 0
    localized: bool = False
    verified: bool = False
    patched: bool = False
    regression_passed: bool = False
    duration_seconds: float | None = None
    detail: dict = {}