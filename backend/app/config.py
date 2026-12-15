"""Application configuration loaded from environment / .env file."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_ROOT.parent
FRONTEND_ROOT = PROJECT_ROOT / "frontend"
STORAGE_DIR = BACKEND_ROOT / "storage"
REPOS_DIR = STORAGE_DIR / "repos"
RESULTS_DIR = STORAGE_DIR / "results"
WORKSPACES_DIR = STORAGE_DIR / "workspaces"
REPORT_DIR = RESULTS_DIR / "reports"

REPO_WORKDIR = Path("/workspace/repo")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # LLM
    llm_base_url: str = "https://openrouter.ai/api/v1"
    llm_api_key: str = ""
    llm_model: str = "openai/gpt-4o-mini"

    # Database
    database_url: str = "sqlite:///./storage/security_auditor.db"

    # Sandbox
    sandbox_mode: str = "auto"  # auto | docker | local
    sandbox_timeout_seconds: int = 120
    sandbox_memory_limit_mb: int = 2048
    sandbox_cpu_limit: float = 1.0
    sandbox_pids_limit: int = 256
    sandbox_network_disabled: bool = True
    docker_image: str = "python:3.11-slim"

    # Ingestion
    max_repo_size_mb: int = 200
    max_upload_mb: int = 200
    max_ingest_files: int = 20000
    ingest_timeout_seconds: int = 600
    # Local directory paths as `repo_url` are only accepted when enabled.
    # Turned on by the evaluation CLI (trusted) and test harness; the REST
    # surface keeps it off to avoid arbitrary server-path disclosure.
    allow_local_repo_paths: bool = False

    # Static analysis
    iris_backend_enabled: bool = False

    # Pipeline
    max_source_sink_paths_per_category: int = 25
    verification_enabled: bool = True
    patch_enabled: bool = True
    regenerate_regression_max_attempts: int = 4

    # Auth (optional). When set, mutating/read endpoints require this key.
    api_key: str = ""

    def ensure_dirs(self) -> None:
        for d in (STORAGE_DIR, REPOS_DIR, RESULTS_DIR, WORKSPACES_DIR, REPORT_DIR):
            d.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    return s