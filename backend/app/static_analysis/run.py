"""Static analysis orchestration for one repository.

Produces candidate taint paths from the AST engine and, optionally, from IRIS
(CodeQL backend) when available. Both feed Stage 4 (LLM reasoner).
"""

from __future__ import annotations

from ..config import get_settings
from ..repository.analyzer import RepoIndex
from .iris_adapter import run_iris_if_available
from .taint import scan_repo


def run_static_scan(index: RepoIndex) -> dict:
    """Return {'candidates': [...], 'backend': 'ast'|'iris'|'ast+iris', 'iris': {...}}."""
    modules = {rel: {**model.functions, "__source__": model.source} for rel, model in index.files.items()}
    candidates = scan_repo(modules, index.function_index)
    result: dict = {"candidates": candidates, "backend": "ast", "iris": None}

    settings = get_settings()
    if settings.iris_backend_enabled:
        iris_out = run_iris_if_available(index.root)
        if iris_out is not None:
            result["iris"] = iris_out
            result["backend"] = "ast+iris"

    return result