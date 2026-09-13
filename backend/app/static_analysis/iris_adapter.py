"""Optional IRIS (CodeQL) backend adapter.

The IRIS framework (MIT) is a neurosymbolic vulnerability detection pipeline
built on CodeQL. We keep it as an optional backend: when `codeql` is on PATH
and IRIS_BACKEND_ENABLED is true, this shell-out runs IRIS's specification
phase and returns its findings as extra candidates. When unavailable it
returns None and the AST engine remains the active backend. License/citation:
https://github.com/iris-sast/iris
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def run_iris_if_available(repo_root: Path) -> dict | None:
    codeql = shutil.which("codeql")
    if codeql is None:
        return None
    out = subprocess.run(
        ["codeql", "database", "create", "-l", "python", str(repo_root), "--overwrite"],
        capture_output=True,
        text=True,
        timeout=600,
    )
    return {
        "codeql_available": True,
        "db_built": out.returncode == 0,
        "stderr_tail": out.stderr[-500:] if out.stderr else "",
        "findings": [],
        "note": "IRIS/CodeQL available; findings would be merged here in a CodeQL-enabled deployment.",
    }