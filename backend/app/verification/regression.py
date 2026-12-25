"""Stage 8: Dynamic security regression + patch verification.

Pipeline per finding:
  1. generate a security regression test (LLM)
  2. run it against the ORIGINAL workspace  → expect "reproduced"
  3. apply the generated patch to an isolated copy
  4. run the test against the PATCHED copy   → expect "blocked"
  5. run the repo's existing tests on the patched copy (no regressions)
Everything executes in the stage-9 sandbox (Docker or local venv).
"""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..agents.regression_test_generator import (
    MARKER,
    build_security_test,
    feedback_from_run,
    generate_security_test,
)
from ..config import get_settings
from ..repository.analyzer import RepoIndex
from ..sandbox.runner import RunResult, SandboxRunner


@dataclass
class RegressionOutcome:
    reproduced_on_original: bool = False
    blocked_by_patch: bool = False
    existing_tests_passed: bool | None = None
    script: str = ""
    original_run: RunResult | None = None
    patched_run: RunResult | None = None
    existing_run: RunResult | None = None
    details: dict = field(default_factory=dict)

    @property
    def dynamic_verified(self) -> bool | None:
        """True: vuln reproduced then blocked by patch (fully verified).
        False: ran cleanly and could not reproduce on original.
        None: not attempted or skipped (e.g. missing runtime dependency)."""
        if self.original_run is None:
            return None
        if not self.reproduced_on_original:
            if self.details.get("skip_reason") or self.original_run.exit_code == 3:
                return None
            return False
        return self.blocked_by_patch


def _find_function_node(source: str, file_path: str, func: str) -> tuple[int, int, str] | None:
    """Return (start_line, end_line, indent_prefix) for the function in `source`."""
    import ast

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    parts = func.split(".")
    wanted = parts[-1]
    target_class = parts[-2] if len(parts) > 1 else None

    def find_in(body, klass: str | None):
        for node in body:
            if isinstance(node, ast.ClassDef) and klass is None:
                continue
            if isinstance(node, ast.ClassDef) and klass is not None and node.name == klass:
                r = find_in(node.body, None)
                if r:
                    return r
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == wanted and klass is None:
                lines = source.splitlines()
                first = lines[node.lineno - 1]
                indent = first[: len(first) - len(first.lstrip())]
                return (node.lineno, node.end_lineno or node.lineno, indent)
        return None

    return find_in(tree.body, target_class)


def apply_patch_to_copy(repo_path: Path, dest: Path, file_path: str, func: str, after_code: str, imports: list[str] | None = None) -> bool:
    """Copy `repo_path` into `dest` and replace the function body with the patch."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(repo_path, dest, ignore=shutil.ignore_patterns(".venv", ".audit_tmp", "__pycache__", ".git"))
    target = dest / file_path
    if not target.exists():
        return False
    source = target.read_text()
    loc = _find_function_node(source, str(target), func)
    if loc is None and "." in func:
        loc = _find_function_node(source, str(target), func.rsplit(".", 1)[-1])
    if loc is None:
        return False
    start, end, indent = loc
    after_lines = [line if (not line.strip() or line.startswith(indent)) else indent + line for line in after_code.splitlines()]
    lines = source.splitlines()
    new_lines = lines[: start - 1] + after_lines + lines[end:]
    source = "\n".join(new_lines)

    if imports:
        for imp in imports:
            if imp.split(" as ")[0].strip() not in source.splitlines()[0] and imp not in source.splitlines()[0]:
                # find last existing import line in the patched file
                patched_lines = source.splitlines()
                last_import = 0
                for i, ln in enumerate(patched_lines):
                    stripped = ln.strip()
                    if stripped.startswith("import ") or stripped.startswith("from "):
                        last_import = i + 1
                patched_lines.insert(last_import, imp)
                source = "\n".join(patched_lines)
    target.write_text(source)
    return True


def _marker_present(run: RunResult) -> bool:
    return MARKER in (run.stdout or "")


def _existing_test_command(workspace: Path) -> list[str]:
    tests = [p for p in (workspace / "tests").rglob("test_*.py")] if (workspace / "tests").exists() else []
    tests += list(workspace.rglob("test_*.py"))
    return ["python", "-m", "pytest", "-q"] if tests else []


class SecurityRegressionRunner:
    def __init__(self, index: RepoIndex, workspace: Path, runner: SandboxRunner | None = None):
        self.index = index
        self.workspace = Path(workspace)
        self.runner = runner or SandboxRunner()
        self.settings = get_settings()

    def _run(self, script: str) -> RunResult:
        return self.runner.run_python_script(script, self.workspace, setup_requirements=True)

    def run_for_candidate(
        self,
        candidate: dict,
        patch_after: str | None,
        patch_imports: list[str] | None = None,
    ) -> RegressionOutcome:
        out = RegressionOutcome()
        self._patch_imports = patch_imports or []
        attempts = max(1, self.settings.regenerate_regression_max_attempts)

        # Tier 1: deterministic template (reproducible, no LLM).
        tpl = build_security_test(candidate, self.index)
        if tpl is not None:
            run = self._run(tpl)
            out.script, out.original_run = tpl, run
            out.reproduced_on_original = _marker_present(run)
            if run.timeout:
                out.details["timeout"] = True
            elif not out.reproduced_on_original and run.exit_code == 3:
                out.details["skip_reason"] = (run.stdout or "")[-500:]
            else:
                return self._verify_patch(candidate, patch_after, out)

        # Tier 2: LLM-generated samples (only when no template applies).
        last_script = None
        failed_attempts = 0
        for attempt in range(1, attempts + 1):
            candidate.pop("_regression_feedback", None)
            script, fb = generate_security_test(candidate, self.index)
            if script is None:
                out.details.setdefault("generation_errors", []).append(fb)
                failed_attempts += 1
                time.sleep(2.0 * failed_attempts)  # spread out requests under rate limits
                continue
            last_script = script
            run = self._run(script)
            if run.timeout:
                out.details.setdefault("timeouts", []).append(run.timeout)
                continue
            if _marker_present(run):
                out.script, out.original_run = script, run
                out.reproduced_on_original = True
                break
            if run.exit_code == 3:
                out.details["skip_reason"] = (run.stdout or "")[-500:]
                candidate["_regression_feedback"] = feedback_from_run(run.stdout, run.stderr)

        if not out.reproduced_on_original:
            out.script = out.script or last_script
            return out
        return self._verify_patch(candidate, patch_after, out)

    def _verify_patch(
        self, candidate: dict, patch_after: str | None, out: RegressionOutcome
    ) -> RegressionOutcome:
        func = candidate.get("func", "") or candidate.get("target_func", "")
        if patch_after and out.reproduced_on_original:
            src = candidate.get("file", "")
            patched_ws = self.workspace.parent / f"{self.workspace.name}-patched"
            if apply_patch_to_copy(self.workspace, patched_ws, src, func, patch_after, self._patch_imports) and out.script:
                p_run = self.runner.run_python_script(out.script, patched_ws, setup_requirements=True)
                out.patched_run = p_run
                out.blocked_by_patch = not _marker_present(p_run)
                if out.blocked_by_patch:
                    cmd = _existing_test_command(patched_ws) or []
                    if cmd:
                        ex = self.runner.run_command(["python", "-m", "pytest", "-q"], patched_ws)
                        out.existing_run = ex
                        out.existing_tests_passed = ex.exit_code == 0
        return out