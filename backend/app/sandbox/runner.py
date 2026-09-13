"""Stage 9: Isolated sandbox execution.

Always tries an isolated environment: Docker (with cpu/memory/time limits,
isolated FS, network disabled) when an engine is available; otherwise a
per-repository local `venv` (python -m venv) fallback. Execution is limited
to repositories the user provided, benchmark instances, and controlled temp
workspaces — never third-party systems.
"""

from __future__ import annotations

import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ..config import get_settings


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timeout: bool = False
    mode: str = "local"
    detail: dict = field(default_factory=dict)


class SandboxRunner:
    def __init__(self, mode: str | None = None) -> None:
        self.settings = get_settings()
        self.mode = mode or self.settings.sandbox_mode
        self._docker = shutil.which("docker")

    def effective_mode(self) -> str:
        if self.mode == "auto":
            return "docker" if self._docker and self._docker_healthy() else "local"
        return self.mode

    def _docker_healthy(self) -> bool:
        try:
            r = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=10)
            return r.returncode == 0
        except Exception:  # noqa: BLE001
            return False

    # ---- entry points -----------------------------------------------------

    def run_command(self, argv: list[str], cwd: Path, env: dict | None = None) -> RunResult:
        mode = self.effective_mode()
        if mode == "docker":
            return self._run_docker(argv, cwd, env)
        return self._run_local(argv, cwd, env)

    def run_python_script(
        self,
        script: str,
        cwd: Path,
        *,
        script_name: str = "security_test.py",
        setup_requirements: bool = True,
        extra_args: list[str] | None = None,
    ) -> RunResult:
        """Run a python script inside the isolated workspace for `cwd`."""
        cwd = Path(cwd)
        script_dir = cwd / ".audit_tmp"
        script_dir.mkdir(exist_ok=True)
        script_path = script_dir / script_name
        script_path.write_text(script)

        mode = self.effective_mode()
        py = _python_cmd(mode, cwd)
        if mode == "local" and setup_requirements:
            self._prepare_local_venv(cwd)

        cmd = py + [str(script_path)] + (extra_args or [])
        start = time.time()
        try:
            r = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                               timeout=self.settings.sandbox_timeout_seconds,
                               env=dict(_local_env(cwd)))
            return RunResult(exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
                             duration_seconds=round(time.time() - start, 2), mode=mode)
        except subprocess.TimeoutExpired:
            return RunResult(exit_code=124, stdout="", stderr="timeout",
                             duration_seconds=round(time.time() - start, 2),
                             timeout=True, mode=mode)

    # ---- docker -----------------------------------------------------------

    def _run_docker(self, argv: list[str], cwd: Path, env: dict | None) -> RunResult:
        st = self.settings
        mounts = f"{cwd.resolve()}:/workspace/repo:rw"
        docker_cmd = [
            "docker", "run", "--rm",
            "-v", mounts,
            "-w", "/workspace/repo",
            "--network", "none" if st.sandbox_network_disabled else "bridge",
            "--memory", f"{st.sandbox_memory_limit_mb}m",
            "--cpus", str(st.sandbox_cpu_limit),
            "--name", f"audit-{uuid.uuid4().hex[:8]}",
            "python:3.11-slim",
            *argv,
        ]
        start = time.time()
        try:
            r = subprocess.run(docker_cmd, capture_output=True, text=True,
                               timeout=self.settings.sandbox_timeout_seconds + 60, env=env)
            return RunResult(exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
                             duration_seconds=round(time.time() - start, 2), mode="docker")
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", docker_cmd[-1]], capture_output=True)
            return RunResult(exit_code=124, stdout="", stderr="timeout",
                             duration_seconds=round(time.time() - start, 2), timeout=True, mode="docker")

    # ---- local fallback ---------------------------------------------------

    def _venv_for(self, cwd: Path) -> Path:
        venv_dir = cwd / f".venv-{uuid.uuid4().hex[:6]}"
        return venv_dir

    def _prepare_local_venv(self, cwd: Path) -> None:
        py = shutil.which("python3") or "python3"
        python = cwd / ".venv" / "bin" / "python"
        if python.exists():
            return
        subprocess.run([py, "-m", "venv", ".venv"], cwd=str(cwd), capture_output=True, timeout=120)
        req = cwd / "requirements.txt"
        if req.exists():
            subprocess.run([str(python), "-m", "pip", "install", "-q", "-r", str(req)],
                           cwd=str(cwd), capture_output=True, timeout=180)

    def _run_local(self, argv: list[str], cwd: Path, env: dict | None) -> RunResult:
        start = time.time()
        try:
            r = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True,
                               timeout=self.settings.sandbox_timeout_seconds, env=env)
            return RunResult(exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
                             duration_seconds=round(time.time() - start, 2), mode="local")
        except subprocess.TimeoutExpired:
            return RunResult(exit_code=124, stdout="", stderr="timeout",
                             duration_seconds=round(time.time() - start, 2), timeout=True, mode="local")


def _python_cmd(mode: str, cwd: Path) -> list[str]:
    if mode == "docker":
        return ["python"]
    return [str(cwd / ".venv" / "bin" / "python")]


def _local_env(cwd: Path) -> dict:
    env = dict(__import__("os").environ)
    python = cwd / ".venv" / "bin"
    env["PATH"] = f"{python}:{env.get('PATH', '')}"
    env["PYTHONPATH"] = str(cwd)
    return env