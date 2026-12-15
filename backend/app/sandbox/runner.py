"""Stage 9: Isolated sandbox execution.

Always tries an isolated environment: Docker (with cpu/memory/time limits,
isolated FS, network disabled) when an engine is available; otherwise a
per-repository local `venv` (python -m venv) fallback. Execution is limited
to repositories the user provided, benchmark instances, and controlled temp
workspaces — never third-party systems.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ..config import REPO_WORKDIR, get_settings

try:  # POSIX only; rlimits unavailable on some platforms
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX
    _resource = None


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
        """Run a python script inside the isolated workspace for `cwd`.

        In docker mode the script is executed inside the sandboxed container,
        never on the host. In local mode it runs through the per-repo venv
        with rlimits applied and a secret-stripped environment.
        """
        cwd = Path(cwd).resolve()
        script_dir = cwd / ".audit_tmp"
        script_dir.mkdir(exist_ok=True)
        script_path = script_dir / script_name
        script_path.write_text(script)

        mode = self.effective_mode()
        env = _sandbox_env(cwd)
        if mode == "docker":
            rel = script_path.relative_to(cwd)
            in_container = f"{REPO_WORKDIR}/{rel.as_posix()}"
            cmd = ["python", in_container] + (extra_args or [])
            return self._run_docker(cmd, cwd, env)

        if setup_requirements:
            self._prepare_local_venv(cwd)
        py = [str(cwd / ".venv" / "bin" / "python")]
        cmd = py + [str(script_path)] + (extra_args or [])
        return self._run_local(cmd, cwd, env)

    # ---- docker -----------------------------------------------------------

    def _run_docker(self, argv: list[str], cwd: Path, env: dict | None) -> RunResult:
        st = self.settings
        container_name = f"audit-{uuid.uuid4().hex[:8]}"
        mounts = f"{cwd.resolve()}:/workspace/repo:rw"
        docker_cmd = [
            "docker", "run", "--rm",
            "-v", mounts,
            "-w", "/workspace/repo",
            "--network", "none" if st.sandbox_network_disabled else "bridge",
            "--memory", f"{st.sandbox_memory_limit_mb}m",
            "--cpus", str(st.sandbox_cpu_limit),
            "--pids-limit", str(st.sandbox_pids_limit),
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--name", container_name,
            st.docker_image or "python:3.11-slim",
            *argv,
        ]
        start = time.time()
        try:
            r = subprocess.run(docker_cmd, capture_output=True, text=True,
                               timeout=self.settings.sandbox_timeout_seconds + 60,
                               env=_sandbox_env(cwd) if env is None else env)
            return RunResult(exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
                             duration_seconds=round(time.time() - start, 2), mode="docker")
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", container_name], capture_output=True, timeout=15)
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
        subprocess.run([py, "-m", "venv", ".venv"], cwd=str(cwd), capture_output=True, timeout=120,
                       env=_sandbox_env(cwd))
        req = cwd / "requirements.txt"
        if req.exists():
            subprocess.run([str(python), "-m", "pip", "install", "-q", "-r", str(req)],
                           cwd=str(cwd), capture_output=True, timeout=180, env=_sandbox_env(cwd))

    def _run_local(self, argv: list[str], cwd: Path, env: dict | None) -> RunResult:
        start = time.time()
        try:
            r = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True,
                               timeout=self.settings.sandbox_timeout_seconds,
                               env=env if env is not None else _sandbox_env(cwd),
                               preexec_fn=_limit_preexec(
                                   self.settings.sandbox_timeout_seconds,
                                   self.settings.sandbox_memory_limit_mb,
                               ))
            return RunResult(exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
                             duration_seconds=round(time.time() - start, 2), mode="local")
        except subprocess.TimeoutExpired:
            return RunResult(exit_code=124, stdout="", stderr="timeout",
                             duration_seconds=round(time.time() - start, 2), timeout=True, mode="local")


def _limit_preexec(cpu_seconds: int, memory_mb: int):
    """Child-process rlimit callback: bound CPU seconds and virtual memory."""
    def _apply() -> None:
        if _resource is None:
            return
        try:
            if cpu_seconds > 0:
                _resource.setrlimit(_resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
            if memory_mb > 0:
                _resource.setrlimit(_resource.RLIMIT_AS, (memory_mb * 1024 * 1024,) * 2)
        except (OSError, ValueError):  # noqa: BLE001 - limits are best-effort
            pass
    return _apply


def _python_cmd(mode: str, cwd: Path) -> list[str]:
    if mode == "docker":
        return ["python"]
    return [str(cwd / ".venv" / "bin" / "python")]


# Environment vars that sandboxed (possibly hostile) code may see. Everything
# else — keys, tokens, internal paths — is stripped so a compromised repo or
# generated test cannot exfiltrate audit-process secrets.
_SANDBOX_ENV_ALLOWLIST = frozenset(
    {
        "PATH", "PYTHONPATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR",
        "TEMP", "TMP", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "LANGUAGE",
        "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "TERM", "CI",
    }
)


def _sandbox_env(cwd: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if k in _SANDBOX_ENV_ALLOWLIST}
    python = cwd / ".venv" / "bin"
    env["PATH"] = f"{python}:{env.get('PATH', '')}"
    env["PYTHONPATH"] = str(cwd)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _local_env(cwd: Path) -> dict:
    return _sandbox_env(cwd)