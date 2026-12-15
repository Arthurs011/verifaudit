
from app.sandbox.runner import RunResult, SandboxRunner


def test_run_result_defaults():
    r = RunResult(exit_code=0, stdout="", stderr="", duration_seconds=1.0)
    assert r.timeout is False
    assert r.mode == "local"
    assert r.detail == {}
    as_dict = r.__dict__
    assert as_dict["exit_code"] == 0


def test_effective_mode_explicit_local(tmp_path):
    runner = SandboxRunner(mode="local")
    assert runner.effective_mode() == "local"


def test_effective_mode_auto_resolves():
    runner = SandboxRunner(mode="auto")
    assert runner.effective_mode() in ("docker", "local")


def test_run_command_local(tmp_path):
    runner = SandboxRunner(mode="local")
    r = runner.run_command(["python3", "-c", "print('hi')"], tmp_path)
    assert r.exit_code == 0
    assert "hi" in r.stdout
    assert r.mode == "local"


def test_run_command_local_failure(tmp_path):
    runner = SandboxRunner(mode="local")
    r = runner.run_command(["python3", "-c", "1 / 0"], tmp_path)
    assert r.exit_code == 1
    assert "ZeroDivisionError" in r.stderr


def _python_present() -> bool:
    import shutil

    return shutil.which("python3") is not None


def test_python_cmd_local_points_to_venv(tmp_path):
    from app.sandbox.runner import _python_cmd

    cmd = _python_cmd("local", tmp_path)
    assert cmd == [str(tmp_path / ".venv" / "bin" / "python")]


def test_local_env_sets_path_and_pythonpath(tmp_path):
    from app.sandbox.runner import _local_env

    env = _local_env(tmp_path)
    assert str(tmp_path / ".venv" / "bin") in env["PATH"]
    assert env["PYTHONPATH"] == str(tmp_path)


def test_local_env_strips_secrets(tmp_path):
    import os

    from app.sandbox.runner import _local_env

    os.environ["LLM_API_KEY"] = "super-secret-value"
    os.environ["SOME_TOKEN"] = "another-secret"
    try:
        env = _local_env(tmp_path)
        assert "LLM_API_KEY" not in env
        assert "SOME_TOKEN" not in env
    finally:
        os.environ.pop("LLM_API_KEY", None)
        os.environ.pop("SOME_TOKEN", None)


def test_run_python_script_local_runs_in_venv(tmp_path):
    runner = SandboxRunner(mode="local")
    out = tmp_path / "w"
    out.mkdir()
    r = runner.run_python_script("print('run-local')", out, setup_requirements=True)
    assert r.exit_code == 0
    assert "run-local" in r.stdout
    assert r.mode == "local"


def test_run_python_script_docker_uses_run_docker(tmp_path, monkeypatch):
    runner = SandboxRunner(mode="docker")
    calls = {}

    def fake_run_docker(argv, cwd, env):
        calls["argv"] = argv
        calls["cwd"] = cwd
        calls["env"] = env
        return RunResult(exit_code=0, stdout="container", stderr="", duration_seconds=1.0)

    monkeypatch.setattr(runner, "_run_docker", fake_run_docker)
    out = tmp_path / "w"
    out.mkdir()
    r = runner.run_python_script("print('x')", out, setup_requirements=False)
    assert r.stdout == "container"
    assert calls["argv"][0] == "python"
    assert calls["argv"][1].startswith("/workspace/repo/")


def test_docker_timeout_kills_container_by_name(tmp_path, monkeypatch):
    import subprocess

    from app.sandbox.runner import SandboxRunner

    runner = SandboxRunner(mode="docker")
    kills = []

    def fake_run(cmd, *a, **k):
        if cmd[0] == "docker" and cmd[1] == "kill":
            kills.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=0)

    monkeypatch.setattr("app.sandbox.runner.subprocess.run", fake_run)
    res = runner._run_docker(["python", "-c", "import time; time.sleep(5)"], tmp_path, None)
    assert res.timeout is True
    assert kills, "docker kill should be invoked on timeout"
    assert kills[0][-1].startswith("audit-")


def test_docker_mode_requires_engine(tmp_path):
    import shutil

    runner = SandboxRunner(mode="docker")
    if not shutil.which("docker"):
        assert runner._docker is None
        assert runner.effective_mode() == "docker"