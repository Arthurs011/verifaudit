from pathlib import Path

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


def test_docker_mode_requires_engine(tmp_path):
    import shutil

    runner = SandboxRunner(mode="docker")
    if not shutil.which("docker"):
        assert runner._docker is None
        assert runner.effective_mode() == "docker"