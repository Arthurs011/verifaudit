from app.config import BACKEND_ROOT, REPOS_DIR, REPORT_DIR, REPO_WORKDIR, STORAGE_DIR, Settings


def test_settings_defaults():
    s = Settings(_env_file=None)
    assert s.database_url.startswith("sqlite:///")
    assert s.sandbox_mode in ("auto", "local", "docker")
    assert s.max_repo_size_mb > 0
    assert s.sandbox_timeout_seconds > 0
    assert isinstance(s.sandbox_cpu_limit, float)
    assert s.iris_backend_enabled is False


def test_settings_env_override():
    s = Settings(_env_file=None, llm_model="test-model", sandbox_mode="local", patch_enabled=False)
    assert s.llm_model == "test-model"
    assert s.sandbox_mode == "local"
    assert s.patch_enabled is False


def test_paths_anchored():
    assert REPOS_DIR.parent == STORAGE_DIR
    assert report_inside_storage(REPORT_DIR)


def report_inside_storage(p) -> bool:
    return str(p).startswith(str(STORAGE_DIR))


def test_repo_workdir_is_container_path():
    assert str(REPO_WORKDIR) == "/workspace/repo"


def test_backend_root_points_at_backend_dir():
    assert (BACKEND_ROOT / "app").is_dir()