import io
import zipfile
from pathlib import Path

import pytest

from app.repository.ingest import (
    IngestionError,
    _copy_tree,
    _size_mb,
    current_commit,
    ingest,
    ingest_github,
    ingest_zip,
    is_zip_upload,
)


def _zip_bytes(name="repo"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{name}/app.py", "def f():\n    return 1\n")
        zf.writestr(f"{name}/requirements.txt", "flask\n")
    return buf.getvalue()


def test_ingest_zip_unwraps_single_folder(tmp_path):
    dest = tmp_path / "audit" / "repo"
    out = ingest_zip("id", _zip_bytes(), dest)
    assert (out / "app.py").exists()
    assert (dest / "repo").exists() is False


def test_ingest_zip_flat_archive(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "pass")
    dest = tmp_path / "repo"
    out = ingest_zip("id", buf.getvalue(), dest)
    assert (out / "app.py").exists()


def _zip_single(name, content=b"EVIL"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, content)
    return buf.getvalue()


def test_ingest_zip_rejects_path_traversal(tmp_path):
    dest = tmp_path / "repo"
    with pytest.raises(IngestionError):
        ingest_zip("id", _zip_single("../escape.py"), dest)
    assert not (tmp_path / "escape.py").exists()


def test_ingest_zip_rejects_absolute_member(tmp_path):
    dest = tmp_path / "repo"
    with pytest.raises(IngestionError):
        ingest_zip("id", _zip_single("/etc/passwd"), dest)


def test_ingest_zip_rejects_oversized_upload(tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_mb", 0)
    with pytest.raises(IngestionError):
        ingest_zip("id", _zip_single("app.py"), tmp_path / "repo")


def test_ingest_zip_rejects_uncompressed_bomb(tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_repo_size_mb", 0)
    with pytest.raises(IngestionError):
        ingest_zip("id", _zip_single("big.py", b"x" * 4096), tmp_path / "repo")


def test_ingest_rejects_local_path_by_default(tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "allow_local_repo_paths", False)
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(IngestionError):
        ingest("id", str(src), "main", tmp_path / "dest")


def test_ingest_allows_local_path_when_enabled(tmp_path, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "allow_local_repo_paths", True)
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("x = 1")
    out = ingest("id", str(src), "main", tmp_path / "dest")
    assert (out / "app.py").exists()


def test_ingest_zip_rejects_bad_file(tmp_path):
    with pytest.raises(IngestionError):
        ingest_zip("id", b"not a zip", tmp_path / "repo")


def test_ingest_zip_clears_existing_destination(tmp_path):
    dest = tmp_path / "repo"
    (tmp_path / "old").mkdir()
    dest.mkdir()
    (dest / "stale.py").write_text("old")
    out = ingest_zip("id", _zip_bytes(), dest)
    assert not (out / "stale.py").exists()


def test_ingest_local_directory_copies(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("x = 1")
    dest = tmp_path / "dest" / "repo"
    out = ingest_github("id", str(src), "main", dest, local_only=True)
    assert (out / "app.py").exists()


def test_ingest_dispatches_local_path():

    assert is_zip_upload("repo.zip")
    assert is_zip_upload("data:application/octet-stream;base64,AA")
    assert not is_zip_upload("https://github.com/x/y")

    with pytest.raises(IngestionError):
        ingest("id", None, "main", _unused())

    with pytest.raises(IngestionError):
        ingest("id", "x.zip", "main", _unused())


def test_ingest_github_clone_failure_raises(tmp_path, monkeypatch):
    class BoomRepo:
        @staticmethod
        def clone_from(*a, **k):
            raise RuntimeError("no network")

    monkeypatch.setattr("app.repository.ingest.Repo", BoomRepo)
    with pytest.raises(IngestionError):
        ingest_github("id", "https://example.invalid/repo.git", "main", tmp_path / "repo")


def test_copy_tree_ignores_internal_dirs(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "keep.py").write_text("k")
    (src / ".venv").mkdir()
    (src / ".venv" / "lib.py").write_text("v")
    (src / ".git").mkdir()
    dst = tmp_path / "dst"
    dst.mkdir()
    _copy_tree(src, dst)
    assert (dst / "keep.py").exists()
    assert not (dst / ".venv").exists()
    assert not (dst / ".git").exists()


def test_size_mb_computes(tmp_path):
    (tmp_path / "a.txt").write_text("x" * 1024 * 1024)
    assert _size_mb(tmp_path) == pytest.approx(1.0, abs=0.1)


def test_current_commit_none_for_non_git(tmp_path):
    assert current_commit(tmp_path) is None


def test_ingest_github_falls_back_to_default_branch(tmp_path, monkeypatch):
    calls = []

    class FallbackRepo:
        @staticmethod
        def clone_from(url, **kwargs):
            calls.append(kwargs)
            if kwargs.get("branch") == "main":
                raise RuntimeError("fatal: Remote branch main not found in upstream origin")
            out = Path(kwargs["to_path"])
            out.mkdir(parents=True, exist_ok=True)
            (out / "app.py").write_text("x = 1\n")

    monkeypatch.setattr("app.repository.ingest.Repo", FallbackRepo)
    dest = ingest_github("id", "https://example.test/repo.git", "main", tmp_path / "repo")
    assert (dest / "app.py").exists()
    assert len(calls) == 2
    assert calls[0].get("branch") == "main"
    assert "branch" not in calls[1]


def test_ingest_github_empty_branch_uses_default(tmp_path, monkeypatch):
    calls = []

    class DefaultRepo:
        @staticmethod
        def clone_from(url, **kwargs):
            calls.append(kwargs)
            out = Path(kwargs["to_path"])
            out.mkdir(parents=True, exist_ok=True)
            (out / "app.py").write_text("x = 1\n")

    monkeypatch.setattr("app.repository.ingest.Repo", DefaultRepo)
    dest = ingest_github("id", "https://example.test/repo.git", "", tmp_path / "repo")
    assert (dest / "app.py").exists()
    assert len(calls) == 1
    assert "branch" not in calls[0]



def _unused():
    return Path("/unused")