"""Stage 1: repository ingestion.

Accepts either a GitHub URL (clone in isolated workspace with a fixed branch)
or an uploaded ZIP archive, then produces a normalized local path. Mirrors the
isolation approach used in adaptive-swe: always copy into a per-audit directory
and never mutate the user's source of truth.
"""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from git import Repo

from ..config import REPOS_DIR, get_settings


class IngestionError(RuntimeError):
    pass


def _size_mb(path: Path) -> float:
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total / (1024 * 1024)


def _validate_size(path: Path) -> None:
    settings = get_settings()
    mb = _size_mb(path)
    if mb > settings.max_repo_size_mb:
        raise IngestionError(
            f"Repository is {mb:.1f} MB, exceeding the {settings.max_repo_size_mb} MB limit"
        )


def ingest_zip(audit_id: str, zip_bytes: bytes, repo_path: Path) -> Path:
    """Extract an uploaded ZIP into the per-audit destination."""
    repo_path = Path(repo_path)
    if repo_path.exists():
        shutil.rmtree(repo_path)
    repo_path.mkdir(parents=True, exist_ok=True)

    tmp = repo_path.parent / "upload.zip"
    tmp.write_bytes(zip_bytes)
    try:
        with zipfile.ZipFile(tmp) as zf:
            members = [m for m in zf.namelist() if "__MACOSX" not in m]
            zf.extractall(repo_path, members)
    except zipfile.BadZipFile as exc:
        raise IngestionError("Uploaded file is not a valid ZIP archive") from exc
    finally:
        tmp.unlink(missing_ok=True)

    # If the zip wrapped everything in a single top-level folder, unwrap it.
    children = [p for p in repo_path.iterdir() if p.name != ".DS_Store"]
    if len(children) == 1 and children[0].is_dir():
        inner = children[0]
        for item in inner.iterdir():
            shutil.move(str(item), str(repo_path))
        shutil.rmtree(inner)

    _validate_size(repo_path)
    return repo_path


def ingest_github(
    audit_id: str,
    url: str,
    branch: str,
    repo_path: Path,
    local_only: bool = False,
) -> Path:
    """Populate `repo_path` (isolated workspace) with the repository content.

    `local_only=True` means `url` is already a path on disk; we copy it.
    """
    repo_path = Path(repo_path)
    if repo_path.exists():
        shutil.rmtree(repo_path)
    repo_path.mkdir(parents=True, exist_ok=True)

    try:
        if local_only:
            src = Path(url)
            if not src.is_dir():
                raise IngestionError(f"Local repo path not found: {url}")
            _copy_tree(src, repo_path)
        else:
            tmp = repo_path.parent / f"clone-{audit_id[:8]}"
            if tmp.exists():
                shutil.rmtree(tmp)
            Repo.clone_from(
                url,
                to_path=str(tmp),
                branch=branch,
                depth=1,
                single_branch=True,
            )
            _copy_tree(tmp, repo_path)
            shutil.rmtree(tmp)
    except IngestionError:
        raise
    except Exception as exc:  # noqa: BLE001 - surface a friendly message
        raise IngestionError(f"Could not clone {url} on branch {branch}: {exc}") from exc

    _validate_size(repo_path)
    return repo_path


def _copy_tree(src: Path, dst: Path) -> None:
    ignore = shutil.ignore_patterns(".git", ".venv", "__pycache__", ".audit_tmp")
    for item in src.iterdir():
        if item.name in (".git", ".venv", "__pycache__", ".audit_tmp", ".DS_Store"):
            continue
        target = dst / item.name
        if item.is_dir():
            shutil.copytree(item, target, ignore=ignore, dirs_exist_ok=True)
        else:
            shutil.copy2(item, target)


def current_commit(repo_path: Path) -> str | None:
    try:
        if not (repo_path / ".git").is_dir():
            return None
        return Repo(str(repo_path)).head.commit.hexsha
    except Exception:  # noqa: BLE001
        return None


def is_zip_upload(repo_url: str) -> bool:
    return repo_url.lower().endswith(".zip") or repo_url.startswith("data:")


def ingest(audit_id: str, repo_url: str | None, branch: str, repo_path: Path) -> Path:
    """High-level entry point. repo_url may be a real URL or a local dir path."""
    if not repo_url:
        raise IngestionError("repo_url is required")
    if is_zip_upload(repo_url):
        raise IngestionError("ZIP uploads must go through the /upload endpoint")
    if Path(repo_url).exists():
        return ingest_github(audit_id, str(Path(repo_url).resolve()), branch, repo_path, local_only=True)
    return ingest_github(audit_id, repo_url, branch, repo_path, local_only=False)