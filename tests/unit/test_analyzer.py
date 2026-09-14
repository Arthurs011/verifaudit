from pathlib import Path

from app.repository.analyzer import (
    _collect_deps,
    _is_excluded,
    _is_test_file,
    scan_repo,
)


def test_scan_repo_indexes_files_and_functions(tmp_path):
    (tmp_path / "app.py").write_text(
        "def home():\n    return request.args.get('x')\n"
    )
    (tmp_path / "requirements.txt").write_text("flask==3.0\nrequests>=2.31\n")
    index = scan_repo(tmp_path)
    assert "app.py" in index.files
    assert "home" in index.function_index
    assert index.function_index["home"]["file"] == "app.py"
    assert "flask" in index.deps
    assert "requests" in index.deps


def test_scan_repo_detects_tests(tmp_path):
    (tmp_path / "test_me.py").write_text("def test_x():\n    assert True\n")
    index = scan_repo(tmp_path)
    assert index.has_tests
    assert "test_me.py" in index.test_files


def test_scan_repo_identifies_entrypoints(tmp_path):
    (tmp_path / "main.py").write_text(
        "def run():\n    pass\n\nif __name__ == '__main__':\n    run()\n"
    )
    index = scan_repo(tmp_path)
    assert "main.py" in index.entrypoints


def test_scan_repo_skips_syntax_errors(tmp_path):
    (tmp_path / "broken.py").write_text("def f(:\n")
    index = scan_repo(tmp_path)
    assert "broken.py" not in index.files


def test_collect_deps_ignores_comments_and_flags(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("# comment\n-r base.txt\n-e .\nhttpx\npytest>=7\n")
    deps = _collect_deps(tmp_path)
    assert "httpx" in deps
    assert "pytest" in deps
    assert "base" not in deps


def test_is_excluded_filters_vendored_dirs(tmp_path):
    assert _is_excluded(tmp_path / ".venv" / "x.py")
    assert _is_excluded(tmp_path / "node_modules" / "x.js")
    assert not _is_excluded(tmp_path / "code.py")


def test_is_test_file():
    assert _is_test_file(Path("test_app.py"))
    assert _is_test_file(Path("app_test.py"))
    assert _is_test_file(Path("tests/test_app.py"))
    assert not _is_test_file(Path("app.py"))