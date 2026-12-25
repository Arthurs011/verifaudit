import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.database import init_db
from app.main import app
from tests.helpers import VULN_REPO_FILES


@pytest.fixture
def client():
    init_db()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def stub_audit_run(monkeypatch, tmp_path):
    def _complete(audit, db, url, branch):
        audit.status = "completed"
        audit.security_score = 88
        audit.summary = {"counts": {}}
        db.commit()

    monkeypatch.setattr("app.api.routes.run_audit", _complete)
    monkeypatch.setattr("app.api.routes.REPOS_DIR", tmp_path / "repos")

    class InlineThread:
        def __init__(self, target=None, args=(), kwargs=None, daemon=None):
            self._t = (target, args, kwargs or {})

        def start(self):
            target, args, kwargs = self._t
            target(*args, **kwargs)

    monkeypatch.setattr("app.api.routes.threading.Thread", InlineThread)


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo/app.py", VULN_REPO_FILES["app.py"])
        zf.writestr("repo/requirements.txt", VULN_REPO_FILES["requirements.txt"])
    return buf.getvalue()


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["sandbox_mode"] in ("auto", "local", "docker")


def test_create_audit_starts_and_completes(client, stub_audit_run):
    r = client.post("/api/audits", json={"repo_url": "https://example.test/repo.git", "branch": "main"})
    assert r.status_code == 200
    audit_id = r.json()["id"]

    got = client.get(f"/api/audits/{audit_id}").json()
    assert got["status"] == "completed"
    assert got["security_score"] == 88
    assert got["repo_url"] == "https://example.test/repo.git"


def test_upload_audit_extracts_zip(client, stub_audit_run):
    r = client.post(
        "/api/audits/upload?branch=main",
        files={"file": ("repo.zip", _zip_bytes(), "application/zip")},
    )
    assert r.status_code == 200
    audit_id = r.json()["id"]
    got = client.get(f"/api/audits/{audit_id}").json()
    assert got["status"] == "completed"
    assert got["repo_url"] == "(upload)"


def test_list_audits_ordered_and_scoped(client, stub_audit_run):
    client.post("/api/audits", json={"repo_url": "https://a.test/1.git"})
    client.post("/api/audits", json={"repo_url": "https://a.test/2.git"})
    rows = client.get("/api/audits?limit=50").json()
    assert len(rows) >= 2
    assert rows[0]["status"] in ("completed", "pending")
    r = client.get("/api/audits/not-a-real-id")
    assert r.status_code == 404


def test_findings_empty_list_and_404(client, stub_audit_run):
    audit_id = client.post("/api/audits", json={"repo_url": "https://a.test/3.git"}).json()["id"]
    findings = client.get(f"/api/audits/{audit_id}/findings").json()
    assert findings == []

    assert client.get("/api/audits/nope/findings").status_code == 404
    assert client.get("/api/audits/nope/timeline").status_code == 404
    assert client.get("/api/audits/nope/report").status_code == 404


def test_get_report_pending_when_no_report(client, stub_audit_run):
    audit_id = client.post("/api/audits", json={"repo_url": "https://a.test/4.git"}).json()["id"]
    r = client.get(f"/api/audits/{audit_id}/report")
    assert r.status_code == 200
    assert "# Report pending" in r.json()["markdown"]

def test_mutating_endpoints_require_api_key_when_configured(client, stub_audit_run, monkeypatch):
    from app.config import get_settings
    monkeypatch.setenv("API_KEY", "secret")
    get_settings.cache_clear()
    try:
        r = client.post("/api/audits", json={"repo_url": "https://example.test/repo.git"})
        assert r.status_code == 401
        r = client.post("/api/audits", json={"repo_url": "https://example.test/repo.git"}, headers={"X-API-Key": "secret"})
        assert r.status_code == 200
        # read endpoints remain open
        assert client.get("/api/health").status_code == 200
    finally:
        monkeypatch.delenv("API_KEY", raising=False)
        get_settings.cache_clear()


def test_upload_audit_runs_full_pipeline_end_to_end(client, monkeypatch, tmp_path):
    """Upload a ZIP and execute the real run_audit pipeline (offline, stdlib-only app)."""
    stdlib_vuln = (
        "import os\n"
        "import sqlite3\n"
        "from types import SimpleNamespace\n"
        "request = SimpleNamespace(args={}, form={}, values={})\n"
        "\n"
        "def login():\n"
        "    user = request.args.get('user')\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    cur = conn.cursor()\n"
        "    query = \"SELECT * FROM users WHERE name = '\" + user + \"'\"\n"
        "    cur.execute(query)\n"
        "    return 'ok'\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/app.py", stdlib_vuln)

    monkeypatch.setattr("app.api.routes.REPOS_DIR", tmp_path / "repos")
    monkeypatch.setattr("app.reporting.report.REPORT_DIR", tmp_path / "reports")

    class InlineThread:
        def __init__(self, target=None, args=(), kwargs=None, daemon=None):
            self._t = (target, args, kwargs or {})

        def start(self):
            target, args, kwargs = self._t
            target(*args, **kwargs)

    monkeypatch.setattr("app.api.routes.threading.Thread", InlineThread)
    from app.config import get_settings
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setenv("PATCH_ENABLED", "true")
    monkeypatch.setenv("VERIFICATION_ENABLED", "true")
    get_settings.cache_clear()
    try:
        r = client.post(
            "/api/audits/upload?branch=main",
            files={"file": ("proj.zip", buf.getvalue(), "application/zip")},
        )
        assert r.status_code == 200
        audit_id = r.json()["id"]
        got = client.get(f"/api/audits/{audit_id}").json()
        assert got["status"] == "completed", got.get("error")
        findings = client.get(f"/api/audits/{audit_id}/findings").json()
        assert any(f["category"] == "sqli" and f["verification_status"] == "confirmed" and f["patch_verified"] for f in findings)
        rep = client.get(f"/api/audits/{audit_id}/report").json()
        assert "Security Audit Report" in rep["markdown"]
    finally:
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        monkeypatch.delenv("PATCH_ENABLED", raising=False)
        monkeypatch.delenv("VERIFICATION_ENABLED", raising=False)
        get_settings.cache_clear()

