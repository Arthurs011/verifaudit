import os
import sys
import tempfile
from pathlib import Path

import pytest

_TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS_DIR.parent))  # repo root for `tests.helpers`
sys.path.insert(0, str(_TESTS_DIR.parent / "backend"))

_TMP = Path(tempfile.mkdtemp(prefix="verifaudit-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["SANDBOX_MODE"] = "local"
os.environ["PATCH_ENABLED"] = "false"
os.environ["VERIFICATION_ENABLED"] = "false"
os.environ["IRIS_BACKEND_ENABLED"] = "false"
os.environ["ALLOW_LOCAL_REPO_PATHS"] = "1"


@pytest.fixture
def db_session():
    from app.database import Base, SessionLocal, engine, init_db

    init_db()
    yield SessionLocal()
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def settings():
    from app.config import get_settings

    return get_settings()


@pytest.fixture
def pytestconfig_marker():
    return None