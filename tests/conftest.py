from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from lohkaus import db as dbmod
from lohkaus.main import create_app


# Set LOHKAUS_TEST_DATABASE_URL (e.g. postgresql+psycopg://...) to run the API tests against
# another database; every table is dropped after each test so tests stay isolated.
TEST_DB_URL = os.environ.get("LOHKAUS_TEST_DATABASE_URL", "")


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("LOHKAUS_API_KEY", raising=False)
    monkeypatch.setenv("LOHKAUS_AI_ENABLED", "0")
    monkeypatch.setattr("lohkaus.services.graph._remembered", {})  # tests can share one database
    # no background thread and process: tests calculate the summary with ``summary`` below
    monkeypatch.setattr("lohkaus.services.summary.Worker.start", lambda self: None)
    monkeypatch.setattr("lohkaus.services.summary.Worker.stop", lambda self: None)
    application = create_app(TEST_DB_URL or f"sqlite:///{tmp_path / 'test.db'}")
    yield application
    if dbmod._engine is not None:
        if TEST_DB_URL:
            dbmod.Base.metadata.drop_all(dbmod._engine)
        dbmod._engine.dispose()


@pytest.fixture()
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def session(app):
    s = dbmod.SessionLocal()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture()
def fresh_summary(client):
    """``GET /api/v1/summary`` after a calculation from the current data."""
    from lohkaus.services.summary import run_queued

    def get(**params) -> dict:
        assert client.post("/api/v1/summary/recalculate", params=params).status_code == 202
        with dbmod.SessionLocal() as db:
            run_queued(db)
        out = client.get("/api/v1/summary", params=params).json()
        assert out["job"]["status"] == "ok", out["job"]
        return out

    return get
