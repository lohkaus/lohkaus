from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient

from netflowviz import db as dbmod
from netflowviz.main import create_app


# Set NETFLOWVIZ_TEST_DATABASE_URL (e.g. postgresql+psycopg://...) to run the API tests against
# another database; every table is dropped after each test so tests stay isolated.
TEST_DB_URL = os.environ.get("NETFLOWVIZ_TEST_DATABASE_URL", "")


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("NETFLOWVIZ_API_KEY", raising=False)
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "0")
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
