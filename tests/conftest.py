from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from netflowviz import db as dbmod
from netflowviz.main import create_app


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("NETFLOWVIZ_API_KEY", raising=False)
    monkeypatch.setenv("NETFLOWVIZ_AI_ENABLED", "0")
    application = create_app(f"sqlite:///{tmp_path / 'test.db'}")
    yield application
    if dbmod._engine is not None:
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
