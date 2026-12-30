"""Authentication / RBAC: none mode, legacy API key, OIDC (fake IdP), API tokens, audit log, approvals."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from lohkaus import auth
from lohkaus import db as dbmod
from lohkaus.main import create_app

ISSUER = "https://idp.test/realms/netflow"
CLIENT_ID = "lohkaus"
FLOWS = [{"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 443},
         {"src_ip": "10.0.0.2", "dst_ip": "10.0.1.1", "dst_port": 5432}]


# --------------------------------------------------------------------------- fake IdP
class FakeIdP:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwks = {"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}
        self.codes: dict[str, dict] = {}  # code -> {"claims", "challenge", "nonce"}
        self.token_requests: list[dict] = []

    def token(self, kid="k1", key=None, **claims) -> str:
        now = int(time.time())
        body = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "u1", "iat": now, "exp": now + 300, **claims}
        return jwt.encode(body, key or self.key, algorithm="RS256", headers={"kid": kid})

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/auth", "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/certs", "end_session_endpoint": f"{ISSUER}/logout"})
        if path.endswith("/certs"):
            return httpx.Response(200, json=self.jwks)
        if path.endswith("/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_requests.append(form)
            grant = self.codes.pop(form.get("code"), None)
            if grant is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
            if challenge != grant["challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "PKCE"})
            return httpx.Response(200, json={"id_token": self.token(nonce=grant["nonce"], **grant["claims"]),
                                             "access_token": "opaque", "token_type": "Bearer"})
        return httpx.Response(404)


@pytest.fixture()
def idp(monkeypatch):
    fake = FakeIdP()
    monkeypatch.setattr(auth, "http_transport", httpx.MockTransport(fake.handler))
    auth._providers.clear()
    yield fake
    auth._providers.clear()


@pytest.fixture()
def oidc_app(tmp_path, monkeypatch, idp):
    monkeypatch.delenv("LOHKAUS_API_KEY", raising=False)
    monkeypatch.setenv("LOHKAUS_AI_ENABLED", "0")
    monkeypatch.setenv("LOHKAUS_AUTH_MODE", "oidc")
    monkeypatch.setenv("LOHKAUS_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("LOHKAUS_OIDC_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("LOHKAUS_OIDC_ROLES_CLAIM", "realm_access.roles")
    monkeypatch.setenv("LOHKAUS_OIDC_ROLE_MAP", "admin:nf-admin,analyst:nf-analyst|nf-ops,viewer:nf-viewer")
    monkeypatch.setenv("LOHKAUS_SESSION_SECRET", "s3cret-for-tests")
    monkeypatch.setenv("LOHKAUS_PUBLIC_URL", "http://testserver")
    application = create_app(f"sqlite:///{tmp_path / 'auth.db'}")
    yield application
    if dbmod._engine is not None:
        dbmod._engine.dispose()


@pytest.fixture()
def oc(oidc_app):
    with TestClient(oidc_app) as c:
        yield c


def bearer(idp: FakeIdP, role: str | None, **claims) -> dict[str, str]:
    roles = [f"nf-{role}"] if role else []
    return {"Authorization": "Bearer " + idp.token(realm_access={"roles": roles}, **claims)}


def make_token(client, headers, **body) -> str:
    r = client.post("/api/v1/tokens", json={"name": "t", **body}, headers=headers)
    assert r.status_code == 201, r.text
    assert r.json()["token"].startswith("nfv_")
    return r.json()["token"]


# --------------------------------------------------------------------------- none mode
def test_none_mode_unchanged(client):
    me = client.get("/api/v1/auth/me").json()
    assert me["mode"] == "none" and me["authenticated"] is False and me["role"] == "admin"
    assert client.get("/api/v1/stats").status_code == 200
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}).status_code == 200
    # a stray key header is ignored like before
    assert client.get("/api/v1/stats", headers={"X-API-Key": "whatever"}).status_code == 200
    assert client.get("/api/v1/tokens").status_code == 200  # auth off: admin view open


def test_legacy_api_key_none_mode(client, monkeypatch):
    monkeypatch.setenv("LOHKAUS_API_KEY", "k3y")
    assert client.get("/api/v1/stats").status_code == 200  # reads stay open
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}).status_code == 401
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}, headers={"X-API-Key": "nope"}).status_code == 401
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}, headers={"X-API-Key": "k3y"}).status_code == 200
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS},
                       headers={"Authorization": "Bearer k3y"}).status_code == 200
    assert client.get("/api/v1/auth/me").json()["api_key_required"] is True


def test_api_tokens_in_none_mode_with_key(client, monkeypatch):
    monkeypatch.setenv("LOHKAUS_API_KEY", "k3y")
    tok = make_token(client, {"X-API-Key": "k3y"}, role="analyst")
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}, headers={"X-API-Key": tok}).status_code == 200
    assert client.delete("/api/v1/flows", headers={"X-API-Key": tok}).status_code == 403


# --------------------------------------------------------------------------- oidc: bearer + roles
def test_public_endpoints_and_unauthenticated(oc):
    assert oc.get("/api/v1/health").status_code == 200
    assert oc.get("/").status_code == 200
    me = oc.get("/api/v1/auth/me").json()
    assert me == {**me, "mode": "oidc", "authenticated": False, "login_url": "/auth/login"}
    r = oc.get("/api/v1/stats")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert oc.get("/api/v1/flows").status_code == 401
    assert oc.post("/api/v1/flows/import", json={"flows": FLOWS}).status_code == 401


def test_viewer_reads_only(oc, idp):
    h = bearer(idp, "viewer", email="v@example.com")
    assert oc.get("/api/v1/stats", headers=h).status_code == 200
    assert oc.get("/api/v1/graph", headers=h).status_code == 200
    r = oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=h)
    assert r.status_code == 403 and "viewer" in r.json()["detail"]
    assert oc.post("/api/v1/policies", json={"name": "p", "kind": "max_hosts", "params": {"max_hosts": 9}},
                   headers=h).status_code == 403
    assert oc.get("/api/v1/tokens", headers=h).status_code == 403
    me = oc.get("/api/v1/auth/me", headers=h).json()
    assert me["authenticated"] and me["role"] == "viewer" and me["email"] == "v@example.com"


def test_analyst_imports_and_runs_but_cannot_delete(oc, idp):
    h = bearer(idp, "ops")  # nf-ops -> analyst via "analyst:nf-analyst|nf-ops"
    assert oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=h).json()["imported"] == 2
    rec = oc.post("/api/v1/recommendations", json={"use_ai": False}, headers=h)
    assert rec.status_code == 201
    assert oc.delete(f"/api/v1/recommendations/{rec.json()['id']}", headers=h).status_code == 403
    assert oc.delete("/api/v1/flows", headers=h).status_code == 403
    assert oc.post(f"/api/v1/recommendations/{rec.json()['id']}/approve", headers=h).status_code == 403
    assert oc.post("/api/v1/tokens", json={"name": "x"}, headers=h).status_code == 403


def test_admin_can_delete_manage_tokens_and_approve(oc, idp):
    h = bearer(idp, "admin", email="boss@example.com")
    oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=h)
    rec = oc.post("/api/v1/recommendations", json={"use_ai": False}, headers=h).json()
    assert rec["approved_by"] is None
    r = oc.post(f"/api/v1/recommendations/{rec['id']}/approve", headers=h)
    assert r.status_code == 200 and r.json()["approved_by"] == "boss@example.com" and r.json()["approved_at"]
    listed = oc.get("/api/v1/recommendations", headers=h).json()
    assert listed[0]["approved_by"] == "boss@example.com"
    tok = make_token(oc, h, role="viewer")
    tokens = oc.get("/api/v1/tokens", headers=h).json()
    assert tokens[0]["prefix"] == tok[:8] and "token" not in tokens[0] and tokens[0]["created_by"] == "boss@example.com"
    assert oc.get("/api/v1/stats", headers={"X-API-Key": tok}).status_code == 200
    assert oc.delete(f"/api/v1/tokens/{tokens[0]['id']}", headers=h).status_code == 204
    assert oc.get("/api/v1/stats", headers={"X-API-Key": tok}).status_code == 401
    assert oc.get("/api/v1/tokens", headers=h).json() == []
    assert oc.delete(f"/api/v1/recommendations/{rec['id']}", headers=h).status_code == 204


def test_no_role_is_forbidden_and_default_role(oc, idp, monkeypatch):
    assert oc.get("/api/v1/stats", headers=bearer(idp, None)).status_code == 403
    monkeypatch.setenv("LOHKAUS_OIDC_DEFAULT_ROLE", "viewer")
    assert oc.get("/api/v1/stats", headers=bearer(idp, None)).status_code == 200


def test_anonymous_read_access(oc, idp, monkeypatch):
    monkeypatch.setenv("LOHKAUS_OIDC_ANONYMOUS_ROLE", "viewer")
    me = oc.get("/api/v1/auth/me").json()
    assert me["authenticated"] is False and me["role"] == "viewer" and me["kind"] == "anonymous"
    assert oc.get("/api/v1/stats").status_code == 200
    assert oc.get("/api/v1/flows").status_code == 200
    r = oc.post("/api/v1/flows/import", json={"flows": FLOWS})
    assert r.status_code == 401 and r.json()["detail"] == "sign in required"
    assert oc.get("/api/v1/tokens").status_code == 401
    # a bad credential is still rejected, and signed-in users keep their own role
    assert oc.get("/api/v1/stats", headers={"X-API-Key": "nfv_bogus"}).status_code == 401
    h = bearer(idp, "admin")
    assert oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=h).status_code == 200
    assert oc.get("/api/v1/tokens", headers=h).status_code == 200


def test_anonymous_role_validated(monkeypatch):
    from lohkaus.config import Settings
    monkeypatch.setenv("LOHKAUS_OIDC_ANONYMOUS_ROLE", "admin")
    with pytest.raises(RuntimeError, match="ANONYMOUS_ROLE"):
        auth.validate_settings(Settings())


@pytest.mark.parametrize("claims", [
    {"exp": int(time.time()) - 3600},
    {"aud": "someone-else"},
    {"iss": "https://evil.test"},
])
def test_bad_bearer_tokens_rejected(oc, idp, claims):
    h = bearer(idp, "admin", **claims)
    r = oc.get("/api/v1/stats", headers=h)
    assert r.status_code == 401, r.text


def test_bearer_signed_by_unknown_key_rejected(oc, idp):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tok = idp.token(key=other, realm_access={"roles": ["nf-admin"]})
    assert oc.get("/api/v1/stats", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    tok = idp.token(kid="nope", realm_access={"roles": ["nf-admin"]})
    assert oc.get("/api/v1/stats", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert oc.get("/api/v1/stats", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_extra_audience(oc, idp, monkeypatch):
    monkeypatch.setenv("LOHKAUS_OIDC_AUDIENCE", "api://lohkaus,lohkaus")
    assert oc.get("/api/v1/stats", headers=bearer(idp, "viewer", aud="api://lohkaus")).status_code == 200


def test_role_mapping_helpers():
    s = auth.Settings()
    object.__setattr__(s, "oidc_roles_claim", "groups")
    object.__setattr__(s, "oidc_role_map", "analyst:A|B,viewer:*")
    object.__setattr__(s, "oidc_default_role", "")
    assert auth.map_role({"groups": ["B"]}, s) == "analyst"
    assert auth.map_role({"groups": ["C"]}, s) == "viewer"
    object.__setattr__(s, "oidc_role_map", "")
    assert auth.map_role({"groups": "admin viewer"}, s) == "admin"
    assert auth.map_role({}, s) is None
    with pytest.raises(RuntimeError):
        auth.parse_role_map("boss:X")
    assert auth.required_role("GET", "/api/v1/flows") == "viewer"
    assert auth.required_role("POST", "/api/v1/servers/import") == "analyst"
    assert auth.required_role("POST", "/api/v1/settings/ignored-ranges") == "admin"
    assert auth.required_role("DELETE", "/api/v1/policies/1") == "admin"
    assert auth.required_role("GET", "/api/v1/audit") == "admin"
    assert auth.required_role("POST", "/api/v1/recommendations/3/approve") == "admin"


def test_oidc_requires_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("LOHKAUS_AUTH_MODE", "oidc")
    monkeypatch.delenv("LOHKAUS_OIDC_ISSUER", raising=False)
    with pytest.raises(RuntimeError, match="LOHKAUS_OIDC_ISSUER"):
        create_app(f"sqlite:///{tmp_path / 'x.db'}")


# --------------------------------------------------------------------------- oidc: browser flow
def _login(oc, idp, roles, next_="/#/flows"):
    r = oc.get("/auth/login", params={"next": next_}, follow_redirects=False)
    assert r.status_code == 302
    loc = urlparse(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{ISSUER}/auth"
    assert q["client_id"] == CLIENT_ID and q["code_challenge_method"] == "S256"
    assert q["redirect_uri"] == "http://testserver/auth/callback" and q["response_type"] == "code"
    idp.codes["c0de"] = {"claims": {"realm_access": {"roles": roles}, "email": "a@example.com", "name": "Ann"},
                         "challenge": q["code_challenge"], "nonce": q["nonce"]}
    return q


def test_login_callback_session_logout(oc, idp):
    q = _login(oc, idp, ["nf-analyst"])
    r = oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 302, r.text
    assert r.headers["location"] == "/#/flows"
    cookie = r.headers["set-cookie"]
    assert "nfv_session=" in cookie and "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    assert idp.token_requests[-1]["grant_type"] == "authorization_code"
    me = oc.get("/api/v1/auth/me").json()
    assert me["authenticated"] and me["role"] == "analyst" and me["user"] == "Ann" and me["kind"] == "session"
    assert oc.post("/api/v1/flows/import", json={"flows": FLOWS}).status_code == 200
    assert oc.delete("/api/v1/flows").status_code == 403
    r = oc.get("/auth/logout", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(f"{ISSUER}/logout?")
    oc.cookies.clear()  # the TestClient keeps deleted cookies with empty value; be explicit
    assert oc.get("/api/v1/stats").status_code == 401


def test_callback_rejects_bad_state_nonce_and_pkce(oc, idp):
    q = _login(oc, idp, ["nf-admin"])
    assert oc.get("/auth/callback", params={"code": "c0de", "state": "forged"}).status_code == 400
    # nonce mismatch
    idp.codes["c0de"]["nonce"] = "other"
    assert oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}).status_code == 401
    # PKCE mismatch (IdP refuses the code)
    q = _login(oc, idp, ["nf-admin"])
    idp.codes["c0de"]["challenge"] = "wrong"
    assert oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}).status_code == 502
    # open redirect guard
    q = _login(oc, idp, ["nf-admin"], next_="//evil.test/")
    r = oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}, follow_redirects=False)
    assert r.headers["location"] == "/"


def test_login_without_role_denied(oc, idp):
    q = _login(oc, idp, ["unrelated"])
    r = oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 403 and "nfv_session" not in r.headers.get("set-cookie", "")


def test_tampered_session_cookie_ignored(oc, idp):
    forged = auth.sign({"sub": "x", "role": "admin"}, "wrong-secret", 3600)
    oc.cookies.set("nfv_session", forged)
    assert oc.get("/api/v1/stats").status_code == 401


# --------------------------------------------------------------------------- scoped tokens + legacy key
def test_scoped_token_imports_only_into_its_source(oc, idp):
    admin = bearer(idp, "admin")
    tok = make_token(oc, admin, role="analyst", source_scope="fw-edge")
    h = {"Authorization": f"Bearer {tok}"}
    r = oc.post("/api/v1/flows/import", json={"source": "fw-edge", "flows": FLOWS}, headers=h)
    assert r.status_code == 200 and r.json()["imported"] == 2
    # "default" source is pinned to the scope
    assert oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=h).status_code == 200
    assert oc.post("/api/v1/flows/import", json={"source": "fw-core", "flows": FLOWS}, headers=h).status_code == 403
    assert oc.post("/api/v1/flows/import", json={"source": "fw-edge", "flows": [{**FLOWS[0], "source": "x"}]},
                   headers=h).status_code == 403
    csv = "src_ip,dst_ip,dst_port\n10.0.0.9,10.0.1.1,22\n"
    assert oc.post("/api/v1/flows/import/file?source=fw-core", content=csv, headers=h).status_code == 403
    r = oc.post("/api/v1/flows/import/file?source=fw-edge&format=csv", content=csv, headers=h)
    assert r.status_code == 200 and r.json()["imported"] == 1
    r = oc.post("/api/v1/flows/import/file?format=csv", content="src_ip,dst_ip,source\n10.0.0.9,10.0.1.1,other\n",
                headers=h)
    assert r.json()["failed"] == 1
    # nothing else, not even reads
    assert oc.get("/api/v1/stats", headers=h).status_code == 403
    assert oc.post("/api/v1/servers/import", content="ip\n10.0.0.1\n", headers=h).status_code == 403
    sources = {s["name"] for s in oc.get("/api/v1/sources", headers=admin).json()}
    assert sources == {"fw-edge"}


def test_scoped_viewer_token_refused(oc, idp):
    r = oc.post("/api/v1/tokens", json={"name": "x", "role": "viewer", "source_scope": "a"}, headers=bearer(idp, "admin"))
    assert r.status_code == 422


def test_legacy_key_is_admin_in_oidc_mode(oc, monkeypatch):
    monkeypatch.setenv("LOHKAUS_API_KEY", "legacy")
    h = {"X-API-Key": "legacy"}
    assert oc.get("/api/v1/stats", headers=h).status_code == 200
    assert oc.delete("/api/v1/flows?confirm=true", headers=h).status_code == 200
    assert oc.get("/api/v1/stats", headers={"X-API-Key": "wrong"}).status_code == 401


# --------------------------------------------------------------------------- audit log
def test_audit_entries(oc, idp):
    admin = bearer(idp, "admin", email="boss@example.com")
    oc.post("/api/v1/flows/import", json={"source": "fw1", "flows": FLOWS}, headers=admin)
    oc.post("/api/v1/servers/import", content="ip,name\n10.0.0.1,web1\n", headers=admin)
    pol = oc.post("/api/v1/policies", json={"name": "p", "kind": "max_hosts", "params": {"max_hosts": 9}},
                  headers=admin).json()
    oc.patch(f"/api/v1/policies/{pol['id']}", json={"enabled": False}, headers=admin)
    oc.delete(f"/api/v1/policies/{pol['id']}", headers=admin)
    oc.post("/api/v1/applications", json={"name": "shop"}, headers=admin)
    rec = oc.post("/api/v1/recommendations", json={"use_ai": False}, headers=admin).json()
    oc.post(f"/api/v1/recommendations/{rec['id']}/approve", headers=admin)
    tok = make_token(oc, admin, role="analyst")
    oc.post("/api/v1/flows/import", json={"source": "fw1", "flows": FLOWS}, headers={"X-API-Key": tok})
    oc.post("/api/v1/flows/import", json={"flows": FLOWS}, headers=bearer(idp, "viewer"))  # 403: not audited

    log = oc.get("/api/v1/audit", headers=admin).json()
    actions = [e["action"] for e in reversed(log["items"])]
    assert actions == ["flows.import", "servers.import", "policies.create", "policies.update", "policies.delete",
                       "applications.create", "recommendations.create", "recommendation.approve", "token.create",
                       "flows.import"]
    first = log["items"][-1]
    assert first["actor"] == "boss@example.com" and first["role"] == "admin" and first["target"] == "fw1"
    assert first["details"]["imported"] == 2
    assert log["items"][0]["actor"] == "t" and log["items"][0]["role"] == "analyst"
    assert oc.get("/api/v1/audit", params={"action": "policies"}, headers=admin).json()["total"] == 3
    assert oc.get("/api/v1/audit", params={"actor": "t"}, headers=admin).json()["total"] == 1
    assert len(oc.get("/api/v1/audit", params={"limit": 2, "offset": 1}, headers=admin).json()["items"]) == 2
    assert oc.get("/api/v1/audit", headers=bearer(idp, "analyst")).status_code == 403


def test_login_is_audited(oc, idp):
    q = _login(oc, idp, ["nf-viewer"])
    oc.get("/auth/callback", params={"code": "c0de", "state": q["state"]}, follow_redirects=False)
    oc.get("/auth/logout", follow_redirects=False)
    items = oc.get("/api/v1/audit", headers=bearer(idp, "admin")).json()["items"]
    assert [e["action"] for e in items[:2]] == ["auth.logout", "auth.login"]
    assert items[1]["actor"] == "a@example.com" and items[1]["role"] == "viewer"


def test_read_only_mode(client, monkeypatch):
    assert client.post("/api/v1/flows/import", json={"flows": FLOWS}).status_code == 200
    monkeypatch.setenv("LOHKAUS_READ_ONLY", "1")
    me = client.get("/api/v1/auth/me").json()
    assert me["read_only"] is True and me["role"] == "viewer"
    assert client.get("/api/v1/stats").status_code == 200
    assert client.get("/api/v1/flows").status_code == 200
    r = client.post("/api/v1/flows/import", json={"flows": FLOWS})
    assert r.status_code == 403 and "read-only" in r.text
    assert client.delete("/api/v1/flows").status_code == 403
    assert client.get("/api/v1/tokens").status_code == 403  # admin views too
    assert client.post("/api/v1/plans/compare", json={}).status_code != 403  # viewer preview stays open
