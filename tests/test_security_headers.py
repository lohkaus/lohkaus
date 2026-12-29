import re

from lohkaus import __version__


def test_ui_and_api_security_headers(client):
    for path in ("/", "/api/v1/health", "/static/js/app.js"):
        r = client.get(path)
        h = r.headers
        assert h["x-content-type-options"] == "nosniff"
        assert h["x-frame-options"] == "DENY"
        assert h["referrer-policy"] == "strict-origin-when-cross-origin"
        assert "frame-ancestors 'none'" in h["content-security-policy"]
        assert "script-src 'self';" in h["content-security-policy"] + ";"
        assert "unsafe-eval" not in h["content-security-policy"]
        assert h["cross-origin-opener-policy"] == "same-origin"
        assert "camera=()" in h["permissions-policy"]
        assert "strict-transport-security" not in h  # plain http in tests
    assert client.get("/api/v1/health").headers["cache-control"] == "no-store"


def test_ui_files_are_versioned_and_revalidated(client):
    """After an upgrade a browser must not reuse the old version's files from its cache."""
    page = client.get("/")
    assert page.headers["cache-control"] == "no-cache"
    refs = re.findall(r'(?:src|href)="(/static/[^"]+)"', page.text)
    assert any(ref.endswith("/js/app.js") for ref in refs)
    for ref in refs:
        assert ref.startswith(f"/static/v{__version__}/"), ref
        r = client.get(ref)
        assert r.status_code == 200, ref
        assert r.headers["cache-control"] == "no-cache"
        again = client.get(ref, headers={"If-None-Match": r.headers["etag"]})
        assert again.status_code == 304
        assert again.headers["cache-control"] == "no-cache"


def test_docs_get_relaxed_csp(client):
    csp = client.get("/docs").headers["content-security-policy"]
    assert "https://cdn.jsdelivr.net" in csp and "frame-ancestors 'none'" in csp


def test_hsts_when_public_url_is_https(client, monkeypatch):
    monkeypatch.setenv("LOHKAUS_PUBLIC_URL", "https://lohkaus.example.com")
    assert "max-age=31536000" in client.get("/api/v1/health").headers["strict-transport-security"]


def test_cors_closed_by_default(client):
    r = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
