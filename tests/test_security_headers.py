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


def test_docs_get_relaxed_csp(client):
    csp = client.get("/docs").headers["content-security-policy"]
    assert "https://cdn.jsdelivr.net" in csp and "frame-ancestors 'none'" in csp


def test_hsts_when_public_url_is_https(client, monkeypatch):
    monkeypatch.setenv("NETFLOWVIZ_PUBLIC_URL", "https://netflow.example.com")
    assert "max-age=31536000" in client.get("/api/v1/health").headers["strict-transport-security"]


def test_cors_closed_by_default(client):
    r = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
