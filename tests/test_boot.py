def test_boot(gateway):
    r = gateway.http.get("/healthz")
    assert r.status_code == 200
    r = gateway.http.get("/api/me", headers=gateway.admin_headers())
    assert r.json()["is_admin"] is True
