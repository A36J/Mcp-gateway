from mcpgw.config import Settings


def test_csv_env(monkeypatch):
    monkeypatch.setenv("MCPGW_OWN_HOSTS", "console, gateway,postgres")
    monkeypatch.setenv("MCPGW_FEED_PUBLIC_KEYS", "abc=")
    monkeypatch.setenv("MCPGW_PUBLIC_URL", "https://gw.example.com/")
    s = Settings()
    assert s.own_hosts == ["console", "gateway", "postgres"]
    assert s.feed_public_keys == ["abc="]
    assert s.cimd_redirect_uris == ["http://127.0.0.1:8765/callback"]
    assert s.public_url == "https://gw.example.com"
