from database_api import DatabaseApiClient, DatabaseApiError


def test_server_database_get_requires_env_config(monkeypatch):
    from antler_network import AntlerControlServer

    monkeypatch.delenv("ANTLER_DATABASE_API_URL", raising=False)
    monkeypatch.delenv("ANTLER_DATABASE_API_KEY", raising=False)
    server = AntlerControlServer("secret")

    result = server.handle({"token": "secret", "command": "database get /records"})

    assert result["ok"] is False
    assert "ANTLER_DATABASE_API_URL" in result["error"]


def test_shell_database_get_requires_env_config(monkeypatch):
    from antler_network import AntlerNetworkShell

    monkeypatch.delenv("ANTLER_DATABASE_API_URL", raising=False)
    monkeypatch.delenv("ANTLER_DATABASE_API_KEY", raising=False)

    assert "ANTLER_DATABASE_API_URL" in AntlerNetworkShell().execute("database get /records")
