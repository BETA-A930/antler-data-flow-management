from antler_network import AntlerControlServer, FlowPolicy, LocalObservingAdapter


def test_server_authorizes_only_matching_token():
    policy = FlowPolicy()
    server = AntlerControlServer("secret", policy=policy)

    assert server.handle({"token": "wrong", "command": "traffic"})["ok"] is False
    assert server.handle({"token": "secret", "command": "traffic"})["ok"] is True


def test_local_adapter_returns_privacy_safe_traffic_schema():
    data = LocalObservingAdapter().traffic()

    assert data["source"] == "local-interface-counters"
    assert "No packet payload" in data["privacy"]
    assert isinstance(data["records"], list)


def test_server_traffic_is_authorized():
    server = AntlerControlServer("secret", policy=FlowPolicy())

    result = server.handle({"token": "secret", "command": "traffic"})
    assert result["ok"] is True
    assert "records" in result["data"]
