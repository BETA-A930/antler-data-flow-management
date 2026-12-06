import json

from antler_network import AntlerControlServer, FlowPolicy, FlowRule


def test_server_authorizes_only_matching_token():
    policy = FlowPolicy()
    server = AntlerControlServer("secret", policy=policy)

    assert server.handle({"token": "wrong", "command": "flow list"})["ok"] is False
    assert server.handle({"token": "secret", "command": "flow list"})["ok"] is True


def test_server_add_and_list_flow_rule():
    policy = FlowPolicy()
    server = AntlerControlServer("secret", policy=policy)

    result = server.handle({
        "token": "secret",
        "command": "flow add web tcp 10.0.0.0/24 10.0.1.10 443 allow",
    })
    assert result["ok"] is True

    result = server.handle({"token": "secret", "command": "flow list"})
    assert result["data"][0]["name"] == "web"


def test_router_apply_is_adapter_only():
    policy = FlowPolicy()
    policy.add(FlowRule("api", "tcp", "10.0.0.0/24", "10.0.2.5", 8443, "allow"))
    server = AntlerControlServer("secret", policy=policy)

    result = server.handle({"token": "secret", "command": "router apply"})
    assert result["ok"] is True
    assert result["data"]["applied"] is False
