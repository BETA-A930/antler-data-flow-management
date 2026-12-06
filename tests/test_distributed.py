from __future__ import annotations

from antler_network import (
    AntlerControlClient,
    AntlerControlServer,
    AntlerNetworkShell,
    FlowPolicy,
    LocalObservingAdapter,
    create_client_tls_context,
    create_server_tls_context,
)


def test_server_requires_token():
    import pytest

    with pytest.raises(ValueError, match="token"):
        AntlerControlServer("")


def test_server_authorizes_only_matching_token():
    server = AntlerControlServer("secret", policy=FlowPolicy())

    assert server.handle({"token": "wrong", "command": "flow list"})["ok"] is False
    assert server.handle({"token": "secret", "command": "flow list"})["ok"] is True


def test_router_apply_is_read_only_by_default():
    server = AntlerControlServer("secret", policy=FlowPolicy())

    result = server.handle({"token": "secret", "command": "router apply"})

    assert result["data"]["applied"] is False


def test_remote_client_refuses_plaintext():
    import pytest

    client = AntlerControlClient("localhost", 6777, "secret")
    with pytest.raises(RuntimeError, match="TLS is required"):
        client.execute("status")


def test_tls_contexts_enforce_certificate_verification():
    client_context = create_client_tls_context()

    assert client_context.check_hostname is True
    assert client_context.verify_mode == 2  # ssl.CERT_REQUIRED


def test_server_cannot_start_without_tls():
    import pytest

    server = AntlerControlServer("secret")
    with pytest.raises(RuntimeError, match="TLS is required"):
        server.serve_forever()


def test_traffic_watch_validation():
    shell = AntlerNetworkShell()
    assert "interval must be" in shell.execute("traffic watch 100 2")
    assert "numeric" in shell.execute("traffic watch nope 2")


def test_local_traffic_contract():
    data = LocalObservingAdapter().traffic()

    assert data["source"] == "local-interface-counters"
    assert "no packet payload" in data["privacy"].lower()
    assert isinstance(data["records"], list)
