import json
from pathlib import Path

from antler_network import AntlerNetworkShell, FlowPolicy, FlowRule


def test_add_and_list_flow_rule():
    shell = AntlerNetworkShell()
    result = shell.execute("flow add web tcp 10.0.0.0/24 10.0.1.10 443 allow")
    assert result == "Added flow rule 'web'."
    listing = shell.execute("flow list")
    assert "web" in listing
    assert "443" in listing


def test_remove_flow_rule():
    shell = AntlerNetworkShell()
    shell.execute("flow add dns udp 10.0.0.0/24 1.1.1.1 53 deny")
    assert shell.execute("flow remove dns") == "Removed."
    assert "dns" not in shell.execute("flow list")


def test_policy_save_and_load(tmp_path: Path):
    policy = FlowPolicy()
    policy.add(FlowRule("api", "tcp", "10.0.0.0/24", "10.0.2.5", 8443, "allow"))
    path = tmp_path / "policy.json"
    policy.save(path)

    loaded = FlowPolicy()
    loaded.load(path)
    assert loaded.rules["api"].port == 8443
