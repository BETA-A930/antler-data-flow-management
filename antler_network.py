from __future__ import annotations

import json
import shlex
import socket
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Protocol


@dataclass(frozen=True)
class FlowRule:
    name: str
    protocol: str
    source: str
    destination: str
    port: int | None = None
    action: str = "allow"


@dataclass(frozen=True)
class TrafficRecord:
    timestamp: str
    interface: str
    source: str
    destination: str
    protocol: str
    bytes_sent: int = 0
    bytes_received: int = 0


class FlowPolicy:
    def __init__(self) -> None:
        self.rules: dict[str, FlowRule] = {}

    def add(self, rule: FlowRule) -> None:
        if rule.action not in {"allow", "deny"}:
            raise ValueError("action must be allow or deny")
        self.rules[rule.name] = rule

    def remove(self, name: str) -> bool:
        return self.rules.pop(name, None) is not None

    def list_rules(self) -> list[FlowRule]:
        return sorted(self.rules.values(), key=lambda rule: rule.name)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps([asdict(rule) for rule in self.list_rules()], indent=2) + "\n",
            encoding="utf-8",
        )

    def load(self, path: str | Path) -> None:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.rules.clear()
        for item in data:
            self.add(FlowRule(**item))


class RouterAdapter(Protocol):
    def snapshot(self) -> dict[str, Any]: ...
    def traffic(self) -> dict[str, Any]: ...
    def apply(self, policy: FlowPolicy) -> dict[str, Any]: ...


class LocalObservingAdapter:
    """Read-only local network telemetry adapter.

    It reports interface counters, not packet contents. Vendor-specific adapters
    can replace it to expose router NetFlow, IPFIX, or SNMP telemetry.
    """

    def __init__(self) -> None:
        self._previous: dict[str, tuple[int, int]] = {}

    def _counters(self) -> dict[str, dict[str, int]]:
        try:
            from psutil import net_io_counters
        except ImportError:
            return {}

        result: dict[str, dict[str, int]] = {}
        for name, counters in net_io_counters(pernic=True).items():
            result[name] = {
                "bytes_sent": counters.bytes_sent,
                "bytes_recv": counters.bytes_recv,
                "packets_sent": counters.packets_sent,
                "packets_recv": counters.packets_recv,
                "errors_in": counters.errin,
                "errors_out": counters.errout,
                "drops_in": counters.dropin,
                "drops_out": counters.dropout,
            }
        return result

    def snapshot(self) -> dict[str, Any]:
        return {
            "connected": True,
            "source": "local-interface-counters",
            "interfaces": self._counters(),
            "traffic": self.traffic()["records"],
        }

    def traffic(self) -> dict[str, Any]:
        counters = self._counters()
        records: list[dict[str, Any]] = []
        for interface, values in counters.items():
            key = (values["bytes_sent"], values["bytes_recv"])
            previous = self._previous.get(interface)
            if previous is not None:
                sent_delta = max(0, key[0] - previous[0])
                recv_delta = max(0, key[1] - previous[1])
                if sent_delta or recv_delta:
                    records.append(asdict(TrafficRecord(
                        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        interface=interface,
                        source="local",
                        destination="network",
                        protocol="aggregate",
                        bytes_sent=sent_delta,
                        bytes_received=recv_delta,
                    )))
            self._previous[interface] = key

        return {
            "source": "local-interface-counters",
            "privacy": "No packet payload or Wi-Fi security keys are collected",
            "records": records,
        }

    def apply(self, policy: FlowPolicy) -> dict[str, Any]:
        return {
            "applied": False,
            "reason": "No router API adapter configured",
            "rule_count": len(policy.rules),
        }


class TrafficPolicyAdapter:
    """Filters aggregate telemetry through the current flow policy."""

    def __init__(self, policy: FlowPolicy, adapter: RouterAdapter) -> None:
        self.policy = policy
        self.adapter = adapter

    def snapshot(self) -> dict[str, Any]:
        base = self.adapter.snapshot()
        traffic = self.adapter.traffic()
        base["traffic"] = traffic["records"]
        base["traffic_source"] = traffic["source"]
        base["privacy"] = traffic.get("privacy")
        return base


@dataclass(frozen=True)
class ControlRequest:
    token: str
    command: str


class AntlerControlServer:
    """Local central server that serves authorized remote clients."""

    def __init__(
        self,
        token: str,
        policy: FlowPolicy | None = None,
        adapter: RouterAdapter | None = None,
        host: str = "127.0.0.1",
        port: int = 6777,
    ) -> None:
        if not token:
            raise ValueError("token is required")
        self.token = token
        self.policy = policy or FlowPolicy()
        self.adapter = adapter or LocalObservingAdapter()
        self.host = host
        self.port = port

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(request, dict) or request.get("token") != self.token:
            return {"ok": False, "error": "unauthorized"}

        command = str(request.get("command", "")).strip()
        if command == "status":
            return {"ok": True, "data": self.adapter.snapshot()}
        if command == "traffic":
            return {"ok": True, "data": self.adapter.traffic()}
        if command == "flow list":
            return {"ok": True, "data": [asdict(r) for r in self.policy.list_rules()]}
        if command == "router apply":
            return {"ok": True, "data": self.adapter.apply(self.policy)}

        parts = shlex.split(command)
        if parts[:2] == ["flow", "add"]:
            if len(parts) not in {7, 8}:
                return {"ok": False, "error": "usage: flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]"}
            try:
                port = int(parts[6]) if len(parts) >= 7 else None
                action = parts[7].lower() if len(parts) == 8 else "allow"
                self.policy.add(FlowRule(parts[2], parts[3].lower(), parts[4], parts[5], port, action))
            except (ValueError, IndexError) as error:
                return {"ok": False, "error": str(error)}
            return {"ok": True, "data": f"Added flow rule '{parts[2]}'."}
        if parts[:2] == ["flow", "remove"] and len(parts) == 3:
            removed = self.policy.remove(parts[2])
            return {"ok": True, "data": "Removed." if removed else "Flow rule not found."}
        return {"ok": False, "error": f"unknown command: {command}"}

    def serve_forever(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            while True:
                connection, _ = listener.accept()
                thread = threading.Thread(target=self._serve_connection, args=(connection,), daemon=True)
                thread.start()

    def _serve_connection(self, connection: socket.socket) -> None:
        with connection:
            chunks: list[bytes] = []
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
            try:
                request = json.loads(b"".join(chunks).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                response = {"ok": False, "error": "invalid JSON"}
            else:
                response = self.handle(request)
            connection.sendall(json.dumps(response).encode("utf-8"))


class AntlerControlClient:
    def __init__(self, host: str, port: int, token: str) -> None:
        self.host = host
        self.port = port
        self.token = token

    def execute(self, command: str) -> dict[str, Any]:
        with socket.create_connection((self.host, self.port), timeout=10) as connection:
            payload = json.dumps({"token": self.token, "command": command}).encode("utf-8")
            connection.sendall(payload)
            connection.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        return json.loads(b"".join(chunks).decode("utf-8"))


class AntlerNetworkShell:
    def __init__(self, client: AntlerControlClient | None = None) -> None:
        self.client = client
        self.policy = FlowPolicy()

    def execute(self, line: str) -> str:
        if self.client:
            response = self.client.execute(line.strip())
            if not response.get("ok"):
                return f"antler: {response.get('error', 'request failed')}"
            data = response.get("data")
            if isinstance(data, list):
                if not data:
                    return "No flow rules configured."
                lines = ["NAME\tPROTOCOL\tSOURCE\tDESTINATION\tPORT\tACTION"]
                lines.extend(
                    f"{r['name']}\t{r['protocol']}\t{r['source']}\t{r['destination']}\t"
                    f"{r['port'] if r['port'] is not None else '*'}\t{r['action']}"
                    for r in data
                )
                return "\n".join(lines)
            if isinstance(data, dict):
                return json.dumps(data, indent=2)
            return str(data)

        try:
            args = shlex.split(line.strip())
        except ValueError as error:
            return f"antler: {error}"
        if not args:
            return ""
        if args == ["help"]:
            return "flow list | flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny] | flow remove NAME | policy save PATH | policy load PATH | status | traffic | router apply"
        if args[:2] == ["flow", "list"]:
            if not self.policy.rules:
                return "No flow rules configured."
            lines = ["NAME\tPROTOCOL\tSOURCE\tDESTINATION\tPORT\tACTION"]
            lines.extend(
                f"{r.name}\t{r.protocol}\t{r.source}\t{r.destination}\t{r.port if r.port is not None else '*'}\t{r.action}"
                for r in self.policy.list_rules()
            )
            return "\n".join(lines)
        if args[:2] == ["flow", "remove"] and len(args) == 3:
            return "Removed." if self.policy.remove(args[2]) else "Flow rule not found."
        if args[:2] == ["flow", "add"]:
            if len(args) not in {7, 8}:
                return "Usage: flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]"
            try:
                port = int(args[6]) if len(args) >= 7 else None
                action = args[7] if len(args) == 8 else "allow"
                self.policy.add(FlowRule(args[2], args[3].lower(), args[4], args[5], port, action.lower()))
            except ValueError as error:
                return f"antler: {error}"
            return f"Added flow rule '{args[2]}'."
        if args[:2] == ["policy", "save"] and len(args) == 3:
            self.policy.save(args[2])
            return f"Policy saved to {args[2]}"
        if args[:2] == ["policy", "load"] and len(args) == 3:
            try:
                self.policy.load(args[2])
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as error:
                return f"antler: {error}"
            return f"Policy loaded from {args[2]}"
        local_adapter = LocalObservingAdapter()
        if args == ["status"]:
            return json.dumps(local_adapter.snapshot(), indent=2)
        if args == ["traffic"]:
            return json.dumps(local_adapter.traffic(), indent=2)
        if args == ["router", "apply"]:
            return json.dumps(local_adapter.apply(self.policy), indent=2)
        return f"antler: unknown command: {' '.join(args)}"


def main() -> int:
    shell = AntlerNetworkShell()
    print("Antler network data-flow manager — type 'help' for commands")
    while True:
        try:
            output = shell.execute(input("antler flow> "))
            if output:
                print(output)
        except EOFError:
            return 0
        except KeyboardInterrupt:
            print()


if __name__ == "__main__":
    raise SystemExit(main())
