from __future__ import annotations

import json
import shlex
import socket
import ssl
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from database_api import DatabaseApiClient, DatabaseApiError
from router_telemetry import RouterTelemetryAdapter


@dataclass(frozen=True)
class FlowRule:
    name: str
    protocol: str
    source: str
    destination: str
    port: int | None = None
    action: str = "allow"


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
        if not isinstance(data, list):
            raise ValueError("policy must be a JSON list")
        loaded = FlowPolicy()
        for item in data:
            loaded.add(FlowRule(**item))
        self.rules = loaded.rules


class RouterAdapter(Protocol):
    def snapshot(self) -> dict[str, Any]: ...
    def traffic(self) -> dict[str, Any]: ...
    def apply(self, policy: FlowPolicy) -> dict[str, Any]: ...


class LocalObservingAdapter:
    """Read-only aggregate counters for this computer's own interfaces."""

    def __init__(self) -> None:
        self._previous: dict[str, tuple[int, int]] = {}

    def _counters(self) -> dict[str, Any]:
        try:
            import psutil
        except ImportError:
            return {}
        return psutil.net_io_counters(pernic=True) or {}

    def snapshot(self) -> dict[str, Any]:
        return {
            "connected": True,
            "source": "local-interface-counters",
            "interfaces": {
                name: {"bytes_sent": stats.bytes_sent, "bytes_received": stats.bytes_recv}
                for name, stats in self._counters().items()
            },
            "traffic": self.traffic()["records"],
        }

    def traffic(self) -> dict[str, Any]:
        records: list[dict[str, Any]] = []
        for interface, stats in self._counters().items():
            current = (stats.bytes_sent, stats.bytes_recv)
            previous = self._previous.get(interface)
            if previous is not None:
                sent = max(0, current[0] - previous[0])
                received = max(0, current[1] - previous[1])
                if sent or received:
                    records.append({
                        "device_id": "this-computer",
                        "name": interface,
                        "interface": interface,
                        "bytes_sent": sent,
                        "bytes_received": received,
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    })
            self._previous[interface] = current
        return {
            "source": "local-interface-counters",
            "privacy": "Aggregate counters only; no packet payload is captured.",
            "records": records,
        }

    def apply(self, policy: FlowPolicy) -> dict[str, Any]:
        return {
            "applied": False,
            "reason": "No router policy adapter configured",
            "rule_count": len(policy.rules),
        }


def create_server_tls_context(cert_file: str, key_file: str, client_ca_file: str | None = None) -> ssl.SSLContext:
    """Create a TLS server context; optionally require trusted client certificates."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    if client_ca_file:
        context.load_verify_locations(cafile=client_ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def create_client_tls_context(ca_file: str | None = None) -> ssl.SSLContext:
    """Create a certificate-validating TLS client context."""
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


@dataclass(frozen=True)
class ControlRequest:
    token: str
    command: str


class AntlerControlServer:
    """TLS-protected central server for authenticated Antler clients."""

    MAX_REQUEST_BYTES = 1_048_576

    def __init__(
        self,
        token: str,
        policy: FlowPolicy | None = None,
        adapter: RouterAdapter | None = None,
        host: str = "127.0.0.1",
        port: int = 6777,
        tls_context: ssl.SSLContext | None = None,
    ) -> None:
        if not token:
            raise ValueError("token is required")
        self.token = token
        self.policy = policy or FlowPolicy()
        if adapter is None:
            try:
                adapter = RouterTelemetryAdapter.from_env()
            except (ValueError, RuntimeError):
                adapter = LocalObservingAdapter()
        self.adapter = adapter
        self.host = host
        self.port = port
        self.tls_context = tls_context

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

        try:
            parts = shlex.split(command)
        except ValueError as error:
            return {"ok": False, "error": str(error)}
        if parts[:2] == ["database", "get"] and len(parts) == 3:
            try:
                data = DatabaseApiClient.from_env().get(parts[2])
            except (DatabaseApiError, ValueError) as error:
                return {"ok": False, "error": str(error)}
            return {"ok": True, "data": data}
        if parts[:2] == ["flow", "add"]:
            if len(parts) not in {5, 6, 7}:
                return {"ok": False, "error": "usage: flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]"}
            try:
                port = int(parts[5]) if len(parts) >= 6 else None
                action = parts[6].lower() if len(parts) == 7 else "allow"
                self.policy.add(FlowRule(parts[1], parts[2].lower(), parts[3], parts[4], port, action))
            except ValueError as error:
                return {"ok": False, "error": str(error)}
            return {"ok": True, "data": f"Added flow rule '{parts[1]}'."}
        if parts[:2] == ["flow", "remove"] and len(parts) == 3:
            removed = self.policy.remove(parts[2])
            return {"ok": True, "data": "Removed." if removed else "Flow rule not found."}
        return {"ok": False, "error": f"unknown command: {command}"}

    def serve_forever(self) -> None:
        if self.tls_context is None:
            raise RuntimeError("TLS is required; configure a server certificate and private key")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            while True:
                connection, _ = listener.accept()
                thread = threading.Thread(target=self._serve_connection, args=(connection,), daemon=True)
                thread.start()

    def _serve_connection(self, raw_connection: socket.socket) -> None:
        if self.tls_context is None:
            raw_connection.close()
            return
        try:
            connection = self.tls_context.wrap_socket(raw_connection, server_side=True)
        except (OSError, ssl.SSLError):
            raw_connection.close()
            return
        with connection:
            connection.settimeout(10)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.MAX_REQUEST_BYTES:
                    connection.sendall(json.dumps({"ok": False, "error": "request too large"}).encode())
                    return
                chunks.append(chunk)
            try:
                request = json.loads(b"".join(chunks).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                response = {"ok": False, "error": "invalid JSON"}
            else:
                response = self.handle(request)
            connection.sendall(json.dumps(response).encode("utf-8"))


class AntlerControlClient:
    def __init__(
        self,
        host: str,
        port: int,
        token: str,
        tls_context: ssl.SSLContext | None = None,
        client_cert: str | None = None,
        client_key: str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.token = token
        self.tls_context = tls_context
        if bool(client_cert) != bool(client_key):
            raise ValueError("both client certificate and key are required")
        if client_cert and client_key:
            if self.tls_context is None:
                raise ValueError("TLS context is required for a client certificate")
            self.tls_context.load_cert_chain(client_cert, client_key)

    def execute(self, command: str) -> dict[str, Any]:
        if self.tls_context is None:
            raise RuntimeError("TLS is required for remote connections")
        with socket.create_connection((self.host, self.port), timeout=10) as raw_connection:
            with self.tls_context.wrap_socket(raw_connection, server_hostname=self.host) as connection:
                connection.settimeout(10)
                payload = json.dumps({"token": self.token, "command": command}).encode("utf-8")
                connection.sendall(payload)
                connection.shutdown(socket.SHUT_WR)
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > AntlerControlServer.MAX_REQUEST_BYTES:
                        raise RuntimeError("Antler server response was too large")
                    chunks.append(chunk)
        return json.loads(b"".join(chunks).decode("utf-8"))


class AntlerNetworkShell:
    def __init__(self, client: AntlerControlClient | None = None) -> None:
        self.client = client
        self.policy = FlowPolicy()
        self.adapter = LocalObservingAdapter()

    @staticmethod
    def _render_traffic(data: dict[str, Any]) -> str:
        records = data.get("records", [])
        if not records:
            return f"No traffic samples available (source: {data.get('source', 'unknown')})."
        lines = ["DEVICE\tINTERFACE\tSENT BYTES\tRECEIVED BYTES\tLAST SEEN"]
        for record in records:
            lines.append(
                f"{record.get('name', record.get('device_id', 'unknown'))}\t"
                f"{record.get('interface', '-') }\t{record.get('bytes_sent', 0)}\t"
                f"{record.get('bytes_received', 0)}\t{record.get('timestamp', record.get('last_seen', '-'))}"
            )
        return "\n".join(lines)

    def _traffic_watch(self, interval: float, samples: int) -> str:
        output: list[str] = []
        for index in range(samples):
            try:
                response = self.client.execute("traffic") if self.client else {"ok": True, "data": self.adapter.traffic()}
            except (OSError, RuntimeError, ValueError) as error:
                return f"antler: traffic watch stopped: {error}"
            if not response.get("ok"):
                return f"antler: {response.get('error', 'traffic query failed')}"
            output.append(f"Sample {index + 1}/{samples}\n{self._render_traffic(response.get('data', {}))}")
            if index + 1 < samples:
                time.sleep(interval)
        return "\n\n".join(output)

    def execute(self, line: str) -> str:
        try:
            args = shlex.split(line.strip())
        except ValueError as error:
            return f"antler: {error}"
        if not args:
            return ""
        if args[:2] == ["traffic", "watch"]:
            if len(args) > 4:
                return "Usage: traffic watch [INTERVAL_SECONDS] [SAMPLES]"
            try:
                interval = float(args[2]) if len(args) > 2 else 2.0
                samples = int(args[3]) if len(args) > 3 else 5
            except ValueError:
                return "antler: interval and sample count must be numeric"
            if not 0.2 <= interval <= 60 or not 1 <= samples <= 100:
                return "antler: interval must be 0.2–60 seconds and samples 1–100"
            return self._traffic_watch(interval, samples)

        command = line.strip()
        if self.client:
            try:
                response = self.client.execute(command)
            except (OSError, RuntimeError, ValueError) as error:
                return f"antler: {error}"
            if not response.get("ok"):
                return f"antler: {response.get('error', 'request failed')}"
            data = response.get("data")
            if command == "traffic" and isinstance(data, dict):
                return self._render_traffic(data)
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

        if args == ["help"]:
            return "flow list | flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny] | flow remove NAME | policy save PATH | policy load PATH | status | traffic | traffic watch [INTERVAL_SECONDS] [SAMPLES] | database get PATH | router apply"
        if args[:2] == ["database", "get"] and len(args) == 3:
            try:
                return json.dumps(DatabaseApiClient.from_env().get(args[2]), indent=2)
            except (DatabaseApiError, ValueError) as error:
                return f"antler: {error}"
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
            if len(args) not in {5, 6, 7}:
                return "Usage: flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]"
            try:
                port = int(args[5]) if len(args) >= 6 else None
                action = args[6] if len(args) == 7 else "allow"
                self.policy.add(FlowRule(args[1], args[2].lower(), args[3], args[4], port, action.lower()))
            except ValueError as error:
                return f"antler: {error}"
            return f"Added flow rule '{args[1]}'."
        if args[:2] == ["policy", "save"] and len(args) == 3:
            self.policy.save(args[2])
            return f"Policy saved to {args[2]}"
        if args[:2] == ["policy", "load"] and len(args) == 3:
            try:
                self.policy.load(args[2])
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as error:
                return f"antler: {error}"
            return f"Policy loaded from {args[2]}"
        if args == ["status"]:
            return json.dumps(self.adapter.snapshot(), indent=2)
        if args == ["traffic"]:
            return self._render_traffic(self.adapter.traffic())
        if args == ["router", "apply"]:
            return json.dumps(self.adapter.apply(self.policy), indent=2)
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
