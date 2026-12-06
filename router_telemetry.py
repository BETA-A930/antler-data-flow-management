from __future__ import annotations

import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen


class RouterTelemetryError(RuntimeError):
    """Sanitized router telemetry API error."""


class RouterTelemetryAdapter:
    """Read-only adapter for router APIs exposing aggregate per-client counters.

    Expected JSON: {"clients": [{"device_id": "...", "name": "...",
    "interface": "...", "bytes_sent": 10, "bytes_received": 20,
    "last_seen": "ISO-8601"}]}. Raw packets and payloads are not collected.
    """

    MAX_RESPONSE_BYTES = 1_048_576

    def __init__(self, base_url: str, api_key: str, endpoint: str = "clients") -> None:
        base = urlsplit(base_url)
        if base.scheme.lower() != "https" or not base.hostname:
            raise ValueError("router API URL must be HTTPS")
        if base.username or base.password or base.query or base.fragment:
            raise ValueError("router API base URL must not include credentials, query, or fragment")
        if not api_key:
            raise ValueError("router API key is required")
        self.base_url = base_url.rstrip("/") + "/"
        self.api_key = api_key
        self.endpoint = self._validate_endpoint(endpoint)
        self.auth_header = os.environ.get("ANTLER_ROUTER_AUTH_HEADER", "Authorization")
        self.auth_scheme = os.environ.get("ANTLER_ROUTER_AUTH_SCHEME", "Bearer")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", self.auth_header):
            raise ValueError("invalid router authentication header")
        if "\r" in self.auth_scheme or "\n" in self.auth_scheme:
            raise ValueError("invalid router authentication scheme")

    @classmethod
    def from_env(cls) -> "RouterTelemetryAdapter":
        base_url = os.environ.get("ANTLER_ROUTER_API_URL", "").strip()
        api_key = os.environ.get("ANTLER_ROUTER_API_KEY", "")
        if not base_url or not api_key:
            raise ValueError("router API is not configured")
        endpoint = os.environ.get("ANTLER_ROUTER_CLIENTS_ENDPOINT", "clients")
        return cls(base_url, api_key, endpoint)

    @staticmethod
    def _validate_endpoint(endpoint: str) -> str:
        endpoint = endpoint.strip()
        parsed = urlsplit(endpoint)
        if not endpoint or parsed.scheme or parsed.netloc or parsed.fragment or endpoint.startswith("//") or "\\" in endpoint:
            raise ValueError("router API endpoint must be a relative path")
        if any(segment == ".." for segment in unquote(parsed.path).split("/")):
            raise ValueError("router API endpoint path traversal is not allowed")
        return endpoint.lstrip("/")

    def _fetch(self) -> dict[str, object]:
        url = self.base_url + self.endpoint
        base = urlsplit(self.base_url)
        target = urlsplit(url)
        if target.hostname != base.hostname or target.port != base.port or target.scheme != "https":
            raise RouterTelemetryError("router endpoint must remain on configured HTTPS host")
        auth_value = f"{self.auth_scheme} {self.api_key}".strip()
        request = Request(url, headers={self.auth_header: auth_value, "Accept": "application/json"}, method="GET")
        try:
            with urlopen(request, timeout=10, context=ssl.create_default_context()) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and int(content_length) > self.MAX_RESPONSE_BYTES:
                    raise RouterTelemetryError("router telemetry response exceeds 1 MiB")
                body = response.read(self.MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            raise RouterTelemetryError(f"router API returned HTTP {error.code}") from None
        except (URLError, TimeoutError, OSError, ssl.SSLError):
            raise RouterTelemetryError("could not connect to router telemetry API") from None
        if len(body) > self.MAX_RESPONSE_BYTES:
            raise RouterTelemetryError("router telemetry response exceeds 1 MiB")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RouterTelemetryError("router API response was not valid JSON") from None
        if not isinstance(data, dict):
            raise RouterTelemetryError("router API response must be a JSON object")
        return data

    @staticmethod
    def _records(data: dict[str, object]) -> list[dict[str, object]]:
        clients = data.get("clients")
        if not isinstance(clients, list):
            raise RouterTelemetryError("router API response must contain a clients list")
        records: list[dict[str, object]] = []
        for item in clients:
            if not isinstance(item, dict):
                continue
            device_id = item.get("device_id")
            if not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 128:
                continue
            name = item.get("name", device_id)
            interface = item.get("interface", "-")
            sent = item.get("bytes_sent", 0)
            received = item.get("bytes_received", 0)
            if not isinstance(name, str) or not isinstance(interface, str):
                continue
            if type(sent) is not int or type(received) is not int or sent < 0 or received < 0:
                continue
            records.append({
                "device_id": device_id,
                "name": name[:128],
                "interface": interface[:128],
                "bytes_sent": sent,
                "bytes_received": received,
                "last_seen": str(item.get("last_seen", "unknown"))[:64],
            })
        return records

    def traffic(self) -> dict[str, object]:
        records = self._records(self._fetch())
        return {
            "source": "authorized-router-api",
            "privacy": "Read-only aggregate per-device counters; no packet payload capture.",
            "records": records,
        }

    def snapshot(self) -> dict[str, object]:
        traffic = self.traffic()
        return {
            "connected": True,
            "source": traffic["source"],
            "device_count": len(traffic["records"]),
            "traffic": traffic["records"],
            "privacy": traffic["privacy"],
        }

    def apply(self, policy: object) -> dict[str, object]:
        return {
            "applied": False,
            "reason": "Router telemetry adapter is read-only",
            "rule_count": len(getattr(policy, "rules", {})),
        }
