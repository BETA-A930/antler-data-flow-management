from __future__ import annotations

import json

import pytest

from router_telemetry import RouterTelemetryAdapter


def test_router_api_requires_https():
    with pytest.raises(ValueError, match="HTTPS"):
        RouterTelemetryAdapter("http://router.local/api/", "secret")


def test_router_api_rejects_external_endpoint():
    with pytest.raises(ValueError, match="relative path"):
        RouterTelemetryAdapter("https://router.example/api/", "secret", "https://elsewhere.test/clients")


def test_router_api_rejects_path_traversal():
    with pytest.raises(ValueError, match="traversal"):
        RouterTelemetryAdapter("https://router.example/api/", "secret", "%2e%2e/private")


def test_normalizes_authorized_router_client_counters():
    data = RouterTelemetryAdapter._records({"clients": [
        {"device_id": "router-id-1", "name": "laptop", "interface": "wifi", "bytes_sent": 10, "bytes_received": 20, "last_seen": "now"},
        {"device_id": "bad-counter", "bytes_sent": -1, "bytes_received": 0},
        {"name": "missing-id", "bytes_sent": 1, "bytes_received": 1},
    ]})

    assert data == [{
        "device_id": "router-id-1", "name": "laptop", "interface": "wifi",
        "bytes_sent": 10, "bytes_received": 20, "last_seen": "now",
    }]


def test_router_response_requires_clients_list():
    with pytest.raises(RuntimeError, match="clients list"):
        RouterTelemetryAdapter._records({"devices": []})
