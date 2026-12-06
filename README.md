# Antler

Antler is a Python command-line data-flow manager with a TLS-protected central server, remote clients, local interface counters, and optional read-only HTTPS telemetry adapters.

## Start the central server

Create a server certificate and key from your organization's trusted CA, with the server hostname/IP in its SAN. Configure the central server:

```bash
export ANTLER_TOKEN='use-a-long-random-secret'
python3 antler_server.py server --host 0.0.0.0 --port 6777 --tls-cert server.crt --tls-key server.key
```

To require mutual TLS, configure a CA that issued client certificates:

```bash
python3 antler_server.py server --host 0.0.0.0 --port 6777 \
  --tls-cert server.crt --tls-key server.key --client-ca-file client-ca.crt
```

## Connect remote clients

Clients validate the server certificate using the operating-system trust store, or a CA file you specify:

```bash
export ANTLER_TOKEN='use-a-long-random-secret'
python3 antler_server.py client --host antler-core.example.net --port 6777 --ca-file ca.crt
```

For mutual TLS, also supply a client certificate and private key:

```bash
python3 antler_server.py client --host antler-core.example.net --port 6777 \
  --ca-file ca.crt --client-cert device.crt --client-key device.key
```

Antler requires TLS 1.2 or newer, validates server certificates and hostnames, and never offers a plaintext remote mode. Use certificates from a trusted CA and keep private keys secure. Firewall the server to trusted clients; do not expose it directly to the public Internet.

## Router-wide, per-device traffic metadata

Antler can display per-device aggregate byte counters from an **authorized router API** that returns JSON in this format:

```json
{
  "clients": [
    {
      "device_id": "router-assigned-id",
      "name": "work-laptop",
      "interface": "wifi-5g",
      "bytes_sent": 12345,
      "bytes_received": 67890,
      "last_seen": "2026-12-06T12:00:00Z"
    }
  ]
}
```

Configure the router's read-only API credentials on the central server:

```bash
export ANTLER_ROUTER_API_URL='https://router.example.net/api/v1/'
export ANTLER_ROUTER_API_KEY='read-only-secret'
export ANTLER_ROUTER_CLIENTS_ENDPOINT='clients'
# Optional alternative to Authorization: Bearer <key>:
export ANTLER_ROUTER_AUTH_HEADER='X-API-Key'
export ANTLER_ROUTER_AUTH_SCHEME=''
```

The API must be HTTPS with a valid certificate. Antler fetches the configured relative endpoint using GET, validates and bounds the JSON response, and displays only router-provided identifiers and aggregate counters. Router APIs vary; if your router cannot provide this schema, a vendor-specific adapter is needed. The default local adapter can show aggregate counters for the Antler computer only (install `psutil`); it cannot see all devices on the Wi-Fi network.

From the local or remote prompt:

```text
status
traffic
traffic watch 2 10
```

`traffic watch 2 10` polls every 2 seconds and renders 10 samples. Use `traffic watch [INTERVAL_SECONDS] [SAMPLES]`; interval is 0.2–60 seconds and samples 1–100. The router adapter is read-only and does not apply firewall changes.

## Other commands

```text
flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]
flow list
flow remove NAME
policy save PATH
policy load PATH
database get /relative/api/path
router apply
help
exit
```

The database connector also uses an HTTPS JSON API and server-side API key. Configure `ANTLER_DATABASE_API_URL` and `ANTLER_DATABASE_API_KEY` on the central server. It supports GET only.

## Important privacy boundary

Antler provides **metadata-only** monitoring: device labels/IDs and aggregate byte counters supplied by the authorized router. It does not perform Wi-Fi deauthentication, bypass encryption, capture packet payloads, inspect message contents, or derive device identities from packet interception. If packet-content diagnostics are legally and operationally necessary, use your router/vendor's documented, consented diagnostic tools and data-handling controls instead.

## Tests

```bash
python3 -m pip install pytest psutil
python3 -m pytest
```
