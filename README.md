# Antler

Antler is a Python command-line data-flow manager with a central server, remote clients, local traffic counters, and an optional read-only JSON REST API connector.

## Run locally

```bash
python3 antler_network.py
```

## Central and remote modes

Run the central server on the core computer:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py server --host 127.0.0.1 --port 6777
```

Connect from another computer through a trusted LAN, VPN, or SSH tunnel:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py client --host CORE_COMPUTER_IP --port 6777
```

The shared-token transport is not encrypted by Antler itself. Do not expose it directly to the Internet; use a VPN/SSH tunnel or a TLS-terminating reverse proxy.

## Database REST API (read-only)

Configure the database's HTTPS REST API credentials on the **central server**, not on remote client computers:

```bash
export ANTLER_DATABASE_API_URL='https://api.example.com/v1/'
export ANTLER_DATABASE_API_KEY='your-secret-key'
# Defaults to Authorization: Bearer <key>.
# For providers that use X-API-Key instead:
export ANTLER_DATABASE_AUTH_HEADER='X-API-Key'
export ANTLER_DATABASE_AUTH_SCHEME=''
```

From the central or remote Antler terminal, call a relative API endpoint:

```text
database get /records?limit=10
```

Antler performs HTTPS GET only, requires valid TLS certificates, limits responses to 1 MiB, and parses JSON. It rejects absolute URLs and path traversal. The API key is never entered as a command, returned to the client, or included in error messages. The API service must expose the database resource as a REST/JSON API; this does not connect directly to arbitrary database ports or execute SQL.

## Other commands

```text
flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]
flow list
flow remove NAME
status
traffic
router apply
policy save PATH
policy load PATH
```

Traffic telemetry depends on the configured local or router adapter. The default router adapter does not apply firewall changes. Router-wide/per-device data requires an authorized vendor API, SNMP, NetFlow, or IPFIX adapter.

## Security

- Use dedicated, least-privilege API keys; prefer read-only access.
- Keep tokens in environment variables or a secret manager and rotate them regularly.
- Do not log request headers or secrets.
- Do not access databases or network traffic without authorization.
