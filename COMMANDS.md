# Antler Command Reference

This command reference describes the TLS-enabled implementation on the
`feature/central-client-architecture` branch.

## Launch modes

Start the TLS central server (certificate SAN must match client `--host`):

```bash
export ANTLER_TOKEN='long-random-secret'
python3 antler_server.py server --host 0.0.0.0 --port 6777 --tls-cert server.crt --tls-key server.key
```

Optional mutual TLS requires a client certificate issued by this CA:

```bash
python3 antler_server.py server --host 0.0.0.0 --port 6777 \
  --tls-cert server.crt --tls-key server.key --client-ca-file client-ca.crt
```

Connect a TLS client using system trust or a CA file:

```bash
export ANTLER_TOKEN='long-random-secret'
python3 antler_server.py client --host antler-core.example.net --port 6777 --ca-file ca.crt
```

Mutual TLS client options:

```text
--client-cert CERTIFICATE_PEM
--client-key PRIVATE_KEY_PEM
```

Server options: `--host`, `--port`, `--token-env`, `--tls-cert`, `--tls-key`,
and optional `--client-ca-file`.
Client options: `--host`, `--port`, `--token-env`, optional `--ca-file`, and
optional paired `--client-cert`/`--client-key`.

## Flow and policy commands

```text
flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]
flow list
flow remove NAME
policy save PATH
policy load PATH
```

Examples:

```text
flow add https tcp 192.168.1.0/24 192.168.1.10 443 allow
flow add blocked-dns udp 192.168.1.0/24 1.1.1.1 53 deny
flow list
flow remove blocked-dns
policy save policy.json
policy load policy.json
```

These commands maintain policy data. The telemetry adapter is read-only; policy
rules are not enforced by the default router integration.

## Traffic and status

```text
status
traffic
traffic watch [INTERVAL_SECONDS] [SAMPLES]
```

Examples:

```text
traffic
traffic watch
traffic watch 2 10
```

The watch defaults to 2-second intervals and 5 samples; allowed intervals are
0.2–60 seconds and sample counts are 1–100. Traffic output consists of
router-provided per-device IDs/names and aggregate byte counters, or local
aggregate interface counters. It does not include packet contents.

## Router telemetry configuration

Set on the central server:

```bash
ANTLER_ROUTER_API_URL='https://router.example.net/api/v1/'
ANTLER_ROUTER_API_KEY='read-only-secret'
ANTLER_ROUTER_CLIENTS_ENDPOINT='clients'
```

Optional authentication header settings:

```bash
ANTLER_ROUTER_AUTH_HEADER='X-API-Key'
ANTLER_ROUTER_AUTH_SCHEME=''
```

The router must expose a read-only HTTPS JSON endpoint returning a `clients`
array with `device_id`, `name`, `interface`, `bytes_sent`, `bytes_received`, and
optional `last_seen` fields. `traffic` reads one current sample. `traffic watch`
polls for a short live view. A router-specific adapter is needed when the
vendor API uses a different schema.

## Database API

Set on the central server:

```bash
ANTLER_DATABASE_API_URL='https://api.example.com/v1/'
ANTLER_DATABASE_API_KEY='secret'
```

Optional `ANTLER_DATABASE_AUTH_HEADER` and `ANTLER_DATABASE_AUTH_SCHEME` select
the API's auth header style. Query a relative path using GET:

```text
database get /records?limit=10
```

## General shell (`python3 cli.py`)

```text
alias [name=value]
unalias NAME
cd [directory]
pwd
clear
echo [text]
env
exit
help
```

Ordinary OS commands are passed to the operating system. Simple pipelines and
output redirection are supported:

```text
ls -la | grep antler
ls -la > listing.txt
```

## Security boundaries

- TLS 1.2+ is required for remote Antler client/server connections.
- Clients verify server trust and hostname; mutual TLS is optional.
- Never commit tokens, router keys, certificates, or private keys.
- Keep router API keys read-only and restricted to the managed router.
- No packet payload capture or Wi-Fi identity inference is provided.
