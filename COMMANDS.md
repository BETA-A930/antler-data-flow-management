# Antler Command Reference

This document lists commands available in the Antler software on the
`feature/central-client-architecture` branch.

> Current limitation: `traffic` and `router apply` depend on adapters. The
> default code does not capture whole-network Wi-Fi packets or automatically
> apply rules to a router.

## Install and test

Run these in the repository directory:

```bash
python3 -m pip install psutil
python3 -m pytest
```

`psutil` is used when available for local interface counters.

## Local network shell

Start the local flow shell:

```bash
python3 antler_network.py
```

Start the general Antler operating-system shell:

```bash
python3 cli.py
```

## Central server

Start the server on loopback for an SSH-tunneled or local connection:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py server --host 127.0.0.1 --port 6777
```

Start it on all network interfaces only on a trusted network:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py server --host 0.0.0.0 --port 6777
```

Server options:

```text
server --host HOST --port PORT --token-env ENV_NAME
```

Defaults:

```text
--host       127.0.0.1
--port       6777
--token-env  ANTLER_TOKEN
```

## Remote client

Connect through a reachable server or SSH-tunneled endpoint:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py client --host CORE_COMPUTER_IP --port 6777
```

Client options:

```text
client --host HOST --port PORT --token-env ENV_NAME
```

Create an SSH tunnel before starting the client:

```bash
ssh -L 6777:127.0.0.1:6777 USER@CORE_COMPUTER_IP
```

Then connect locally:

```bash
python3 antler_server.py client --host 127.0.0.1 --port 6777
```

## Flow-policy commands

Enter these inside either `antler_network.py` or a remote Antler client prompt:

### Add a flow rule

```text
flow add NAME PROTOCOL SOURCE DESTINATION PORT ACTION
```

Example:

```text
flow add web tcp 10.0.0.0/24 10.0.1.10 443 allow
flow add blocked-dns udp 10.0.0.0/24 1.1.1.1 53 deny
```

Arguments:

```text
NAME          Unique rule name
PROTOCOL      Network protocol, such as tcp or udp
SOURCE        Source IP or CIDR network
DESTINATION   Destination IP or CIDR network
PORT          Optional numeric destination port
ACTION        allow or deny; defaults to allow
```

The compact form without a port or action is also accepted:

```text
flow add NAME PROTOCOL SOURCE DESTINATION
```

For a port without an action:

```text
flow add NAME PROTOCOL SOURCE DESTINATION PORT
```

### List flow rules

```text
flow list
```

### Remove a flow rule

```text
flow remove NAME
```

Example:

```text
flow remove web
```

## Policy file commands

Save the in-memory policy to JSON:

```text
policy save PATH
```

Example:

```text
policy save antler-policy.json
```

Load a policy from JSON:

```text
policy load PATH
```

Example:

```text
policy load antler-policy.json
```

## Status and telemetry commands

Show adapter status:

```text
status
```

Request traffic/interface telemetry:

```text
traffic
```

The default local adapter reports aggregate interface counters and does not
capture packet payloads or Wi-Fi security keys. It cannot identify individual
clients or replace router telemetry.

## Router command

Request application of the current flow policy through the configured router
adapter:

```text
router apply
```

The default adapter returns `applied: false` because no vendor or router API
adapter is configured.

## Database REST API commands

Configure these environment variables on the **central server**:

```bash
export ANTLER_DATABASE_API_URL='https://api.example.com/v1/'
export ANTLER_DATABASE_API_KEY='your-secret-key'
```

Bearer authentication is the default:

```text
Authorization: Bearer <ANTLER_DATABASE_API_KEY>
```

For an API provider that uses `X-API-Key`:

```bash
export ANTLER_DATABASE_AUTH_HEADER='X-API-Key'
export ANTLER_DATABASE_AUTH_SCHEME=''
```

Then call a **relative** API path:

```text
database get /records
database get /records?limit=10
```

Database API behavior:

```text
Method             GET only
Transport          HTTPS required
Response format    JSON only
Maximum size       1 MiB
Absolute URLs      Rejected
Path traversal     Rejected
API key location   Central-server environment only
```

## General shell commands

These commands are available in `python3 cli.py`:

```text
alias [name=value]
unali​​as NAME
cd [directory]
pwd
clear
echo [text]
env
exit
help
```

Examples:

```text
alias
alias ll='ls -la'
unalias ll
cd /path/to/directory
pwd
echo Hello
clear
env
exit
```

For ordinary operating-system commands, enter the executable name directly:

```text
ls -la
python3 --version
ping 127.0.0.1
```

Antler supports simple pipelines and output redirection:

```text
ls -la | grep antler
ls -la > directory-list.txt
```

## Prompt commands

From any interactive Antler prompt:

```text
help
exit
quit
```

`exit` and `quit` close remote-client sessions. In `antler_network.py`, use
`EOF` or `Ctrl+C` to leave the prompt.

## Security environment variables

```text
ANTLER_TOKEN                  Shared central/server authentication token
ANTLER_DATABASE_API_URL       HTTPS base URL for the database REST API
ANTLER_DATABASE_API_KEY       Database API credential
ANTLER_DATABASE_AUTH_HEADER   Authentication header name
ANTLER_DATABASE_AUTH_SCHEME   Optional authentication scheme prefix
```

Keep secrets outside source control and rotate them regularly. Never expose
port `6777` directly to the public Internet; use a VPN, SSH tunnel, or TLS
reverse proxy.

## Test commands

Run the complete test suite:

```bash
python3 -m pytest
```

Run network/distributed tests:

```bash
python3 -m pytest tests/test_network.py tests/test_distributed.py
```

Run database API tests:

```bash
python3 -m pytest tests/test_database_api.py
```

Run general shell tests:

```bash
python3 -m pytest tests/test_antler.py
```
