# Antler

Antler is a Python network data-flow management shell with central-server, remote-client, and read-only local interface telemetry modes.

## Run locally

```bash
python3 antler_network.py
```

## Central and remote modes

Run the central server on the core computer:

```bash
python3 -m pip install psutil
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py server --host 0.0.0.0 --port 6777
```

Connect from another computer:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py client --host CORE_COMPUTER_IP --port 6777
```

Use a private VPN or SSH tunnel for remote access. Bind to `127.0.0.1` unless firewall rules are in place.

## Traffic commands

```text
traffic
status
flow list
router apply
```

The default telemetry adapter uses `psutil.net_io_counters(pernic=True)`. It reports interface names and aggregate bytes/packet counters. It does not capture packets, identify individual Wi-Fi clients, decrypt traffic, or inspect payload contents.

On a core computer, `traffic` can show activity on the local Wi-Fi/Ethernet interfaces. To view actual router-wide or per-device traffic on your Wi-Fi network, add an authorized router adapter for vendor API, SNMP, NetFlow, or IPFIX telemetry.

## Safety and deployment

- Never expose port 6777 directly to the public Internet.
- Use TLS or an SSH/VPN tunnel for transport encryption.
- Store the token in a secret manager.
- Restrict router credentials to the minimum required read-only scopes.
- Do not collect or inspect network traffic without authorization.
