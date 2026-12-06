# Antler

Antler is a Python network data-flow management shell with a central-server and remote-client mode.

## Run locally

```bash
python3 antler_network.py
```

## Central and remote modes

Run the central server on the core computer:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py server --host 0.0.0.0 --port 6777
```

Connect from another computer:

```bash
export ANTLER_TOKEN='replace-with-a-long-random-secret'
python3 antler_server.py client --host CORE_COMPUTER_IP --port 6777
```

Use a private VPN or SSH tunnel for remote access. The current shared token only authenticates commands; expose the server only on a trusted network and bind to `127.0.0.1` unless firewall rules are in place.

## Commands

```text
flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]
flow list
flow remove NAME
status
router apply
policy save PATH
policy load PATH
```

`router apply` does not execute vendor CLI commands or arbitrary shell code. Its default adapter only reports local status and refuses to apply policy. A router-specific `RouterAdapter` must be supplied by the central server for authorized API/SNMP integration.

## Safety and deployment

- Never expose port 6777 directly to the public Internet.
- Use TLS or an SSH/VPN tunnel for transport encryption.
- Store the token in an environment variable or secret manager.
- Restrict router credentials to the minimum required read/write scopes.
- Record audit logs and require explicit approval for rule changes before production use.
