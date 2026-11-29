# Antler

Antler is a network data-flow management shell written in Python.

## Run

```bash
python3 antler_network.py
```

## Flow commands

```text
flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]
flow list
flow remove NAME
policy save PATH
policy load PATH
```

## Example

```text
antler flow> flow add web tcp 10.0.0.0/24 10.0.1.10 443 allow
antler flow> flow add blocked udp 10.0.0.0/24 198.51.100.20 53 deny
antler flow> policy save antler-policy.json
antler flow> flow list
```

Policies are stored as JSON flow rules.
