#!/usr/bin/env python3
"""Antler distributed network control entry points."""

from __future__ import annotations

import argparse
import os

from antler_network import AntlerControlClient, AntlerControlServer, AntlerNetworkShell


def main() -> int:
    parser = argparse.ArgumentParser(prog="antler-network")
    subparsers = parser.add_subparsers(dest="mode", required=True)

    server = subparsers.add_parser("server", help="run the central control terminal")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=6777)
    server.add_argument("--token-env", default="ANTLER_TOKEN")

    client = subparsers.add_parser("client", help="connect to a central control terminal")
    client.add_argument("--host", required=True)
    client.add_argument("--port", type=int, default=6777)
    client.add_argument("--token-env", default="ANTLER_TOKEN")

    args = parser.parse_args()
    token = os.environ.get(args.token_env, "")
    if not token:
        parser.error(f"set the {args.token_env} environment variable with a private shared token")

    if args.mode == "server":
        print(f"Antler central server listening on {args.host}:{args.port}")
        AntlerControlServer(token=token, host=args.host, port=args.port).serve_forever()
        return 0

    shell = AntlerNetworkShell(AntlerControlClient(args.host, args.port, token))
    print("Antler remote terminal — type 'help' or 'exit'")
    while True:
        try:
            line = input("antler remote> ").strip()
            if line.lower() in {"exit", "quit"}:
                return 0
            if line:
                print(shell.execute(line))
        except (EOFError, KeyboardInterrupt):
            print()
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
