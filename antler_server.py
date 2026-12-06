from __future__ import annotations

import argparse
import os

from antler_network import (
    AntlerControlClient,
    AntlerControlServer,
    AntlerNetworkShell,
    create_client_tls_context,
    create_server_tls_context,
)


def main() -> int:
    parser = argparse.ArgumentParser(prog="antler-network")
    subparsers = parser.add_subparsers(dest="mode", required=True)

    server = subparsers.add_parser("server", help="run the TLS-protected central control terminal")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=6777)
    server.add_argument("--token-env", default="ANTLER_TOKEN")
    server.add_argument("--tls-cert", required=True, help="server certificate PEM with DNS/IP SAN")
    server.add_argument("--tls-key", required=True, help="server private key PEM")
    server.add_argument("--client-ca-file", help="CA file for optional mutual TLS client verification")

    client = subparsers.add_parser("client", help="connect to a TLS-protected central server")
    client.add_argument("--host", required=True, help="server hostname/IP; must match certificate SAN")
    client.add_argument("--port", type=int, default=6777)
    client.add_argument("--token-env", default="ANTLER_TOKEN")
    client.add_argument("--ca-file", help="CA certificate; omit to use system trust store")
    client.add_argument("--client-cert", help="client certificate PEM (requires --client-key)")
    client.add_argument("--client-key", help="client private key PEM")

    args = parser.parse_args()
    token = os.environ.get(args.token_env, "")
    if not token:
        parser.error(f"set the {args.token_env} environment variable with a private shared token")

    if args.mode == "server":
        try:
            tls_context = create_server_tls_context(args.tls_cert, args.tls_key, args.client_ca_file)
        except (OSError, ValueError) as error:
            parser.error(f"could not load TLS configuration: {error}")
        print(f"Antler TLS central server listening on {args.host}:{args.port}")
        AntlerControlServer(token=token, host=args.host, port=args.port, tls_context=tls_context).serve_forever()
        return 0

    if bool(args.client_cert) != bool(args.client_key):
        parser.error("--client-cert and --client-key must be supplied together")
    try:
        tls_context = create_client_tls_context(args.ca_file)
        remote = AntlerControlClient(
            args.host, args.port, token, tls_context=tls_context,
            client_cert=args.client_cert, client_key=args.client_key,
        )
    except (OSError, ValueError) as error:
        parser.error(f"could not load TLS configuration: {error}")

    shell = AntlerNetworkShell(remote)
    print("Antler TLS remote terminal — type 'help' or 'exit'")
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
