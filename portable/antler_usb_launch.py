#!/usr/bin/env python3
"""Portable USB launcher for Antler.

This is intended to run after an administrator deliberately boots a Linux USB
system. It does not install an autorun trigger on ordinary host systems.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def find_repository(start: Path) -> Path:
    start = start.resolve()
    for candidate in (start, *start.parents):
        if (candidate / "antler_server.py").is_file():
            return candidate
    raise RuntimeError("could not locate Antler beside this portable launcher")


def require_tls_files(cert: str, key: str) -> tuple[Path, Path]:
    cert_path = Path(cert).expanduser().resolve()
    key_path = Path(key).expanduser().resolve()
    if not cert_path.is_file():
        raise RuntimeError(f"TLS certificate not found: {cert_path}")
    if not key_path.is_file():
        raise RuntimeError(f"TLS private key not found: {key_path}")
    if key_path.stat().st_mode & 0o077:
        raise RuntimeError("TLS private key permissions must be 0600 or stricter")
    return cert_path, key_path


def main() -> int:
    parser = argparse.ArgumentParser(prog="antler-usb-launch")
    parser.add_argument("--tls-cert", required=True)
    parser.add_argument("--tls-key", required=True)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=6777)
    parser.add_argument("--token-env", default="ANTLER_TOKEN")
    parser.add_argument("--client-ca-file")
    args = parser.parse_args()

    token = os.environ.get(args.token_env, "")
    if not token:
        parser.error(f"set {args.token_env} in the boot environment")
    if args.port < 1 or args.port > 65535:
        parser.error("port must be between 1 and 65535")

    try:
        cert, key = require_tls_files(args.tls_cert, args.tls-key)
        repository = find_repository(Path(__file__).parent)
    except RuntimeError as error:
        parser.error(str(error))

    command = [
        sys.executable,
        str(repository / "antler_server.py"),
        "server",
        "--host", args.host,
        "--port", str(args.port),
        "--token-env", args.token_env,
        "--tls-cert", str(cert),
        "--tls-key", str(key),
    ]
    if args.client_ca_file:
        ca = Path(args.client_ca_file).expanduser().resolve()
        if not ca.is_file():
            parser.error(f"client CA not found: {ca}")
        command.extend(["--client-ca-file", str(ca)])

    os.chdir(repository)
    return subprocess.call(command)


if __name__ == "__main__":
    raise SystemExit(main())
