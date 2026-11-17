#!/usr/bin/env python3
"""Bounded non-secret readiness smoke for a fresh amneziawg-go UAPI."""

from __future__ import annotations

import socket
import sys


MAXIMUM_RESPONSE_BYTES = 64 * 1024


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(2.0)
    try:
        client.connect(sys.argv[1])
        client.sendall(b"get=1\n\n")
        response = bytearray()
        while not response.endswith(b"\n\n"):
            chunk = client.recv(4096)
            if not chunk or len(response) + len(chunk) > MAXIMUM_RESPONSE_BYTES:
                return 3
            response.extend(chunk)
    finally:
        client.close()
    if not response.endswith(b"errno=0\n\n"):
        return 4
    for forbidden in (b"private_key=", b"preshared_key=", b"public_key="):
        if forbidden in response:
            return 5
    print("fresh UAPI get=1 returned errno=0 without key material")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
