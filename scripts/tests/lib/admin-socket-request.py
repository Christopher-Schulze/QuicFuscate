#!/usr/bin/env python3
"""Send one JSON command to the server admin Unix socket and print the reply.

Usage: admin-socket-request.py <socket-path> <json-command> [timeout-seconds]

The netns proofs use this instead of netcat. Ubuntu 26.04 ships an AppArmor
profile for nc.openbsd that denies the connect when the server bound its
socket inside the mount namespace of `ip netns exec`.
"""

import socket
import sys


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    socket_path, command = sys.argv[1], sys.argv[2]
    timeout_seconds = float(sys.argv[3]) if len(sys.argv) == 4 else 2.0

    reply = bytearray()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout_seconds)
            client.connect(socket_path)
            client.sendall(command.encode() + b"\n")
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                reply += chunk
    except OSError as error:
        print(f"admin socket {socket_path}: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(reply.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
