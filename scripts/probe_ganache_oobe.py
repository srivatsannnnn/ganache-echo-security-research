"""Read-only Thrift ping for an Echo Dot 4th Gen in setup mode.

Run only after connecting the computer to the Echo's temporary setup network.
This script sends no Wi-Fi credentials, registration commands, or device changes.
"""

import argparse
import http.client
import json
import sys


PING = b'[1,"ping",1,1,{}]'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="10.201.126.241",
                        help="Echo setup-mode address (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--timeout", type=float, default=4.0)
    args = parser.parse_args()

    connection = http.client.HTTPConnection(args.host, args.port, timeout=args.timeout)
    try:
        connection.request(
            "POST", "/OOBE", body=PING,
            headers={"Content-Type": "application/json", "Content-Length": str(len(PING))},
        )
        response = connection.getresponse()
        body = response.read(4096)
        print(f"HTTP status: {response.status}")
        try:
            message = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            print("Thrift reply: unavailable or not JSON")
            return 1
        if (isinstance(message, list) and len(message) >= 5
                and message[:4] == [1, "ping", 2, 1]):
            print("Thrift ping: acknowledged")
            return 0
        print("Thrift ping: no matching acknowledgement")
        return 1
    except (OSError, http.client.HTTPException) as exc:
        print(f"Connection failed: {exc.__class__.__name__}", file=sys.stderr)
        return 1
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
