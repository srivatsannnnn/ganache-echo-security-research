#!/usr/bin/env python3
"""Read-only Echo Dot with clock service check; prints no device identifiers."""

import argparse
import ipaddress
import json
import urllib.error
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address, help="Echo's local IPv4 address")
    args = parser.parse_args()
    if not args.ip.is_private:
        parser.error("use a private LAN IPv4 address")

    url = f"http://{args.ip}:4070/spotifyConnect?action=getInfo"
    request = urllib.request.Request(url, headers={"User-Agent": "ganache-read-only-probe/1"})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            if response.status != 200:
                raise ValueError(f"unexpected HTTP status {response.status}")
            data = json.load(response)
            if not isinstance(data, dict):
                raise ValueError("unexpected response format")
    except (urllib.error.URLError, ValueError, json.JSONDecodeError) as exc:
        parser.exit(1, f"probe failed: {exc}\n")

    # Never print the response verbatim: it also includes a device ID and public key.
    allowed = ("modelDisplayName", "version", "libraryVersion", "status", "statusString")
    print(json.dumps({key: data.get(key) for key in allowed}, indent=2))


if __name__ == "__main__":
    main()
