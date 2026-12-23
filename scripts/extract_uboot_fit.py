"""Extract the kernel-1 payload from a locally obtained Ganache U-Boot FIT.

This only reads the input FIT and writes the selected payload to the given path.
It does not validate the FIT signature or interact with a device.
"""

import argparse
import hashlib
from pathlib import Path

import fdt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fit", type=Path, help="uboot.img from an OTA payload")
    parser.add_argument("output", type=Path, help="output file, must not exist")
    args = parser.parse_args()

    root = fdt.parse_dtb(args.fit.read_bytes()).root
    images = next(n for n in root.nodes if n.name == "images")
    kernel = next(n for n in images.nodes if n.name == "kernel-1")
    properties = {p.name: p for p in kernel.props}
    payload = properties["data"]
    if isinstance(payload, fdt.PropBytes):
        blob = bytes(payload.data)
    elif isinstance(payload, fdt.PropWords):
        blob = b"".join(word.to_bytes(4, "big") for word in payload.data)
    else:
        raise ValueError("FIT kernel-1 data has an unexpected type")
    load = properties["load"].data[0]
    entry = properties["entry"].data[0]
    if load != entry or load != 0x44E00000:
        raise ValueError(f"Unexpected load/entry address: {load:#x}/{entry:#x}")

    with args.output.open("xb") as handle:
        handle.write(blob)
    print(f"{args.output}: {len(blob)} bytes; SHA-256 {hashlib.sha256(blob).hexdigest()}")
    print(f"Load/entry address: {load:#x}")


if __name__ == "__main__":
    main()
