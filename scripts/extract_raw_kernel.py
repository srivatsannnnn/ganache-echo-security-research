#!/usr/bin/env python3
"""Extract the raw ARM kernel from an owner-downloaded Ganache boot FIT.

Requires `pip install fdt`. Writes only to the explicitly named local path.
The output is proprietary firmware; keep it out of a public repository.
"""

import argparse
import hashlib
from pathlib import Path
import zlib

import fdt


def get_kernel_data(boot_fit: bytes) -> bytes:
    root = fdt.parse_dtb(boot_fit).root
    images = next(node for node in root.nodes if node.name == "images")
    kernel = next(node for node in images.nodes if node.name == "kernel-1")
    prop = next(prop for prop in kernel.props if prop.name == "data")
    if isinstance(prop, fdt.PropBytes):
        return bytes(prop.data)
    return b"".join(word.to_bytes(4, "big") for word in prop.data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_fit", type=Path)
    parser.add_argument("raw_kernel", type=Path)
    args = parser.parse_args()
    zimage = get_kernel_data(args.boot_fit.read_bytes())
    gzip_start = zimage.find(b"\x1f\x8b\x08")
    if gzip_start < 0:
        raise ValueError("no gzip payload found in FIT kernel-1 image")
    raw = zlib.decompress(zimage[gzip_start:], wbits=31)
    with args.raw_kernel.open("xb") as out:
        out.write(raw)
    print(f"raw_kernel_bytes={len(raw)} sha256={hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    main()
