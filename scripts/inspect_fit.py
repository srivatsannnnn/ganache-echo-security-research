"""Read-only summary of FIT images extracted from a ganache OTA."""

import hashlib
import pathlib
import sys

import fdt


def walk(node, prefix=""):
    path = f"{prefix}/{node.name}" if node.name != "/" else "/"
    print(path)
    for prop in node.props:
        if prop.name == "data":
            raw = (bytes(prop.data) if isinstance(prop, fdt.PropBytes)
                   else b"".join(word.to_bytes(4, "big") for word in prop.data))
            print(f"  data: {len(raw)} bytes; sha256={hashlib.sha256(raw).hexdigest()}")
        else:
            print(f"  {prop.name}: {prop.data}")
    for child in node.nodes:
        walk(child, path.rstrip("/"))


for name in sys.argv[1:]:
    path = pathlib.Path(name)
    print(f"\n{path.name}: {hashlib.sha256(path.read_bytes()).hexdigest()}")
    walk(fdt.parse_dtb(path.read_bytes()).root)
