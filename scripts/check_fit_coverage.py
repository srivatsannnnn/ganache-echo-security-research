"""Report referenced FIT images omitted from each configuration signature.

This is metadata inspection, not cryptographic validation or an exploit test.
"""

import argparse
from pathlib import Path

import fdt


IMAGE_REFERENCES = {"kernel", "fdt", "ramdisk", "firmware", "script", "loadables"}


def properties(node):
    return {item.name: item.data for item in node.props}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fit", type=Path, help="locally extracted boot.img FIT")
    args = parser.parse_args()

    root = fdt.parse_dtb(args.fit.read_bytes()).root
    configurations = next(node for node in root.nodes if node.name == "configurations")
    for config in configurations.nodes:
        refs = properties(config)
        referenced = {
            f"/images/{name}"
            for key in IMAGE_REFERENCES
            for name in refs.get(key, [])
        }
        for signature in config.nodes:
            if not signature.name.startswith("signature"):
                continue
            hashed = set(properties(signature).get("hashed-nodes", []))
            missing = sorted(referenced - hashed)
            print(f"{config.name}/{signature.name}: omitted={missing or 'none'}")


if __name__ == "__main__":
    main()
