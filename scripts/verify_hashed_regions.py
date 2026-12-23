# SPDX-License-Identifier: GPL-2.0+ OR BSD-2-Clause
"""Compare FIT signature input digests using U-Boot 2019.04's region rules.

This checks hash-input equality, not RSA validity or on-device boot behavior.
Region-selection logic is adapted from U-Boot v2019.04 lib/libfdt/fdt_region.c
(Copyright 2013 Google, Inc., written by Simon Glass).
"""

import argparse
import hashlib
import struct
from pathlib import Path

import fdt


def u32(blob, offset):
    return struct.unpack_from(">I", blob, offset)[0]


def props(node):
    return {prop.name: prop.data for prop in node.props}


def tags(blob):
    base = u32(blob, 8)
    strings_base = u32(blob, 12)
    offset = 0
    while True:
        tag = u32(blob, base + offset)
        start = offset
        offset += 4
        name = None
        if tag == 1:
            end = blob.index(0, base + offset)
            name = blob[base + offset : end].decode()
            offset = ((end - base + 4) // 4) * 4
        elif tag == 3:
            length = u32(blob, base + offset)
            nameoff = u32(blob, base + offset + 4)
            end = blob.index(0, strings_base + nameoff)
            name = blob[strings_base + nameoff : end].decode()
            offset += 8 + ((length + 3) // 4) * 4
        elif tag not in (2, 4, 9):
            raise ValueError(f"unknown FDT tag {tag} at {start:x}")
        yield tag, start, offset, name
        if tag == 9:
            break


def find_regions(blob, included_nodes):
    """Direct translation of U-Boot v2019.04 lib/libfdt/fdt_region.c."""
    base = u32(blob, 8)
    expected_end = u32(blob, 36)
    regions = []
    stack = []
    path = ""
    start_region = None
    want = 0
    for tag, offset, nextoffset, name in tags(blob):
        include = False
        stop_at = nextoffset
        if tag == 3:
            include = want >= 2 and name != "data"
            stop_at = offset
        elif tag == 4:
            include = want >= 2
            stop_at = offset
        elif tag == 1:
            if len(stack) >= 32:
                raise ValueError("FDT too deep")
            path = (path if path == "/" else path + "/") + name
            stack.append(want)
            if want == 1:
                stop_at = offset
            if path in included_nodes:
                want = 2
            elif want:
                want -= 1
            else:
                stop_at = offset
            include = want != 0
        elif tag == 2:
            include = want != 0
            want = stack.pop()
            path = path.rsplit("/", 1)[0]
        elif tag == 9:
            include = True
        if include and start_region is None:
            if regions and base + offset == regions[-1][0] + regions[-1][1]:
                prev_base, prev_len = regions.pop()
                start_region = prev_base - base
            else:
                start_region = offset
        if not include and start_region is not None:
            regions.append((base + start_region, stop_at - start_region))
            start_region = None
        if tag == 9:
            if nextoffset != expected_end:
                raise ValueError("bad FDT struct size")
            regions.append((base + start_region, nextoffset - start_region))
            break
    return regions


def digest(blob, config_name):
    root = fdt.parse_dtb(blob).root
    configs = next(node for node in root.nodes if node.name == "configurations")
    config = next(node for node in configs.nodes if node.name == config_name)
    signature = next(node for node in config.nodes if node.name == "signature-1")
    p = props(signature)
    regions = find_regions(blob, set(p["hashed-nodes"]))
    strings = p["hashed-strings"]
    assert strings[0] == 0
    regions.append((u32(blob, 12), strings[1]))
    h = hashlib.sha256()
    for start, length in regions:
        h.update(blob[start : start + length])
    return h.hexdigest(), regions


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, help="original FIT image")
    parser.add_argument("candidate", type=Path, help="candidate FIT image")
    parser.add_argument("--config", default="ganache-mt8512-nand-mp-recovery",
                        help="FIT configuration node name")
    args = parser.parse_args()
    original, original_regions = digest(args.original.read_bytes(), args.config)
    candidate, candidate_regions = digest(args.candidate.read_bytes(), args.config)
    print(f"original signature-input SHA-256: {original}")
    print(f"candidate signature-input SHA-256: {candidate}")
    print(f"hashed regions: {len(original_regions)} original, {len(candidate_regions)} candidate")
    print(f"signature inputs equal: {original == candidate}")
    raise SystemExit(0 if original == candidate else 1)
