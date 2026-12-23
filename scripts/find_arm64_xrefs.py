"""Find ARM64 ADRP/ADD and ADR references to selected raw-image strings."""
import pathlib
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_INS_ADD, ARM64_INS_ADR, ARM64_INS_ADRP

blob = pathlib.Path(sys.argv[1]).read_bytes()
base = int(sys.argv[2], 0)
needles = [s.encode() for s in sys.argv[3:]]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
md.skipdata = True
insns = list(md.disasm(blob, base))

for needle in needles:
    off = blob.find(needle)
    if off < 0:
        print(f"{needle!r}: absent")
        continue
    target = base + off
    refs = []
    for i, insn in enumerate(insns):
        if insn.id == ARM64_INS_ADR and len(insn.operands) > 1 and insn.operands[1].imm == target:
            refs.append((i, insn.address, "adr"))
        if insn.id != ARM64_INS_ADRP or len(insn.operands) < 2:
            continue
        page = insn.operands[1].imm
        reg = insn.operands[0].reg
        if page != (target & ~0xFFF):
            continue
        for j in range(i + 1, min(i + 9, len(insns))):
            later = insns[j]
            if (later.id == ARM64_INS_ADD and len(later.operands) == 3
                and later.operands[1].reg == reg
                and later.operands[2].imm == (target & 0xFFF)):
                refs.append((j, later.address, f"adrp at {insn.address:#x}"))
    print(f"{needle.decode()!r} image offset {off:#x}, VA {target:#x}: {len(refs)} refs")
    for i, addr, kind in refs[:12]:
        print(f"  {addr:#x} ({kind})")
        for insn in insns[max(i-5, 0):min(i+5, len(insns))]:
            print(f"    {insn.address:#x}: {insn.mnemonic:8s} {insn.op_str}")
