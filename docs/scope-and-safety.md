# Scope and safety

This repository is a portfolio record of owner-authorized analysis of an Echo Dot 4th Gen with clock.

## Included

- Offline parsers and verification helpers for firmware files supplied by the user.
- Bounded read-only requests to selected services on a private, owner-controlled network.
- High-level notes on the isolated ARM32 QEMU lab and its limitations.

## Not included

- OTA, bootloader, kernel, or recovery firmware binaries.
- Modified firmware images or generated executables.
- Kernel race and packet-reuse harnesses, raw QEMU traces, or step-by-step device exploitation instructions.
- Device serials, MAC addresses, credentials, account data, or the owner's network identifiers.

## Safe handling

Use the network probes only on a device you own or have explicit permission to assess. Keep source firmware and generated artifacts outside the repository. Do not infer physical exploitability from an offline result or a QEMU run.
