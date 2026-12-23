# Findings

## Target and scope

The target is an Echo Dot 4th Gen with clock, identified as model B7W644 and the Ganache platform family. The work used public firmware metadata and a locally obtained OTA image for offline inspection, alongside bounded checks against the owner's device on its local network.

The physical unit's flash contents were not dumped. No modified image was flashed or booted.

## Boot chain and firmware format

Static reverse engineering of the bootloader showed that production fastboot operations are gated by a device-linked signed unlock authorization. The relevant paths were examined in Ghidra and compared with the public U-Boot FIT verification implementation.

Offline FIT analysis surfaced an integrity-coverage discrepancy in a recovery configuration. The signed-region input could be compared and validated locally, and the public verification key was reconstructed from signed configurations. These are firmware-format findings; they do not establish that the Echo accepts a modified image or provide a working boot path. No private signing key was recovered.

The analysis scripts intentionally operate on local files. Firmware binaries and generated candidate images are not part of this repository.

## Local service review

Selected Spotify ZeroConf, Whole Home Audio, Matter, and setup-mode surfaces were reviewed under owner-controlled conditions. The read-only probes included here request service information or send a setup-mode ping. They do not send registration or configuration commands and do not print device identifiers from service responses.

The tested service checks did not produce a shell, root access, or a firmware-update route.

## ARM32 research lab

A separate, instrumented QEMU guest was used to study a Linux 4.9 networking memory-lifetime issue. The work examined allocator reuse and packet-metadata behavior under controlled lab scheduling.

The lab used instrumentation and scheduling controls that are not present on the Echo. It did not demonstrate an exploit against the physical device, a privilege change, or a route to write firmware. The public repository summarizes this work without releasing race harnesses or raw traces.

## Outcome

The research established a useful offline view of the firmware format and boot policy, plus a contained model for studying kernel behavior. The central open question remains whether any supported, repeatable path can run owner-supplied code on the physical device. This project has not achieved a jailbreak or custom-firmware boot.
