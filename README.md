# Echo Dot 4th Gen with Clock: Ganache Security Research

**Reverse engineering and security analysis of the Echo Dot 4th Gen with clock (B7W644 / Ganache).**

This project documents offline OTA and U-Boot/FIT analysis, read-only service checks, and controlled ARM32 Linux research in QEMU. It is a research portfolio with source code and evidence summaries, organized to make the method and the limits easy to review.

![Research workflow](assets/research-workflow.svg)

> **Current result:** the boot chain and firmware format have been studied in depth, and a separate kernel behavior lab was built. A working jailbreak, root shell, physical firmware write, or custom-firmware boot has **not** been achieved.

## Research snapshot

| Area | Result |
| --- | --- |
| Device and firmware identification | Matched the device family and software metadata to a public Ganache OTA release for offline study. |
| Boot chain | Reversed relevant U-Boot fastboot and FIT verification paths. The production unlock path requires a device-linked signed authorization token. |
| FIT integrity | Found a signature-coverage inconsistency during offline analysis and verified the FIT signature inputs locally. No modified image was booted on the Echo. |
| Public key analysis | Reconstructed the FIT public key from signed configurations and checked candidate signatures offline. No private key was recovered. |
| LAN services | Read-only checks of selected local services did not reveal a shell or firmware installation route. |
| ARM32 kernel lab | Investigated a Linux networking lifetime issue in an instrumented QEMU guest. Lab behavior did not establish a physical-device exploit or privilege escalation. |
| Physical-device outcome | No flash dump, bootloader unlock, root access, or custom firmware installation. |

## What this repository contains

- **Offline firmware tools** for inspecting FIT metadata, checking signature coverage, extracting local components, and verifying signatures.
- **Read-only probes** for the Spotify information endpoint and the Echo setup-mode ping.
- **Research notes** describing the boot path, test method, observed results, and remaining validation gaps.
- **A reproducible scope** that separates static analysis, QEMU observations, and physical-device evidence.

The public package contains no OTA or firmware binaries, modified images, device serial number, MAC address, Wi-Fi credentials, or home-network address. Kernel race harnesses, modified-recovery generators, and raw QEMU traces are not included.

## Quick start

Use a firmware image that you obtained and are authorized to analyze. Keep all extracted and modified artifacts outside this repository.

~~~~sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt

# Inspect metadata in locally extracted FIT images
python3 scripts/inspect_fit.py path/to/boot.img path/to/uboot.img
python3 scripts/check_fit_coverage.py path/to/boot.img

# Extract local analysis inputs
python3 scripts/extract_uboot_fit.py path/to/uboot.img /tmp/ganache-uboot-kernel.bin
python3 scripts/extract_raw_kernel.py path/to/boot.img /tmp/ganache-kernel.bin

# Read-only service checks on an owner-controlled LAN
python3 scripts/probe_ganache_lan.py 10.0.0.25
python3 scripts/probe_ganache_oobe.py
~~~~

The setup-mode ping is only relevant while the computer is connected to the Echo's temporary setup network. See [scripts/README.md](scripts/README.md) for script behavior and dependencies.

## Project notes

- [Findings and research status](docs/findings.md)
- [Methodology and evidence levels](docs/methodology.md)
- [Scope and safety](docs/scope-and-safety.md)
- [References](docs/references.md)

## Reproducibility notes

Firmware parsing and signature checks run on local files and do not contact or modify the Echo. Read-only probes send a bounded request and print a reduced response; they do not perform a login, change settings, or install firmware.

Results depend on the exact firmware release and environment. An offline signature check is not evidence that a device accepts or boots an image. QEMU results are lab observations and do not prove equivalent behavior on the physical Echo.

## Portfolio summary

> Reverse engineered the Echo Dot 4th Gen with clock (B7W644/Ganache) boot path and OTA/FIT verification logic using Ghidra, REA, and custom Python analysis tools. Built an ARM32 Linux QEMU lab to investigate networking memory-lifetime behavior, and documented the gap between offline findings and physical-device validation.
