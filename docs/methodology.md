# Methodology

## 1. Identify the device and release

The device label and Alexa app metadata were used to identify the B7W644/Ganache family and select a matching public OTA release. The downloaded image was kept in a private local workspace.

## 2. Inspect the firmware offline

The OTA payload was extracted locally. Python tooling parsed FIT metadata, enumerated configuration and image references, and checked signature-input regions. Ghidra and REA were used to trace relevant U-Boot control flow. The public U-Boot implementation was consulted when checking FIT region selection.

## 3. Separate integrity checks from boot claims

Signature and image-hash checks were repeated against local candidate data. A successful offline check means only that the checked bytes satisfy the modeled verification inputs. It does not show that the device will accept, select, or boot that image.

No modified image was written to the device.

## 4. Review network services with bounded requests

Only services on the owner's LAN were in scope. Included network helpers send a read-only HTTP information request or a setup-mode ping. Probe output is reduced to avoid printing device IDs or keys.

## 5. Use QEMU for kernel behavior

Kernel behavior was explored in an isolated ARM32 QEMU environment with instrumentation. QEMU findings are reported as lab observations. They are not treated as a physical-device result because kernel configuration, CPU scheduling, network delivery, and boot state may differ.

## Evidence levels used in this project

- **Static analysis:** conclusions drawn from a locally analyzed firmware image or source code.
- **Emulated lab:** behavior observed in the instrumented QEMU guest.
- **Physical device:** a result directly observed on the Echo.

These levels are kept separate throughout the report. Only the first two produced substantive findings; no jailbreak or custom-firmware boot was observed on the physical unit.
