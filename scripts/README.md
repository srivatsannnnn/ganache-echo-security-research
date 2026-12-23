# Scripts

This directory contains the source tools included in the public release.

## Offline analysis

- **inspect_fit.py** — print FIT nodes, metadata, image sizes, and hashes.
- **check_fit_coverage.py** — list image references omitted from each configuration's signature coverage.
- **extract_uboot_fit.py** — extract one local payload from an OTA's U-Boot FIT.
- **extract_raw_kernel.py** — extract and decompress the kernel from a local boot FIT.
- **verify_hashed_regions.py** — compare FIT signature-input digests using the U-Boot 2019.04 region rules.
- **recover_fit_public_key.py** — reconstruct the public FIT key from signed configurations and verify signatures offline.
- **find_arm64_xrefs.py** — locate ADR/ADRP/ADD references to selected strings in a local ARM64 image.

## Read-only device checks

- **probe_ganache_lan.py** — request Spotify service information and print only an allowlist of non-unique fields.
- **probe_ganache_oobe.py** — send a Thrift ping while the computer is joined to the Echo's temporary setup network.

The network helpers do not set credentials, change device configuration, or upload firmware. Run them only against a device and network you own or are authorized to assess.

## Dependencies

~~~~sh
python3 -m pip install -r requirements.txt
~~~~

The RSA verification helper also requires an OpenSSL command-line executable. See each script's help or module docstring for its input and output behavior. Keep all downloaded firmware and generated analysis artifacts outside this repository.
