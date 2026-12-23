"""Recover and check a FIT RSA public key from multiple signed configurations.

The image supplies signatures and signed messages; no private key is recovered.
Requires gmpy2, OpenSSL, and this workspace's fdt/verify_hashed_regions modules.
The signed-region hash is computed by verify_hashed_regions.py, which mirrors
the U-Boot fdt_find_regions selection used by mkimage.
"""

import argparse
import base64
import hashlib
import subprocess
import tempfile
from pathlib import Path

import fdt
import gmpy2

from verify_hashed_regions import digest, props


SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
RSA_EXPONENT = 65537


def der_tlv(tag, data):
    if len(data) < 128:
        length = bytes([len(data)])
    else:
        encoded = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + length + data


def der_int(number):
    data = number.to_bytes((number.bit_length() + 7) // 8, "big") or b"\0"
    if data[0] & 0x80:
        data = b"\0" + data
    return der_tlv(2, data)


def public_pem(modulus):
    rsa = der_tlv(0x30, der_int(modulus) + der_int(RSA_EXPONENT))
    algorithm = bytes.fromhex("300d06092a864886f70d0101010500")
    spki = der_tlv(0x30, algorithm + der_tlv(3, b"\0" + rsa))
    b64 = base64.b64encode(spki).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) +
            "\n-----END PUBLIC KEY-----\n").encode()


def records(image):
    root = fdt.parse_dtb(image).root
    configurations = next(node for node in root.nodes if node.name == "configurations")
    result = {}
    for config in configurations.nodes:
        signature_node = next((n for n in config.nodes if n.name == "signature-1"), None)
        if signature_node is None:
            continue
        p = props(signature_node)
        if p.get("algo") != ["sha256,rsa2048"] or p.get("padding"):
            raise ValueError(f"unsupported signature algorithm or padding in {config.name}")
        signature = b"".join(word.to_bytes(4, "big") for word in p["value"])
        if len(signature) != 256:
            raise ValueError(f"unexpected signature size in {config.name}")
        signed_digest = bytes.fromhex(digest(image, config.name)[0])
        result[config.name] = (signature, signed_digest, p.get("key-name-hint"))
    return result


def count_valid_image_hashes(image):
    root = fdt.parse_dtb(image).root
    images = next(node for node in root.nodes if node.name == "images")
    checked = 0
    for node in images.nodes:
        p = props(node)
        if "data" not in p:
            continue
        hash_node = next((child for child in node.nodes if child.name == "hash-1"), None)
        if hash_node is None:
            raise ValueError(f"missing hash-1 for {node.name}")
        hp = props(hash_node)
        if hp.get("algo") != ["sha256"]:
            raise ValueError(f"unsupported image hash in {node.name}")
        data_prop = next(prop for prop in node.props if prop.name == "data")
        if isinstance(data_prop, fdt.PropBytes):
            data = bytes(data_prop.data)
        elif isinstance(data_prop, fdt.PropWords):
            data = b"".join(word.to_bytes(4, "big") for word in data_prop.data)
        else:
            raise ValueError(f"unexpected data type in {node.name}")
        actual = hashlib.sha256(data).digest()
        expected = b"".join(word.to_bytes(4, "big") for word in hp["value"])
        if actual != expected:
            raise ValueError(f"image hash mismatch in {node.name}")
        checked += 1
    return checked


def expected_encoding(digest_bytes):
    tail = SHA256_DIGESTINFO + digest_bytes
    return b"\0\1" + b"\xff" * (256 - len(tail) - 3) + b"\0" + tail


def verify_with_openssl(pem_path, signature, digest_bytes, tempdir):
    sig_path = tempdir / "sig.bin"
    digest_path = tempdir / "digest.bin"
    sig_path.write_bytes(signature)
    digest_path.write_bytes(digest_bytes)
    command = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pem_path),
               "-sigfile", str(sig_path), "-in", str(digest_path),
               "-pkeyopt", "digest:sha256", "-pkeyopt", "rsa_padding_mode:pkcs1"]
    return subprocess.run(command, capture_output=True, text=True).returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("boot_fit", type=Path)
    parser.add_argument("--candidate", type=Path,
                        help="modified FIT with signatures to check against the same public key")
    parser.add_argument("--pubkey-out", type=Path,
                        help="optional path for recovered PUBLIC key PEM")
    args = parser.parse_args()

    original_image = args.boot_fit.read_bytes()
    original = records(original_image)
    if len(original) < 3:
        raise ValueError("need at least three signed configurations")
    modulus = None
    for name, (signature, signed_digest, _) in original.items():
        s = int.from_bytes(signature, "big")
        encoded = int.from_bytes(expected_encoding(signed_digest), "big")
        difference = gmpy2.mpz(s) ** RSA_EXPONENT - encoded
        modulus = difference if modulus is None else gmpy2.gcd(modulus, difference)
        if modulus.bit_length() == 2048:
            break
    if modulus.bit_length() != 2048:
        raise ValueError(f"GCD did not converge to 2048 bits: {modulus.bit_length()}")
    modulus = int(modulus)
    print("recovered_modulus_bits", modulus.bit_length())
    print("recovered_modulus_sha256", hashlib.sha256(modulus.to_bytes(256, "big")).hexdigest())
    print("public_exponent", RSA_EXPONENT)
    print("gcd_last_config", name)

    with tempfile.TemporaryDirectory() as temp:
        tempdir = Path(temp)
        pem_path = tempdir / "recovered-public.pem"
        pem_path.write_bytes(public_pem(modulus))
        if args.pubkey_out:
            args.pubkey_out.write_bytes(pem_path.read_bytes())
        candidate_image = args.candidate.read_bytes() if args.candidate else None
        for label, image_bytes, image_records in (("original", original_image, original),
                                                  ("candidate", candidate_image,
                                                   records(candidate_image)
                                                   if candidate_image else {})):
            if image_bytes is None:
                continue
            print(label + "_image_hashes_valid", count_valid_image_hashes(image_bytes))
            successes = 0
            for config_name, (signature, signed_digest, hint) in image_records.items():
                encoded = int.from_bytes(expected_encoding(signed_digest), "big")
                arithmetic_ok = pow(int.from_bytes(signature, "big"), RSA_EXPONENT, modulus) == encoded
                openssl_ok = verify_with_openssl(pem_path, signature, signed_digest, tempdir)
                if not (arithmetic_ok and openssl_ok):
                    raise ValueError(f"{label}:{config_name} did not verify (hint={hint})")
                successes += 1
            print(label + "_openssl_verified", successes, "of", len(image_records))
        if args.candidate:
            candidate = records(candidate_image)
            common = original.keys() & candidate.keys()
            same_digest = sum(original[name][1] == candidate[name][1] for name in common)
            same_signature = sum(original[name][0] == candidate[name][0] for name in common)
            print("candidate_same_signed_digest", same_digest, "of", len(common))
            print("candidate_same_signature", same_signature, "of", len(common))


if __name__ == "__main__":
    main()
