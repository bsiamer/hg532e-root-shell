#!/usr/bin/env python3
"""Decrypt or encrypt a Huawei HG532e (V100R001C176B011) config export.

Format
------
The *entire* file is encrypted. The decrypted plaintext is:

    144-byte opaque header (RSA-1024 signature + prefix) | XML body | zero padding

Do not skip bytes before decrypting: the header is inside the ciphertext.

Crypto
------
    AES-128-CBC, no PKCS#7, zero padding to a 16-byte boundary.

The key/IV below are firmware-wide constants recovered from the running device,
not per-device secrets.

Requires: pycryptodome (pip install pycryptodome)
"""
import argparse
import sys

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.exit("pycryptodome is required: pip install pycryptodome")

KEY = bytes.fromhex("3E4F5612EF64305955D543B0AE350880")
IV = bytes.fromhex("8049E91025A6B54876C3B4868090D3FC")
HEADER_LEN = 144


def _pad16(data: bytes) -> bytes:
    if len(data) % 16:
        data += b"\x00" * (16 - len(data) % 16)
    return data


def decrypt(blob: bytes) -> bytes:
    """Decrypt the whole file and return the XML (header removed)."""
    blob = blob[: len(blob) - (len(blob) % 16)]
    plain = AES.new(KEY, AES.MODE_CBC, IV).decrypt(blob)
    return plain[HEADER_LEN:].rstrip(b"\x00")


def encrypt(xml: bytes) -> bytes:
    """Build a full encrypted export. The signature will be invalid."""
    plaintext = _pad16(b"\x00" * HEADER_LEN + xml)
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(plaintext)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("input", help="downloadconfigfile.conf or a decrypted XML")
    ap.add_argument("-o", "--output", help="output path (default: stdout)")
    ap.add_argument("-e", "--encrypt", action="store_true", help="encrypt instead of decrypt")
    args = ap.parse_args()

    blob = open(args.input, "rb").read()
    out = encrypt(blob) if args.encrypt else decrypt(blob)

    if args.output:
        open(args.output, "wb").write(out)
        print(f"wrote {len(out)} bytes to {args.output}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(out)


if __name__ == "__main__":
    main()
