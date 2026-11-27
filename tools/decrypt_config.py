#!/usr/bin/env python3
"""Decrypt or encrypt a Huawei HG532e (V100R001C176B011) config export.

Format
------
    128-byte raw header (RSA-1024 signature) | AES-128-CBC ciphertext

The header is NOT encrypted and NOT part of the CBC stream. The ciphertext
starts at byte 128 and decrypts with the static IV below to:

    XML body | zero padding

Crypto
------
    AES-128-CBC, no PKCS#7, zero padding to a 16-byte boundary.

The key/IV below are firmware-wide constants recovered from the running device,
not per-device secrets. Verified: the output sha256 matches the reference
plaintext (18446 bytes, 57db5bf9...).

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
HEADER_LEN = 128


def _pad16(data: bytes) -> bytes:
    if len(data) % 16:
        data += b"\x00" * (16 - len(data) % 16)
    return data


def decrypt(blob: bytes) -> bytes:
    """Return the XML. The 128-byte signature header is skipped."""
    body = blob[HEADER_LEN:]
    body = body[: len(body) - (len(body) % 16)]
    plain = AES.new(KEY, AES.MODE_CBC, IV).decrypt(body)
    return plain.rstrip(b"\x00")


def encrypt(xml: bytes) -> bytes:
    """Build a full export: 128-byte header + ciphertext. Signature is invalid."""
    return b"\x00" * HEADER_LEN + AES.new(KEY, AES.MODE_CBC, IV).encrypt(_pad16(xml))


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
