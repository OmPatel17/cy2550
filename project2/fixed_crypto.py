#!/usr/bin/env python3
"""
fixed_crypto.py - corrected version of ai_crypto.py (CY 2550 Project 2, Part 7.3)

AES-256-GCM file encryption with a password.

Usage:
    python3 fixed_crypto.py encrypt <input_file> <output_file>
    python3 fixed_crypto.py decrypt <input_file> <output_file>

The password is always typed at a prompt and is never stored in the code.

File layout:
    [magic 4B "CY25"][version 1B][salt 16B][nonce 12B][ciphertext ...][tag 16B]
The whole header (magic, version, salt, nonce) is authenticated as associated
data, so any change to it is detected along with any change to the ciphertext.

Requires the cryptography library (Ubuntu: sudo apt install python3-cryptography).
"""

import getpass
import os
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CY25"
VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + NONCE_SIZE

# FIX 4: scrypt cost raised from N=2**15 to N=2**17 (current OWASP guidance,
# about 128 MiB of memory per guess), making offline password guessing slower.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1

MIN_PASSWORD_LENGTH = 12


def derive_key(password: str, salt: bytes) -> bytes:
    """Stretch the password into a 256-bit AES key with scrypt and a random salt."""
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def write_private_file(path: str, data: bytes) -> None:
    """
    FIX 3: write output so only the owner can read it.

    tempfile.mkstemp creates a new file with a random name, mode 0600 and
    O_EXCL, so it cannot be pre-created or swapped for a symlink by another
    user. The finished file is then moved into place atomically with
    os.replace, which keeps the 0600 permissions.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".tmp-crypto-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    """Encrypt in_path with AES-256-GCM and write the result to out_path."""
    salt = os.urandom(SALT_SIZE)    # fresh random salt -> fresh key every time
    nonce = os.urandom(NONCE_SIZE)  # fresh random 96-bit nonce, never reused
    key = derive_key(password, salt)

    # FIX 5 (hardening): the header is authenticated as associated data.
    header = MAGIC + bytes([VERSION]) + salt + nonce

    with open(in_path, "rb") as f:
        plaintext = f.read()

    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, header)
    write_private_file(out_path, header + ciphertext_and_tag)


def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    """
    Decrypt a file produced by encrypt_file.

    FIX 2: AESGCM.decrypt checks the authentication tag BEFORE returning any
    plaintext, so unverified (possibly tampered) plaintext is never written
    to disk. Raises InvalidTag if the password is wrong or the file was changed.
    """
    with open(in_path, "rb") as f:
        data = f.read()

    if (
        len(data) < HEADER_SIZE + TAG_SIZE
        or not data.startswith(MAGIC)
        or data[len(MAGIC)] != VERSION
    ):
        raise ValueError("Not a valid encrypted file for this program")

    header = data[:HEADER_SIZE]
    salt_start = len(MAGIC) + 1
    salt = data[salt_start:salt_start + SALT_SIZE]
    nonce = data[salt_start + SALT_SIZE:HEADER_SIZE]

    key = derive_key(password, salt)
    plaintext = AESGCM(key).decrypt(nonce, data[HEADER_SIZE:], header)
    write_private_file(out_path, plaintext)


def ask_password(confirm: bool) -> str:
    """
    FIX 1: the password comes from a hidden prompt instead of being hardcoded
    in the source, and new passwords must meet a minimum length.
    """
    password = getpass.getpass("Password: ")
    if confirm:
        if len(password) < MIN_PASSWORD_LENGTH:
            sys.exit(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
        if getpass.getpass("Confirm password: ") != password:
            sys.exit("Passwords do not match.")
    return password


def main() -> None:
    if len(sys.argv) != 4 or sys.argv[1] not in ("encrypt", "decrypt"):
        sys.exit("Usage: python3 fixed_crypto.py encrypt|decrypt <input> <output>")

    mode, in_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    if mode == "encrypt":
        encrypt_file(in_path, out_path, ask_password(confirm=True))
        print(f"Encrypted {in_path} -> {out_path}")
    else:
        try:
            decrypt_file(in_path, out_path, ask_password(confirm=False))
        except InvalidTag:
            sys.exit("Decryption failed: wrong password or the file was modified.")
        print(f"Decrypted {in_path} -> {out_path}")


if __name__ == "__main__":
    main()
