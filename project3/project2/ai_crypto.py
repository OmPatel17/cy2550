"""
AES-256-GCM file encryption with a password.

    pip install cryptography

File layout:  [salt 16B][nonce 12B][ciphertext ...][tag 16B]
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024  # streams the file, so big files don't need to fit in RAM


def _derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a 256-bit key. Scrypt makes brute-forcing slow."""
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(in_path: str, out_path: str, password: str) -> None:
    """Encrypt in_path with AES-256-GCM and write the result to out_path."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)  # must be unique per encryption; random is fine here
    key = _derive_key(password, salt)

    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(salt)
        fout.write(nonce)
        while chunk := fin.read(CHUNK_SIZE):
            fout.write(encryptor.update(chunk))
        fout.write(encryptor.finalize())
        fout.write(encryptor.tag)  # authentication tag goes at the end


def decrypt_file(in_path: str, out_path: str, password: str) -> None:
    """
    Decrypt a file produced by encrypt_file.
    Raises cryptography.exceptions.InvalidTag if the password is wrong
    or the file was tampered with. Output is only created on success.
    """
    total = os.path.getsize(in_path)
    if total < SALT_SIZE + NONCE_SIZE + TAG_SIZE:
        raise ValueError("File is too small to be a valid encrypted file")

    tmp_path = out_path + ".partial"
    with open(in_path, "rb") as fin:
        salt = fin.read(SALT_SIZE)
        nonce = fin.read(NONCE_SIZE)
        fin.seek(-TAG_SIZE, os.SEEK_END)
        tag = fin.read(TAG_SIZE)
        fin.seek(SALT_SIZE + NONCE_SIZE)

        key = _derive_key(password, salt)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()

        remaining = total - SALT_SIZE - NONCE_SIZE - TAG_SIZE
        try:
            with open(tmp_path, "wb") as fout:
                while remaining > 0:
                    chunk = fin.read(min(CHUNK_SIZE, remaining))
                    remaining -= len(chunk)
                    fout.write(decryptor.update(chunk))
                decryptor.finalize()  # verifies the tag; raises InvalidTag on failure
        except Exception:
            # Never leave unverified plaintext lying around
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise

    os.replace(tmp_path, out_path)


if __name__ == "__main__":
    encrypt_file("secret.txt", "secret.txt.enc", "correct horse battery staple")
    decrypt_file("secret.txt.enc", "secret_decrypted.txt", "correct horse battery staple")
    print("Round trip OK")
