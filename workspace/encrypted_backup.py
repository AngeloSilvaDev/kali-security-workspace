"""Versioned, streaming authenticated SQLite backups. No password persistence."""

import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .backup import MAX_BACKUP, snapshot

MAGIC = b"KSWENC01"
HEADER_SIZE = len(MAGIC) + 16 + 12
TAG_SIZE = 16
CHUNK = 1024 * 1024


def _key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(
        password.encode("utf-8")
    )


def _exclusive(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")


def encrypt_file(source, destination, password):
    source, destination = Path(source), Path(destination)
    if not 12 <= len(password) <= 1024:
        raise ValueError("Passphrase must contain 12–1024 characters")
    if source.stat().st_size > MAX_BACKUP:
        raise ValueError("Backup exceeds size limit")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    enc = Cipher(algorithms.AES(_key(password, salt)), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(header)
    out = _exclusive(destination)
    try:
        with out, source.open("rb") as inp:
            out.write(header)
            while chunk := inp.read(CHUNK):
                out.write(enc.update(chunk))
            out.write(enc.finalize())
            out.write(enc.tag)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def decrypt_file(source, destination, password):
    source, destination = Path(source), Path(destination)
    if not 1 <= len(password) <= 1024:
        raise ValueError("Invalid passphrase")
    with source.open("rb") as inp:
        size = os.fstat(inp.fileno()).st_size
        if not HEADER_SIZE + TAG_SIZE <= size <= MAX_BACKUP + HEADER_SIZE + TAG_SIZE:
            raise ValueError("Invalid encrypted backup size")
        header = inp.read(HEADER_SIZE)
        if not header.startswith(MAGIC):
            raise ValueError("Unknown encrypted backup format")
        salt, nonce = header[8:24], header[24:36]
        inp.seek(-TAG_SIZE, os.SEEK_END)
        tag = inp.read(TAG_SIZE)
        inp.seek(HEADER_SIZE)
        dec = Cipher(
            algorithms.AES(_key(password, salt)), modes.GCM(nonce, tag)
        ).decryptor()
        dec.authenticate_additional_data(header)
        # Stage privately; publish only after authentication and never overwrite.
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            staged = Path(directory) / "authenticated"
            with _exclusive(staged) as out:
                remaining = size - HEADER_SIZE - TAG_SIZE
                while remaining:
                    chunk = inp.read(min(CHUNK, remaining))
                    if not chunk:
                        raise ValueError("Truncated backup")
                    remaining -= len(chunk)
                    out.write(dec.update(chunk))
                try:
                    out.write(dec.finalize())
                except InvalidTag as exc:
                    raise ValueError("Wrong passphrase or damaged backup") from exc
            os.link(staged, destination)


def encrypted_snapshot(source, destination, password):
    with tempfile.TemporaryDirectory() as directory:
        plain = Path(directory) / "snapshot.sqlite3"
        snapshot(source, plain)
        encrypt_file(plain, destination, password)
