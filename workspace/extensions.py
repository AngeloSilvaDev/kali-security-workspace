"""Explicitly registered trusted offline adapters; no runtime code loading."""

import re
import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DigestAdapter:
    id: str
    name: str
    hex_length: int

    def command(self, path, search_path):
        binary = shutil.which(self.id, path=search_path)
        if not binary:
            raise ValueError("Tool is not installed")
        return [binary, "--", str(Path(path))]

    def parse(self, raw):
        digest = (raw.decode("ascii", errors="replace").split(maxsplit=1) or [""])[0]
        if len(digest) != self.hex_length or not re.fullmatch(r"[a-f0-9]+", digest):
            raise ValueError("Invalid digest output")
        return {"kind": "file", "tool": self.id, "fields": {self.name: digest}}


# Source-reviewed declarations only; adding one requires tests and a code release.
DIGEST_ADAPTERS = {
    a.id: a
    for a in (
        DigestAdapter("sha256sum", "SHA-256", 64),
        DigestAdapter("sha384sum", "SHA-384", 96),
        DigestAdapter("sha512sum", "SHA-512", 128),
        DigestAdapter("b2sum", "BLAKE2b", 128),
    )
}
