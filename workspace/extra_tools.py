"""Trusted read-only, offline adapters. No external plugin code or custom arguments."""

import re
import shutil
from dataclasses import dataclass
from pathlib import Path

PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


@dataclass(frozen=True)
class ExtraTool:
    id: str
    package: str
    group: str
    description: str
    args: tuple[str, ...]
    fixture: str
    parser: str
    codes: tuple[int, ...] = (0,)


SPECS = (
    ExtraTool(
        "md5sum",
        "coreutils",
        "Integrity",
        "Legacy MD5 identification (not secure integrity)",
        (),
        "text",
        "md5",
    ),
    ExtraTool(
        "sha1sum",
        "coreutils",
        "Integrity",
        "Legacy SHA-1 identification (not secure integrity)",
        (),
        "text",
        "sha1",
    ),
    ExtraTool(
        "sha224sum",
        "coreutils",
        "Integrity",
        "SHA-224 fingerprint",
        (),
        "text",
        "sha224",
    ),
    ExtraTool(
        "cksum",
        "coreutils",
        "Integrity",
        "CRC checksum and byte count",
        (),
        "text",
        "cksum",
    ),
    ExtraTool(
        "wc",
        "coreutils",
        "File utilities",
        "Count lines and bytes",
        ("-l", "-c"),
        "text",
        "wc",
    ),
    ExtraTool(
        "xxd",
        "xxd",
        "File utilities",
        "First 64 bytes as hexadecimal",
        ("-l", "64", "-p"),
        "text",
        "hex",
    ),
    ExtraTool(
        "hexdump",
        "bsdextrautils",
        "File utilities",
        "First 64 bytes as hexadecimal",
        ("-n", "64", "-v", "-e", '1/1 "%02x"'),
        "text",
        "hex",
    ),
    ExtraTool(
        "od",
        "coreutils",
        "File utilities",
        "First 64 bytes as hexadecimal",
        ("-N", "64", "-An", "-v", "-tx1"),
        "text",
        "hex",
    ),
    ExtraTool(
        "zipinfo",
        "unzip",
        "Archives",
        "ZIP entry count (no extraction)",
        ("-1",),
        "zip",
        "entries",
    ),
    ExtraTool(
        "7z",
        "7zip",
        "Archives",
        "Archive metadata (no extraction)",
        ("l", "-slt"),
        "zip",
        "7z",
    ),
    ExtraTool(
        "tar",
        "tar",
        "Archives",
        "TAR entry count (no extraction)",
        ("-tf",),
        "tar",
        "entries",
    ),
    ExtraTool(
        "gzip",
        "gzip",
        "Archives",
        "GZIP compressed size metadata",
        ("-l",),
        "gzip",
        "gzip",
    ),
    ExtraTool(
        "bzip2",
        "bzip2",
        "Archives",
        "BZIP2 stream integrity test",
        ("-t",),
        "bzip",
        "valid",
    ),
    ExtraTool(
        "xz",
        "xz-utils",
        "Archives",
        "XZ stream metadata",
        ("--list", "--robot"),
        "xz",
        "xz",
    ),
    ExtraTool(
        "pdfinfo",
        "poppler-utils",
        "Documents",
        "PDF page count and security metadata",
        (),
        "pdf",
        "pdfinfo",
    ),
    ExtraTool(
        "pdffonts",
        "poppler-utils",
        "Documents",
        "PDF embedded font count",
        (),
        "pdf",
        "pdfrows",
    ),
    ExtraTool(
        "pdfimages",
        "poppler-utils",
        "Documents",
        "PDF image count (no extraction)",
        ("-list",),
        "pdf",
        "pdfrows",
    ),
    ExtraTool(
        "pdfid",
        "pdfid",
        "Documents",
        "PDF structural and script marker counts",
        (),
        "pdf",
        "pdfid",
    ),
    ExtraTool(
        "rabin2",
        "radare2",
        "Binary",
        "Binary format and hardening attributes",
        ("-I",),
        "elf",
        "rabin2",
    ),
    ExtraTool(
        "img_stat",
        "sleuthkit",
        "Disk forensics",
        "Disk image size and format",
        (),
        "disk",
        "img_stat",
    ),
    ExtraTool(
        "captype",
        "wireshark-common",
        "Traffic",
        "Capture file format identification",
        (),
        "cap",
        "captype",
    ),
    ExtraTool(
        "xmllint",
        "libxml2-utils",
        "Documents",
        "XML syntax validation without network",
        ("--nonet", "--noout"),
        "xml",
        "valid",
    ),
    ExtraTool(
        "hashdeep",
        "hashdeep",
        "Integrity",
        "SHA-256 evidence digest and byte count",
        ("-c", "sha256"),
        "text",
        "hashdeep",
    ),
)
EXTRA = {x.id: x for x in SPECS}


def command_extra(tool, path):
    spec = EXTRA[tool]
    binary = shutil.which(tool, path=PATH)
    if not binary:
        raise ValueError("Tool is not installed")
    return [binary, *spec.args, str(Path(path))]


def parse_extra(tool, raw):
    spec = EXTRA[tool]
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    p = spec.parser
    fields = {}
    if p in {"md5", "sha1", "sha224"}:
        digest = text.split()[0] if text.split() else ""
        if not re.fullmatch(
            r"[a-f0-9]{" + str({"md5": 32, "sha1": 40, "sha224": 56}[p]) + "}", digest
        ):
            raise ValueError("Invalid digest")
        fields = {p.upper(): digest}
        if p != "sha224":
            fields["Note"] = "Legacy identifier only; not collision-resistant."
    elif p in {"cksum", "wc"}:
        a = text.split()
        if len(a) < 2 or not all(x.isdecimal() for x in a[:2]):
            raise ValueError("Invalid count")
        fields = {"CRC32" if p == "cksum" else "Lines": int(a[0]), "Bytes": int(a[1])}
    elif p == "hex":
        s = "".join(text.split())
        if not re.fullmatch("[a-fA-F0-9]{2,128}", s) or len(s) % 2:
            raise ValueError("Invalid hexadecimal preview")
        fields = {"Hex preview (64 bytes max)": s}
    elif p == "entries":
        fields = {
            "Listed entries": len(lines),
            "Note": "Names omitted; line count may overcount unusual filenames.",
        }
    elif p == "7z":
        fields = {
            "Listed entries": sum(line.startswith("Path = ") for line in lines) - 1
        }
        if fields["Listed entries"] < 0:
            raise ValueError("Invalid archive output")
    elif p == "gzip":
        a = lines[-1].split() if lines else []
        if len(a) < 2 or not all(x.isdecimal() for x in a[:2]):
            raise ValueError("Invalid GZIP output")
        fields = {
            "Compressed bytes": int(a[0]),
            "Reported uncompressed bytes": int(a[1]),
        }
    elif p == "xz":
        a = next((s.split("\t") for s in lines if s.startswith("totals\t")), [])
        if len(a) < 5 or not all(x.isdecimal() for x in a[1:5]):
            raise ValueError("Invalid XZ output")
        fields = dict(
            zip(
                ("Streams", "Blocks", "Compressed bytes", "Uncompressed bytes"),
                map(int, a[1:5]),
                strict=True,
            )
        )
    elif p == "valid":
        fields = {"Result": "Validation completed successfully"}
    elif p == "pdfrows":
        if len(lines) < 2 or not lines[1].startswith("---"):
            raise ValueError("Invalid PDF table")
        fields = {
            "Listed fonts" if tool == "pdffonts" else "Listed images": len(lines) - 2
        }
    elif p == "pdfid":
        fields = {
            m[1]: int(m[2])
            for line in lines
            if (
                m := re.fullmatch(
                    r"\s*(/?(?:obj|endobj|stream|endstream|xref|/JS|/JavaScript|/OpenAction|/AA|/Launch|/EmbeddedFile|/Encrypt))\s+(\d+)(?:\s.*)?",
                    line,
                )
            )
        }
        if not fields:
            raise ValueError("Invalid PDF marker output")
    elif p in {"pdfinfo", "img_stat"}:
        allowed = (
            {
                "Pages",
                "Encrypted",
                "JavaScript",
                "Form",
                "PDF version",
                "Page size",
                "File size",
            }
            if p == "pdfinfo"
            else {"Image Type", "Size in bytes", "Sector size"}
        )
        fields = {
            k.strip(): v.strip()[:100]
            for line in lines
            if ":" in line
            for k, v in [line.split(":", 1)]
            if k.strip() in allowed
        }
    elif p == "rabin2":
        allowed = {
            "arch",
            "bits",
            "bintype",
            "class",
            "canary",
            "nx",
            "pic",
            "relro",
            "stripped",
            "static",
        }
        fields = {
            a[0]: a[1][:80]
            for line in lines
            if len(a := line.split(maxsplit=1)) == 2 and a[0] in allowed
        }
    elif p == "captype":
        a = text.strip().rsplit(": ", 1)
        if len(a) != 2 or not re.fullmatch(r"[a-zA-Z0-9 _-]{1,80}", a[1]):
            raise ValueError("Invalid capture format")
        fields = {"Capture format": a[1]}
    elif p == "hashdeep":
        m = next(
            (m for line in lines if (m := re.match(r"^(\d+),([a-f0-9]{64}),", line))),
            None,
        )
        if m:
            fields = {"Bytes": int(m[1]), "SHA-256": m[2]}
    if not fields:
        raise ValueError("No structured observations")
    return {"kind": "file", "tool": tool, "fields": fields}
