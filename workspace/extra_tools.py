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
SPECS += (
    ExtraTool(
        "mmls",
        "sleuthkit",
        "Disk forensics",
        "Partition table layout without mounting",
        (),
        "mbr",
        "mmls",
    ),
    ExtraTool(
        "fsstat",
        "sleuthkit",
        "Disk forensics",
        "Read-only filesystem metadata",
        (),
        "ext",
        "fsstat",
    ),
    ExtraTool(
        "fls",
        "sleuthkit",
        "Disk forensics",
        "Root directory entry counts; no contents extracted",
        (),
        "ext",
        "fls",
    ),
    ExtraTool(
        "istat",
        "sleuthkit",
        "Disk forensics",
        "Ext filesystem root inode metadata",
        (),
        "ext",
        "istat",
    ),
    ExtraTool(
        "exiv2",
        "exiv2",
        "Metadata",
        "Image MIME type, dimensions and file size",
        ("-ps",),
        "png",
        "exiv2",
        (0, 253),
    ),
    ExtraTool(
        "pdfdetach",
        "poppler-utils",
        "Documents",
        "Count PDF embedded files without extracting",
        ("-list",),
        "pdf",
        "pdfdetach",
    ),
    ExtraTool(
        "mutool",
        "mupdf-tools",
        "Documents",
        "PDF page and structural metadata",
        ("info",),
        "pdf",
        "mutool",
    ),
    ExtraTool(
        "pdf-parser",
        "pdf-parser",
        "Documents",
        "PDF object and stream counts; no object extraction",
        ("-a",),
        "pdf",
        "pdfparser",
    ),
    ExtraTool(
        "pdftotext",
        "poppler-utils",
        "Documents",
        "Count extracted PDF text characters without retaining text",
        ("-nopgbrk",),
        "pdf",
        "textcount",
    ),
    ExtraTool(
        "ar",
        "binutils",
        "Archives",
        "Count archive members without extraction",
        ("t",),
        "ar",
        "entries",
    ),
    ExtraTool(
        "zstd",
        "zstd",
        "Archives",
        "Zstandard frame and checksum summary",
        ("-l",),
        "zstd",
        "zstd",
    ),
    ExtraTool(
        "ssh-keygen",
        "openssh-client",
        "Integrity",
        "Public SSH key fingerprint; no private keys",
        ("-lf",),
        "ssh",
        "sshkey",
    ),
    ExtraTool(
        "hashid",
        "hashid",
        "Integrity",
        "Possible formats of a single hexadecimal digest, not a cracking tool",
        (),
        "hash",
        "hashid",
    ),
)
SPECS += (
    ExtraTool(
        "dpkg-deb",
        "dpkg",
        "Package forensics",
        "Inspect Debian package identity without installing",
        ("--field",),
        "deb",
        "deb",
    ),
    ExtraTool(
        "rpm",
        "rpm",
        "Package forensics",
        "Inspect RPM package identity without installing",
        ("-qp", "--queryformat", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}"),
        "rpm",
        "rpm",
    ),
    ExtraTool(
        "cpio",
        "cpio",
        "Archives",
        "Count CPIO archive members without extraction",
        ("-it", "--quiet", "-F"),
        "cpio",
        "entries",
    ),
    ExtraTool(
        "arj",
        "arj",
        "Archives",
        "Count ARJ archive members without extraction",
        ("l",),
        "arj",
        "arj",
    ),
    ExtraTool(
        "pdfsig",
        "poppler-utils",
        "Documents",
        "PDF signature presence only, no trust verification",
        ("-nocert",),
        "pdf",
        "pdfsig",
        (0, 2),
    ),
    ExtraTool(
        "identify",
        "imagemagick",
        "Metadata",
        "PNG dimensions and format without rendering full pixels",
        ("-ping", "-format", "%m %w %h"),
        "png",
        "identify",
    ),
    ExtraTool(
        "sqlite3",
        "sqlite3",
        "Data forensics",
        "Count SQLite schema object types; no record contents",
        ("-readonly", "-safe"),
        "db",
        "sqlite",
    ),
    ExtraTool(
        "gpg",
        "gnupg",
        "Cryptography",
        "Count OpenPGP packet types; no decryption or key import",
        ("--batch", "--no-options", "--homedir", "/tmp", "--list-packets"),
        "pgp",
        "gpg",
    ),
    ExtraTool(
        "ndisasm",
        "nasm",
        "Binary",
        "Count recognized x86 raw instructions; no execution or code listing",
        ("-b", "32"),
        "rawx86",
        "ndisasm",
    ),
    ExtraTool(
        "blkid",
        "util-linux",
        "Disk forensics",
        "Probe filesystem format in uploaded image; no mounting",
        ("-p", "-o", "export"),
        "ext",
        "blkid",
    ),
)
EXTRA = {x.id: x for x in SPECS}


def command_extra(tool, path):
    spec = EXTRA[tool]
    binary = shutil.which(tool, path=PATH)
    if not binary:
        raise ValueError("Tool is not installed")
    path = Path(path)
    with path.open("rb") as stream:
        head = stream.read(4096)
    if spec.fixture == "pdf" and b"%PDF-" not in head[:1024]:
        raise ValueError("PDF header required")
    if tool == "istat" and head[1080:1082] != b"\x53\xef":
        raise ValueError("Ext filesystem image required")
    if tool == "ssh-keygen" and (
        path.stat().st_size > 4096
        or not re.fullmatch(
            rb"(?:ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+) [A-Za-z0-9+/=]+(?: [^\r\n]*)?\r?\n?",
            head,
        )
    ):
        raise ValueError("A single OpenSSH public key is required")
    if tool == "hashid" and (
        path.stat().st_size > 130 or not re.fullmatch(rb"[0-9A-Fa-f]{16,128}\s*", head)
    ):
        raise ValueError("A single hexadecimal digest is required")
    if tool == "identify" and not head.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("PNG input required")
    if tool == "sqlite3" and not head.startswith(b"SQLite format 3\x00"):
        raise ValueError("SQLite database required")
    if tool == "ndisasm" and path.stat().st_size > 65536:
        raise ValueError("Raw x86 preview limited to 64 KiB")
    argv = [binary, *spec.args, str(path)]
    if tool == "sqlite3":
        argv.append("SELECT type,count(*) FROM sqlite_schema GROUP BY type;")
    if tool == "istat":
        argv.append("2")
    if tool == "pdftotext":
        argv.append("-")
    return argv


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
    elif p == "mmls":
        rows = [
            line
            for line in lines
            if re.match(r"^\d+:\s+\d+:\d+\s+\d+\s+\d+\s+\d+", line)
        ]
        if not any(
            "Partition Table" in line or "GUID Partition" in line for line in lines
        ):
            raise ValueError("Partition table not recognized")
        fields = {
            "Allocated partitions": len(rows),
            "Note": "Partition table observations only; no volumes mounted.",
        }
    elif p in {"fsstat", "istat", "exiv2", "mutool", "pdfparser"}:
        allowed = {
            "fsstat": {
                "File System Type",
                "Block Size",
                "Sector Size",
                "Block Range",
                "Inode Range",
                "Free Inodes",
                "Free Blocks",
            },
            "istat": {"inode", "size", "num of links", "mode"},
            "exiv2": {"File size", "MIME type", "Image size"},
            "mutool": {"Pages"},
            "pdfparser": {"Comment", "XREF", "Trailer", "StartXref", "Indirect object"},
        }[p]
        fields = {
            k.strip(): v.strip()[:100]
            for line in lines
            if ":" in line
            for k, v in [line.split(":", 1)]
            if k.strip() in allowed
        }
    elif p == "fls":
        entries = [line for line in lines if re.match(r"^[a-zA-Z]/[a-zA-Z]\s", line)]
        fields = {
            "Root entries listed": len(entries),
            "Note": "Names and contents omitted.",
        }
    elif p == "pdfdetach":
        m = re.match(r"^(\d+) embedded files?", text.strip())
        if m:
            fields = {"Embedded files": int(m[1])}
    elif p == "textcount":
        fields = {
            "Text characters": len(text.strip()),
            "Words": len(text.split()),
            "Note": "Extracted text is discarded after counting.",
        }
    elif p == "zstd":
        m = next(
            (
                m
                for line in lines
                if (
                    m := re.match(
                        r"^\s*(\d+)\s+(\d+)\s+.*?\s+(XXH64|None|XXH32)\s+", line
                    )
                )
            ),
            None,
        )
        if m:
            fields = {
                "Frames": int(m[1]),
                "Skippable frames": int(m[2]),
                "Reported checksum": m[3],
            }
    elif p == "sshkey":
        m = re.match(
            r"^(\d+) (SHA256:[A-Za-z0-9+/=]+) .*\(([A-Z0-9-]+)\)\s*$", text.strip()
        )
        if m:
            fields = {"Bits": int(m[1]), "Fingerprint": m[2], "Key type": m[3]}
    elif p == "hashid":
        names = [line[4:].strip()[:100] for line in lines if line.startswith("[+] ")]
        if names:
            fields = {
                "Possible formats": len(names),
                "Candidates": ", ".join(names[:30]),
                "Note": "Format guesses only; no password recovery.",
            }
    elif p == "deb":
        allowed = {"Package", "Version", "Architecture"}
        fields = {
            k.strip(): v.strip()[:100]
            for line in lines
            if ":" in line
            for k, v in [line.split(":", 1)]
            if k.strip() in allowed
        }
    elif p == "rpm":
        a = text.strip().split("|")
        if len(a) == 4 and all(re.fullmatch(r"[A-Za-z0-9._+~:-]{1,150}", x) for x in a):
            fields = dict(
                zip(("Package", "Version", "Release", "Architecture"), a, strict=True)
            )
    elif p == "arj":
        m = re.search(r"(?m)^\s*(\d+) files?\s+\d+", text)
        if m:
            fields = {"Listed entries": int(m[1])}
    elif p == "pdfsig":
        if "does not contain any signatures" in text:
            fields = {
                "Signatures observed": 0,
                "Note": "No certificate trust evaluation.",
            }
        elif count := sum(bool(re.match(r"\s*Signature #\d+", x)) for x in lines):
            fields = {
                "Signatures observed": count,
                "Note": "Signature presence only, not authenticity or trust.",
            }
    elif p == "identify":
        m = re.fullmatch(r"PNG (\d+) (\d+)", text.strip())
        if m:
            fields = {"Format": "PNG", "Width": int(m[1]), "Height": int(m[2])}
    elif p == "sqlite":
        allowed = {"table", "index", "view", "trigger"}
        fields = {x: 0 for x in sorted(allowed)}
        for line in lines:
            a = line.split("|")
            if len(a) == 2 and a[0] in allowed and a[1].isdigit():
                fields[a[0]] = int(a[1])
    elif p == "gpg":
        tags = [m[1] for line in lines if (m := re.match(r"#.*\btag=(\d+)\b", line))]
        if tags:
            fields = {
                "Packets": len(tags),
                "Distinct packet tags": len(set(tags)),
                "Note": "Packet metadata only; no authenticity assertion.",
            }
    elif p == "ndisasm":
        count = sum(
            bool(re.match(r"^[0-9A-Fa-f]{8}\s+[0-9A-Fa-f]+\s+", line)) for line in lines
        )
        fields = {
            "Instruction lines": count,
            "Note": "Raw bytes interpreted as 32-bit x86; not proof they are executable code.",
        }
    elif p == "blkid":
        allowed = {"TYPE", "USAGE", "VERSION", "BLOCK_SIZE", "FSSIZE"}
        fields = {
            k: v.strip()[:100]
            for line in lines
            if "=" in line
            for k, v in [line.split("=", 1)]
            if k in allowed
        }
    if not fields:
        raise ValueError("No structured observations")
    return {"kind": "file", "tool": tool, "fields": fields}
