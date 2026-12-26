"""Offline, read-only file analysis plugins with fixed arguments."""

import importlib.util
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

from .extensions import DIGEST_ADAPTERS
from .extra_tools import EXTRA, command_extra, parse_extra
from .plugins import SEARCH_PATH
from .registry import CLAMAV_DB, FILE_TOOLS, clamav_database_ready

MAX_UPLOAD = 8 * 1024 * 1024
MAX_PACKETS = 2000
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def file_command(tool, path):
    if tool not in FILE_TOOLS:
        raise ValueError("Unsupported offline tool")
    if tool in EXTRA:
        return command_extra(tool, path)
    if tool == "yara":
        if importlib.util.find_spec("yara") is None:
            raise ValueError("YARA Python library is not installed")
        return [
            sys.executable,
            "-I",
            str(Path(__file__).with_name("yara_worker.py")),
            str(path),
        ]
    binary = shutil.which(tool, path=SEARCH_PATH)
    if not binary:
        raise ValueError("Tool is not installed")
    path = Path(path)
    if tool in DIGEST_ADAPTERS:
        return DIGEST_ADAPTERS[tool].command(path, SEARCH_PATH)
    if tool == "file":
        return [binary, "--brief", "--mime-type", "--", str(path)]
    if tool == "exiftool":
        return [
            binary,
            "-config",
            "",
            "-j",
            "-FileType",
            "-MIMEType",
            "-ImageWidth",
            "-ImageHeight",
            "-Make",
            "-Model",
            "-Software",
            str(path),
        ]
    if tool == "clamscan":
        if not clamav_database_ready():
            raise ValueError(
                "ClamAV main/daily signatures are missing; update with freshclam"
            )
        return [
            binary,
            "--no-summary",
            "--stdout",
            f"--database={CLAMAV_DB}",
            "--scan-archive=no",
            "--alert-exceeds-max=yes",
            "--max-filesize=8M",
            "--max-scansize=8M",
            "--",
            str(path),
        ]
    if tool == "size":
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                raise ValueError("Size requires an ELF file")
        return [binary, "-B", "--", str(path)]
    if tool in {"objdump", "nm"}:
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                raise ValueError("This analyzer requires an ELF file")
        return (
            [binary, "-f", "--", str(path)]
            if tool == "objdump"
            else [binary, "-D", "--defined-only", "--", str(path)]
        )
    if tool == "readelf":
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                raise ValueError("Readelf requires an ELF file")
        return [binary, "-h", "--", str(path)]
    if tool == "openssl":
        return [
            binary,
            "x509",
            "-in",
            str(path),
            "-noout",
            "-dates",
            "-fingerprint",
            "-sha256",
        ]
    if tool == "strings":
        return [binary, "--all", "--bytes=6", "--", str(path)]
    if tool == "binwalk":
        return [binary, "--signature", "--dumb", str(path)]
    with path.open("rb") as f:
        if f.read(4) not in PCAP_MAGIC:
            raise ValueError("This tool requires a PCAP or PCAPNG capture")
    if tool == "tcpdump":
        return [binary, "-nn", "-q", "-r", str(path), "-c", "100"]
    if tool == "capinfos":
        return [binary, "-T", "-B", "-N", "-t", "-E", "-c", "-s", "-d", "-u", str(path)]
    return [
        binary,
        "-n",
        "-r",
        str(path),
        "-c",
        str(MAX_PACKETS),
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-e",
        "frame.number",
        "-e",
        "frame.len",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
    ]


def parse_file_output(tool, raw):
    if tool in EXTRA:
        return parse_extra(tool, raw)
    text = raw.decode("utf-8", errors="replace")
    if tool == "yara":
        matches = json.loads(text)
        allowed = {"TestFile_Marker", "ELF_File_Header", "PE_File_Marker"}
        if not isinstance(matches, list) or not all(
            isinstance(x, str) and x in allowed for x in matches
        ):
            raise ValueError("Invalid YARA output")
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Rule matches": len(matches),
                "Rules": ", ".join(matches) or "None",
                "Note": "Bundled classification/test indicators only; not a malware verdict.",
            },
        }
    if tool == "clamscan":
        results = [
            line for line in text.splitlines() if line.endswith((" FOUND", ": OK"))
        ]
        if len(results) != 1:
            raise ValueError("No conclusive ClamAV scan result")
        line = results[0]
        found = line.endswith(" FOUND")
        signature = (
            line.rsplit(": ", 1)[-1].removesuffix(" FOUND")[:200] if found else ""
        )
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Detection count": int(found),
                "Result": "Signature reported" if found else "No signature reported",
                "Signature": signature,
                "Note": "Signature or heuristic alerts depend on installed definitions. Archives are not unpacked; no clean verdict is guaranteed.",
            },
        }

    if tool in DIGEST_ADAPTERS:
        return DIGEST_ADAPTERS[tool].parse(raw)
    if tool == "file":
        return {
            "kind": "file",
            "tool": tool,
            "fields": {"MIME type": text.strip()[:200]},
        }
    if tool == "exiftool":
        rows = json.loads(text)
        if not isinstance(rows, list) or not rows or "Error" in rows[0]:
            raise ValueError("ExifTool could not read metadata")
        fields = {
            k: v
            for k, v in rows[0].items()
            if k
            in {
                "FileType",
                "MIMEType",
                "ImageWidth",
                "ImageHeight",
                "Make",
                "Model",
                "Software",
            }
        }
        return {"kind": "file", "tool": tool, "fields": fields}
    if tool == "size":
        rows = text.strip().splitlines()
        if len(rows) != 2:
            raise ValueError("Invalid size output")
        values = rows[1].split()
        if len(values) < 5 or not all(v.isdecimal() for v in values[:4]):
            raise ValueError("Invalid section sizes")
        return {
            "kind": "file",
            "tool": tool,
            "fields": dict(
                zip(
                    ("Text bytes", "Data bytes", "BSS bytes", "Total bytes"),
                    map(int, values[:4]),
                    strict=True,
                )
            ),
        }
    if tool == "objdump":
        fields = {}
        for line in text.splitlines():
            if "file format" in line:
                fields["File format"] = line.split("file format", 1)[1].strip()
            elif line.startswith("architecture:"):
                fields["Architecture"] = line.split(":", 1)[1].strip()
            elif line.startswith("start address"):
                fields["Entry point"] = line.removeprefix("start address").strip()
        if not fields:
            raise ValueError("Object header unavailable")
        return {"kind": "file", "tool": tool, "fields": fields}
    if tool == "nm":
        entries = [line.strip() for line in text.splitlines() if line.strip()]
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Defined symbols": len(entries),
                "Preview (first 100)": "\n".join(line[:200] for line in entries[:100]),
            },
        }
    if tool == "readelf":
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                if key.strip() in {
                    "Class",
                    "Data",
                    "OS/ABI",
                    "Type",
                    "Machine",
                    "Entry point address",
                }:
                    fields[key.strip()] = value.strip()
        if not fields:
            raise ValueError("ELF header unavailable")
        return {"kind": "file", "tool": tool, "fields": fields}
    if tool == "openssl":
        fields = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k in {
                    "notBefore",
                    "notAfter",
                    "sha256 Fingerprint",
                    "SHA256 Fingerprint",
                }:
                    fields[k] = v
        if not fields:
            raise ValueError("Certificate metadata unavailable")
        return {"kind": "file", "tool": tool, "fields": fields}
    if tool == "tcpdump":
        lines = text.splitlines()
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Packet headers": len(lines),
                "Preview (up to 100 packets)": "\n".join(x[:250] for x in lines[:100]),
            },
        }
    if tool == "strings":
        lines = text.splitlines()
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Total strings": len(lines),
                "Preview (first 100, max 200 chars per line)": "\n".join(
                    x[:200] for x in lines[:100]
                ),
            },
        }
    if tool == "binwalk":
        matches = []
        for line in text.splitlines():
            m = re.match(r"^\s*(\d+)\s+0x[0-9A-Fa-f]+\s+(.+)$", line)
            if m:
                matches.append(f"Offset {m[1]}: {m[2][:200]}")
        return {
            "kind": "file",
            "tool": tool,
            "fields": {
                "Signature matches": len(matches),
                "Matches (first 100)": "\n".join(matches[:100]) or "None",
            },
        }
    if tool == "capinfos":
        rows = text.strip().splitlines()
        if len(rows) != 2:
            raise ValueError("Invalid capture metadata")
        headers = rows[0].split("\t")[1:]
        values = rows[1].split("\t")[1:]
        if len(headers) != len(values):
            raise ValueError("Invalid capture metadata")
        return {
            "kind": "file",
            "tool": tool,
            "fields": dict(zip(headers, values, strict=True)),
        }
    if tool == "tshark":
        protocols = Counter()
        endpoints = Counter()
        total_bytes = 0
        packets = 0
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) != 7:
                continue
            _, length, proto, src, dst, src6, dst6 = parts
            packets += 1
            total_bytes += int(length or 0)
            protocols[proto or "Unknown"] += 1
            for endpoint in (src or src6, dst or dst6):
                if endpoint:
                    endpoints[endpoint] += 1
        return {
            "kind": "pcap",
            "tool": tool,
            "packets": packets,
            "bytes": total_bytes,
            "sample_limit": MAX_PACKETS,
            "limit_reached": packets >= MAX_PACKETS,
            "protocols": [
                {"name": n, "count": c} for n, c in protocols.most_common(20)
            ],
            "endpoints": [
                {"name": n, "count": c} for n, c in endpoints.most_common(20)
            ],
        }
    raise ValueError("Unsupported parser")
