"""Read-only Metasploit lab observations and harmless scanner fixtures."""

import json
import re
import shutil
import subprocess
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
METADATA = Path("/usr/share/metasploit-framework/db/modules_metadata_base.json")
TOOLS = {
    "msfconsole": ("--version",),
    "msfvenom": ("--list", "formats"),
}
TYPES = ("exploit", "auxiliary", "post", "payload", "encoder", "nop", "evasion")
CVE = re.compile(r"CVE-\d{4}-\d{4,10}", re.IGNORECASE)


class LabRequest(BaseModel):
    model_config = {"extra": "forbid"}
    authorized: bool = False


class SampleRequest(LabRequest):
    sample: Literal["clean", "eicar"]


def command_lab(tool):
    binary = shutil.which(tool, path=PATH) if tool in TOOLS else None
    if not binary:
        raise ValueError("Unsupported or unavailable lab diagnostic")
    return [binary, *TOOLS[tool]]


def parse_lab(tool, raw):
    text = raw.decode("utf-8", errors="replace")
    if tool == "msfconsole":
        m = re.search(r"Framework Version:\s*([0-9][A-Za-z0-9.+_-]{0,60})", text)
        if not m:
            raise ValueError("No framework version returned")
        fields = {"Framework version": m[1]}
    elif tool == "msfvenom":
        counts = Counter()
        section = None
        for line in text.splitlines():
            if line.startswith("Framework Executable Formats"):
                section = "Executable format count"
            elif line.startswith("Framework Transform Formats"):
                section = "Transform format count"
            elif (
                section
                and re.fullmatch(r"[A-Za-z0-9_-]+", line.strip())
                and line.strip() != "Name"
                and not line.strip().startswith("-")
            ):
                counts[section] += 1
        if len(counts) != 2 or not all(counts.values()):
            raise ValueError("No native format summary returned")
        fields = dict(counts)
    else:
        raise ValueError("Unsupported lab diagnostic")
    return {"kind": "lab", "tool": tool, "fields": fields}


@lru_cache(maxsize=2)
def _metadata(path, stamp):
    with Path(path).open("rb") as f:
        raw = f.read(24 * 1024 * 1024 + 1)
    if len(raw) > 24 * 1024 * 1024:
        raise ValueError("Metadata exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise TypeError("Unrecognized metadata")
    counts = Counter()
    references = {}
    for row in data.values():
        if not isinstance(row, dict) or row.get("type") not in TYPES:
            continue
        counts[row["type"]] += 1
        for ref in {
            x.upper()
            for x in row.get("references", [])
            if isinstance(x, str) and CVE.fullmatch(x)
        }:
            references[ref] = references.get(ref, 0) + 1
    return dict(counts), references


def metadata():
    try:
        return _metadata(str(METADATA), METADATA.stat().st_mtime_ns)
    except (OSError, ValueError, TypeError):
        return {}, {}


def cve_reference(cve):
    if not CVE.fullmatch(cve):
        raise ValueError("Enter an exact CVE identifier")
    counts, references = metadata()
    return {
        "cve": cve.upper(),
        "available": bool(counts),
        "reference_count": references.get(cve.upper(), 0),
        "note": "A reference does not establish vulnerability or exploitability of any asset.",
    }


def route_review():
    try:
        r = subprocess.run(
            ["/usr/bin/ip", "-j", "route", "show"],
            capture_output=True,
            check=True,
            timeout=4,
            env={"PATH": PATH, "LC_ALL": "C.UTF-8"},
        )
        if len(r.stdout) > 65536:
            raise ValueError("Route output too large")
        rows = json.loads(r.stdout)
        return {
            "available": True,
            "default_route_present": any(x.get("dst") == "default" for x in rows),
            "route_count": len(rows),
            "isolation_verified": False,
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"available": False, "isolation_verified": False}


def lab_status(assets, jobs):
    counts, refs = metadata()
    registered = [
        {"name": a["name"], "address": a["address"], "enabled": a["enabled"]}
        for a in assets
        if "metasploitable" in a["name"].casefold()
    ]
    for a in registered:
        a["completed_network_observations"] = sum(
            j["status"] == "completed"
            and j["target"] == a["address"]
            and "hosts" in (j.get("result") or {})
            for j in jobs
        )
    return {
        "tools": {key: bool(shutil.which(key, path=PATH)) for key in TOOLS},
        "module_counts": counts,
        "distinct_cve_references": len(refs),
        "metadata_available": bool(counts),
        "network": route_review(),
        "assets": registered,
        "note": "Guest routes cannot prove VirtualBox host-only/internal network isolation. Verify adapter settings in the host's VirtualBox Manager; do not bridge intentionally vulnerable VMs.",
    }


def sample_bytes(sample):
    if sample == "clean":
        return b"Kali Security Workspace harmless laboratory test file.\n"
    if sample == "eicar":
        return (
            b"X5O!P%@AP[4"
            + b"\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        )
    raise ValueError("Unknown test sample")
