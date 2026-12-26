"""Read-only package inventory and resource status; never installs or executes packages."""

import os
import re
import shutil
import subprocess
from functools import lru_cache


def query(argv):
    return subprocess.run(
        argv, check=True, capture_output=True, text=True, timeout=15
    ).stdout


@lru_cache(maxsize=1)
def package_inventory():
    try:
        groups = sorted(
            {
                x
                for x in query(["/usr/bin/apt-cache", "pkgnames"]).splitlines()
                if re.fullmatch(r"kali-tools-[a-z0-9-]+", x)
            }
        )
        groups = groups[:100]
        versions = {}
        for line in query(
            [
                "/usr/bin/dpkg-query",
                "-W",
                "-f=${Package}\\t${Version}\\t${db:Status-Status}\\n",
            ]
        ).splitlines():
            a = line.split("\t")
            if len(a) == 3 and a[2] == "installed":
                versions[a[0]] = a[1]
        entries = {}
        group = ""
        if groups:
            for line in query(["/usr/bin/apt-cache", "depends", *groups]).splitlines():
                if line.strip() in groups and not line.startswith(" "):
                    group = line.strip()
                elif group and (
                    m := re.fullmatch(
                        r"\s*\|?\s*(?:Depends|Recommends):\s*<?([a-z0-9][a-z0-9+.-]+)>?",
                        line,
                    )
                ):
                    name = m[1]
                    if not name.startswith("kali-tools-"):
                        entries.setdefault(name, set()).add(group)
        items = [
            {
                "package": name,
                "categories": sorted(cats),
                "installed": name in versions,
                "version": versions.get(name),
            }
            for name, cats in sorted(entries.items())
        ]
        return {
            "groups": groups,
            "items": items,
            "installed_packages": len(versions),
            "source": "Local APT metadata; packages in Kali tool metapackages, not executable integrations.",
        }
    except (OSError, subprocess.SubprocessError):
        return {
            "groups": [],
            "items": [],
            "installed_packages": 0,
            "source": "APT inventory unavailable",
        }


def resources(path):
    mem = {}
    with open("/proc/meminfo", encoding="ascii") as stream:
        for line in stream:
            key, _, v = line.partition(":")
            if key in {"MemTotal", "MemAvailable"}:
                mem[key] = int(v.split()[0]) * 1024
    disk = shutil.disk_usage(path)
    return {
        "memory_total": mem["MemTotal"],
        "memory_available": mem["MemAvailable"],
        "disk_total": disk.total,
        "disk_free": disk.free,
        "cpu_count": os.cpu_count(),
        "load_1m": round(os.getloadavg()[0], 2),
    }
