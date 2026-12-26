"""Explicit local read-only host diagnostics. No shell, sudo, targets, or custom arguments."""

import json
import re
import shutil
from collections import Counter
from dataclasses import dataclass

from pydantic import BaseModel

PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


@dataclass(frozen=True)
class HostTool:
    id: str
    package: str
    description: str
    args: tuple[str, ...]
    codes: tuple[int, ...] = (0,)


SPECS = (
    HostTool(
        "dpkg-query",
        "dpkg",
        "Installed package count",
        ("-W", "-f=${db:Status-Status}\\n"),
    ),
    HostTool(
        "apt-cache", "apt", "Local APT repository metadata statistics", ("stats",)
    ),
    HostTool("ss", "iproute2", "Listening TCP and UDP socket counts", ("-H", "-lntu")),
    HostTool(
        "ip", "iproute2", "Network interface status counts", ("-j", "link", "show")
    ),
    HostTool(
        "lsblk",
        "util-linux",
        "Block device and capacity inventory",
        ("-J", "-b", "-o", "TYPE,SIZE,RO,RM"),
    ),
    HostTool(
        "findmnt",
        "util-linux",
        "Mount options and hardening flag counts",
        ("-J", "-o", "FSTYPE,OPTIONS"),
    ),
    HostTool("lspci", "pciutils", "PCI hardware count", ("-mm",)),
    HostTool("lsusb", "usbutils", "USB hardware count", ()),
    HostTool("lsmod", "kmod", "Loaded kernel module count", ()),
    HostTool(
        "timedatectl",
        "systemd",
        "Time synchronization configuration",
        ("show", "-p", "NTP", "-p", "NTPSynchronized"),
    ),
    HostTool(
        "systemctl",
        "systemd",
        "Enabled service count",
        (
            "list-unit-files",
            "--type=service",
            "--state=enabled",
            "--no-pager",
            "--no-legend",
        ),
    ),
    HostTool(
        "journalctl",
        "systemd",
        "Recent warning/error priority counts (no message text)",
        (
            "-b",
            "-p",
            "warning",
            "--no-pager",
            "-n",
            "100",
            "-o",
            "json",
            "--output-fields=PRIORITY",
        ),
    ),
    HostTool("clamconf", "clamav", "ClamAV configuration presence summary", ("-n",)),
    HostTool("ps", "procps", "Process state counts", ("-eo", "stat=")),
    HostTool(
        "sysctl",
        "procps",
        "Selected read-only kernel hardening settings",
        (
            "kernel.randomize_va_space",
            "kernel.kptr_restrict",
            "kernel.dmesg_restrict",
            "net.ipv4.ip_forward",
            "fs.protected_symlinks",
        ),
    ),
    HostTool(
        "getcap",
        "libcap2-bin",
        "Count executable files with Linux capabilities",
        ("-r", "/usr/bin", "/usr/sbin"),
    ),
    HostTool("dpkg", "dpkg", "Package database consistency audit", ("--audit",)),
    HostTool(
        "loginctl",
        "systemd",
        "Local session count (no user identifiers)",
        ("list-sessions", "--no-legend", "--no-pager"),
    ),
    HostTool(
        "nstat", "iproute2", "Absolute network protocol error counters", ("-asz",)
    ),
    HostTool(
        "lsb_release", "lsb-release", "Distribution release identification", ("-ds",)
    ),
    HostTool("uname", "coreutils", "Kernel and release identification", ("-sr",)),
    HostTool(
        "who", "coreutils", "Logged-in session count (no user identifiers)", ("-q",)
    ),
    HostTool("free", "procps", "RAM and swap bytes", ("-b",)),
    HostTool("vmstat", "procps", "Memory and system activity counters", ("-s",)),
    HostTool("apt-mark", "apt", "Manually installed package count", ("showmanual",)),
    HostTool("dpkg-divert", "dpkg", "Package file diversion count", ("--list",)),
    HostTool(
        "dpkg-statoverride", "dpkg", "Package permissions override count", ("--list",)
    ),
    HostTool(
        "systemd-delta",
        "systemd",
        "Systemd configuration override count",
        ("--no-pager",),
    ),
    HostTool("systemd-detect-virt", "systemd", "Virtualization type", (), (0, 1)),
    HostTool(
        "last",
        "util-linux",
        "Recent login record count (no names or addresses)",
        ("-n", "100", "-F"),
    ),
    HostTool(
        "df",
        "coreutils",
        "Filesystem utilization threshold counts",
        ("-l", "-B1", "--output=size,used,avail,pcent"),
    ),
    HostTool(
        "getent",
        "libc-bin",
        "Local account count (no names or password fields)",
        ("-s", "files", "passwd"),
    ),
    HostTool(
        "update-alternatives",
        "dpkg",
        "Manual/default alternative selections",
        ("--get-selections",),
    ),
)
HOST = {x.id: x for x in SPECS}


class HostRequest(BaseModel):
    model_config = {"extra": "forbid"}
    authorized: bool = False


def command_host(tool):
    spec = HOST.get(tool)
    if not spec:
        raise ValueError("Unsupported host diagnostic")
    exe = shutil.which(tool, path=PATH)
    if not exe:
        raise ValueError("Tool not installed")
    return [exe, *spec.args]


def nested(items):
    for item in items:
        yield item
        yield from nested(item.get("children", []))


def parse_host(tool, raw):
    text = raw.decode("utf-8", errors="replace")
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    fields = {}
    if tool == "dpkg-query":
        fields = {"Installed packages": sum(x == "installed" for x in lines)}
    elif tool == "apt-cache":
        fields = {
            m[1]: int(m[2])
            for line in lines
            if (
                m := re.match(
                    r"^(Total package names|Normal packages|Pure virtual packages|Missing): (\d+)",
                    line,
                )
            )
        }
    elif tool == "ss":
        counts = Counter(line.split()[0] for line in lines)
        fields = {"TCP listeners": counts["tcp"], "UDP sockets": counts["udp"]}
    elif tool == "ip":
        rows = json.loads(text)
        fields = {
            "Interfaces": len(rows),
            "Administratively up": sum("UP" in x.get("flags", []) for x in rows),
            "Loopback": sum(x.get("link_type") == "loopback" for x in rows),
        }
    elif tool == "lsblk":
        rows = list(nested(json.loads(text)["blockdevices"]))
        fields = {
            "Disks": sum(x.get("type") == "disk" for x in rows),
            "Partitions": sum(x.get("type") == "part" for x in rows),
            "Disk capacity bytes": sum(
                int(x.get("size") or 0) for x in rows if x.get("type") == "disk"
            ),
            "Read only devices": sum(bool(x.get("ro")) for x in rows),
        }
    elif tool == "findmnt":
        rows = list(nested(json.loads(text)["filesystems"]))
        opts = [set((x.get("options") or "").split(",")) for x in rows]
        fields = {
            "Mounts": len(rows),
            **{
                f"Mounts with {flag}": sum(flag in x for x in opts)
                for flag in ("ro", "nodev", "nosuid", "noexec")
            },
        }
    elif tool == "lspci":
        fields = {
            "PCI devices": sum(bool(re.match(r"[0-9a-f:.]+\s", x)) for x in lines)
        }
    elif tool == "lsusb":
        fields = {"USB devices": sum(x.startswith("Bus ") for x in lines)}
    elif tool == "lsmod":
        fields = {
            "Loaded kernel modules": sum(
                bool(re.match(r"\w+\s+\d+\s+\d+", x)) for x in lines
            )
        }
    elif tool == "timedatectl":
        fields = {
            k: v
            for line in lines
            if "=" in line
            for k, v in [line.split("=", 1)]
            if k in {"NTP", "NTPSynchronized"} and v in {"yes", "no"}
        }
    elif tool == "systemctl":
        fields = {
            "Enabled services": sum(".service" in x and "enabled" in x for x in lines)
        }
    elif tool == "journalctl":
        counts = Counter(
            str(json.loads(line).get("PRIORITY", ""))
            for line in lines
            if line.startswith("{")
        )
        fields = {
            "Warning records": counts["4"],
            "Error records": counts["3"],
            "Critical or higher": sum(counts[str(i)] for i in range(3)),
            "Sample limit": 100,
            "Note": "Only records visible to the current user.",
        }
    elif tool == "clamconf":
        fields = {
            "Configuration files observed": sum(
                x.startswith("Config file:") for x in lines
            ),
            "Non-default settings observed": sum(
                bool(re.match(r"\w+\s*=", x)) for x in lines
            ),
        }
    elif tool == "ps":
        c = Counter(x[0] for x in lines)
        fields = {
            "Processes": len(lines),
            "Running": c["R"],
            "Sleeping": c["S"],
            "Uninterruptible": c["D"],
            "Zombies": c["Z"],
        }
    elif tool == "sysctl":
        fields = {
            k.strip(): int(v.strip())
            for line in lines
            if "=" in line
            for k, v in [line.split("=", 1)]
            if k.strip() in HOST[tool].args and v.strip().isdigit()
        }
    elif tool == "getcap":
        fields = {"Capability-bearing executables": sum("cap_" in x for x in lines)}
    elif tool == "dpkg":
        fields = {
            "Audit output lines": len(lines),
            "Note": "Nonzero output requires manual review; no raw details retained.",
        }
    elif tool == "loginctl":
        fields = {"Visible sessions": len(lines)}
    elif tool == "nstat":
        allowed = {
            "IpInHdrErrors",
            "IpInAddrErrors",
            "IpInDiscards",
            "TcpInErrs",
            "TcpRetransSegs",
            "UdpInErrors",
        }
        fields = {
            a[0]: int(a[1])
            for line in lines
            if len(a := line.split()) >= 2 and a[0] in allowed and a[1].isdigit()
        }
    elif tool in {"lsb_release", "uname", "systemd-detect-virt"}:
        if len(lines) != 1 or not re.fullmatch(
            r"[A-Za-z0-9 ._+()/:-]{1,180}", lines[0]
        ):
            raise ValueError("Unexpected host identification")
        fields = {
            {
                "lsb_release": "Distribution",
                "uname": "Kernel",
                "systemd-detect-virt": "Virtualization",
            }[tool]: lines[0]
        }
    elif tool == "who":
        m = re.search(r"# users=(\d+)", text)
        if m:
            fields = {"Logged-in sessions": int(m[1])}
    elif tool == "free":
        for line in lines:
            a = line.split()
            if (
                a[0] in {"Mem:", "Swap:"}
                and len(a) >= 4
                and all(x.isdigit() for x in a[1:4])
            ):
                key = a[0].rstrip(":")
                fields.update(
                    {f"{key} total bytes": int(a[1]), f"{key} used bytes": int(a[2])}
                )
    elif tool == "vmstat":
        allowed = {
            "total memory",
            "used memory",
            "free memory",
            "total swap",
            "used swap",
            "CPU context switches",
            "interrupts",
            "forks",
        }
        for line in lines:
            m = re.match(r"(\d+)\s+(?:K\s+)?(.+)", line)
            if m and m[2] in allowed:
                fields[m[2]] = int(m[1])
        fields["Note"] = "Memory values in KiB; counters since boot."
    elif tool in {"apt-mark", "dpkg-divert", "dpkg-statoverride", "last", "getent"}:
        key = {
            "apt-mark": "Manually installed packages",
            "dpkg-divert": "File diversions",
            "dpkg-statoverride": "Permission overrides",
            "last": "Recent login records",
            "getent": "Account entries",
        }[tool]
        if tool == "last":
            lines = [
                x for x in lines if not x.startswith(("wtmp begins", "btmp begins"))
            ]
        if tool == "getent":
            lines = [x for x in lines if x.count(":") == 6]
        fields = {key: len(lines)}
    elif tool == "systemd-delta":
        m = re.search(r"(\d+) overridden configuration files? found", text)
        if m:
            fields = {"Overridden configurations": int(m[1])}
    elif tool == "df":
        values = [
            int(a[-1][:-1])
            for line in lines
            if len(a := line.split()) == 4 and re.fullmatch(r"\d+%", a[-1])
        ]
        fields = {
            "Filesystems": len(values),
            "At least 90% utilized": sum(v >= 90 for v in values),
            "Highest utilization percent": max(values, default=0),
        }
    elif tool == "update-alternatives":
        c = Counter(a[1] for line in lines if len(a := line.split()) >= 3)
        fields = {"Automatic selections": c["auto"], "Manual selections": c["manual"]}
    if not fields:
        raise ValueError("No valid host observations")
    return {"kind": "host", "tool": tool, "fields": fields}
