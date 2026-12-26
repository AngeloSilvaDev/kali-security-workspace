"""Tool discovery and typed, constrained plugin interface."""

import importlib.util
import ipaddress
import os
import re
import shutil
import subprocess
from typing import Literal

from defusedxml import ElementTree
from pydantic import BaseModel, Field

from .extra_tools import SPECS as EXTRA_SPECS
from .host_tools import SPECS as HOST_SPECS
from .registry import REGISTRY, clamav_database_ready

CATALOG = [
    ("nmap", "Nmap", "Network", "Host discovery, TCP ports and service identification"),
    ("netdiscover", "Netdiscover", "Network", "Local network discovery"),
    ("arp-scan", "ARP Scan", "Network", "Local ARP inventory"),
    ("masscan", "Masscan", "Network", "Network port inventory"),
    ("tshark", "TShark", "Traffic", "Packet capture analysis"),
    ("capinfos", "Capinfos", "Traffic", "Packet capture metadata"),
    ("tcpdump", "Tcpdump", "Traffic", "Packet inspection"),
    ("wireshark", "Wireshark", "Traffic", "Graphical packet inspection"),
    ("nikto", "Nikto", "Web", "Web server assessment"),
    ("whatweb", "WhatWeb", "Web", "Web technology fingerprinting"),
    ("burpsuite", "Burp Suite", "Web", "Web application testing"),
    ("zaproxy", "OWASP ZAP", "Web", "Web application assessment"),
    ("ffuf", "FFUF", "Web", "Content discovery"),
    ("gobuster", "Gobuster", "Web", "Content discovery"),
    ("amass", "Amass", "DNS & OSINT", "Asset discovery"),
    ("theHarvester", "theHarvester", "DNS & OSINT", "Public asset information"),
    ("dig", "Dig", "DNS & OSINT", "DNS records"),
    ("whois", "Whois", "DNS & OSINT", "Registration information"),
    ("dnsenum", "DNSenum", "DNS & OSINT", "DNS inventory"),
    ("sslscan", "SSLScan", "TLS", "TLS configuration review"),
    ("testssl.sh", "testssl.sh", "TLS", "TLS configuration review"),
    ("openssl", "OpenSSL", "TLS", "Certificate inspection"),
    ("binwalk", "Binwalk", "Forensics", "File structure analysis"),
    ("exiftool", "ExifTool", "Forensics", "Metadata inspection"),
    ("objdump", "Objdump", "Forensics", "Object file header inspection"),
    ("nm", "NM", "Forensics", "Defined symbol inventory"),
    ("readelf", "Readelf", "Forensics", "ELF binary header inspection"),
    ("strings", "Strings", "Forensics", "Printable text in files"),
    ("file", "File", "Forensics", "File type identification"),
    ("sha384sum", "SHA-384", "Forensics", "File integrity"),
    ("sha512sum", "SHA-512", "Forensics", "File integrity"),
    ("b2sum", "BLAKE2b", "Forensics", "File integrity"),
    ("size", "Size", "Forensics", "ELF section size summary"),
    ("sha256sum", "SHA-256", "Forensics", "File integrity"),
    ("autopsy", "Autopsy", "Forensics", "Digital forensics"),
    ("radare2", "Radare2", "Forensics", "Binary analysis"),
    ("volatility", "Volatility", "Forensics", "Memory analysis"),
    ("yara", "YARA", "Defensive", "File rule matching"),
    ("clamscan", "ClamAV", "Defensive", "Malware scanning"),
    ("lynis", "Lynis", "Defensive", "System hardening audit"),
    ("oscap", "OpenSCAP", "Defensive", "Security compliance"),
]
CATALOG += [
    (
        "msfconsole",
        "Metasploit Framework",
        "Lab",
        "Read-only framework diagnostics and reference inventory",
    ),
    ("msfvenom", "MSFvenom", "Lab", "Native format summary only"),
]
CATALOG += [(x.id, x.id, x.group, x.description) for x in EXTRA_SPECS]
CATALOG += [(x.id, x.id, "Host audit", x.description) for x in HOST_SPECS]
SEARCH_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"
PACKAGE_NAMES = {
    "theHarvester": "theharvester",
    "capinfos": "wireshark-common",
    "dig": "bind9-dnsutils",
    "exiftool": "libimage-exiftool-perl",
    "strings": "binutils",
    "readelf": "binutils",
    "objdump": "binutils",
    "nm": "binutils",
    "sha256sum": "coreutils",
    "sha512sum": "coreutils",
    "sha384sum": "coreutils",
    "b2sum": "coreutils",
    "size": "binutils",
    "clamscan": "clamav",
    "yara": "python3-yara",
    "oscap": "openscap-scanner",
    "openssl": "openssl",
    "msfconsole": "metasploit-framework",
    "msfvenom": "metasploit-framework",
}


PACKAGE_NAMES.update({x.id: x.package for x in (*EXTRA_SPECS, *HOST_SPECS)})


def inventory():
    tools = []
    try:
        packages = subprocess.run(
            [
                "/usr/bin/dpkg-query",
                "-W",
                "-f=${Package}\t${Version}\t${db:Status-Status}\n",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        versions = {
            parts[0]: parts[1]
            for line in packages.stdout.splitlines()
            if len(parts := line.split("\t")) == 3 and parts[2] == "installed"
        }
    except (OSError, subprocess.SubprocessError):
        versions = {}

    for binary, name, category, description in CATALOG:
        path = shutil.which(
            binary,
            path="/usr/bin:/bin:/usr/sbin:/sbin"
            if binary in {x.id for x in (*EXTRA_SPECS, *HOST_SPECS)}
            else SEARCH_PATH,
        )
        if binary == "yara":
            spec = importlib.util.find_spec("yara")
            path = spec.origin if spec else None
        tools.append(
            {
                "id": binary,
                "name": name,
                "category": category,
                "description": description,
                "mode": REGISTRY[binary].mode if binary in REGISTRY else None,
                "installed": bool(path),
                "path": path,
                "version": versions.get(PACKAGE_NAMES.get(binary, binary)),
                "limited": binary in {"msfconsole", "msfvenom"} and bool(path),
                "integrated": binary not in {"msfconsole", "msfvenom"}
                and binary in REGISTRY
                and bool(path)
                and (binary != "clamscan" or clamav_database_ready()),
            }
        )
    return tools


class ScanRequest(BaseModel):
    model_config = {"extra": "forbid"}
    target: str = Field(default="127.0.0.1", max_length=45)
    profile: Literal["discovery", "quick", "custom", "services"] = "quick"
    ports: str = Field(default="22,80,443,2222,5432,8000,8080,8443", max_length=300)
    authorized: bool = False


def allowed_targets():
    allowed = {ipaddress.ip_address("127.0.0.1")}
    for raw in os.getenv("KSW_LAB_TARGETS", "").split(","):
        if raw.strip():
            addr = ipaddress.ip_address(raw.strip())
            if addr.version != 4 or not (
                addr.is_loopback
                or any(
                    addr in ipaddress.ip_network(n)
                    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
                )
            ):
                raise ValueError(
                    "Only explicit private IPv4 lab addresses are supported"
                )
            allowed.add(addr)
    return allowed


def normalize_ports(value):
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*", value):
        raise ValueError("Use comma-separated ports or ranges, e.g. 22,80,8000-8010")
    ports = set()
    for part in value.split(","):
        ends = part.split("-")
        low, high = int(ends[0]), int(ends[-1])
        if not 1 <= low <= high <= 65535 or high - low >= 256:
            raise ValueError("Invalid port or range (maximum 256 ports)")
        ports.update(range(low, high + 1))
        if len(ports) > 256:
            raise ValueError("Maximum 256 ports per job")
    return ",".join(map(str, sorted(ports)))


def command(req: ScanRequest, allowed=None):
    if not req.authorized:
        raise ValueError("Confirm authorization for this lab target")
    try:
        addr = ipaddress.ip_address(req.target.strip())
    except ValueError:
        raise ValueError("Provide a single IPv4 address") from None
    if addr not in (allowed_targets() if allowed is None else allowed):
        raise ValueError("Target is not on the configured lab allowlist")
    binary = shutil.which("nmap", path=SEARCH_PATH)
    if not binary:
        raise ValueError("Nmap is not installed")
    base = [
        binary,
        "--unprivileged",
        "-n",
        "-T3",
        "--max-retries",
        "1",
        "--host-timeout",
        "20s",
        "-oX",
        "-",
    ]
    if req.profile == "discovery":
        base += ["-sn"]
    else:
        ports = (
            normalize_ports(req.ports)
            if req.profile in ("custom", "services")
            else "22,80,443,2222,5432,8000,8080,8443"
        )
        base += ["-sT", "-Pn", "-p", ports]
        if req.profile == "services":
            base += ["-sV", "--version-light"]
    return base + [str(addr)]


def parse_nmap(xml):
    root = ElementTree.fromstring(xml)
    hosts = []
    for h in root.findall("host"):
        addr = h.find("address")
        status = h.find("status")
        ports = []
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            ports.append(
                {
                    "port": int(p.attrib["portid"]),
                    "protocol": p.attrib.get("protocol", ""),
                    "state": state.attrib.get("state", "") if state is not None else "",
                    "service": svc.attrib.get("name", "") if svc is not None else "",
                    "method": svc.attrib.get("method", "") if svc is not None else "",
                    "confidence": svc.attrib.get("conf", "") if svc is not None else "",
                    "product": svc.attrib.get("product", "") if svc is not None else "",
                    "version": svc.attrib.get("version", "") if svc is not None else "",
                }
            )
        hosts.append(
            {
                "address": addr.attrib.get("addr", "") if addr is not None else "",
                "status": status.attrib.get("state", "") if status is not None else "",
                "ports": ports,
                "other_ports": [
                    {
                        "state": p.attrib.get("state", ""),
                        "count": int(p.attrib.get("count", "0")),
                    }
                    for p in h.findall("ports/extraports")
                ],
            }
        )
    return {"hosts": hosts}
