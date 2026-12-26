"""Built-in plugin manifests: explicit, trusted adapters only."""

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from .extra_tools import SPECS as EXTRA_SPECS
from .host_tools import SPECS as HOST_SPECS


@dataclass(frozen=True)
class PluginSpec:
    id: str
    mode: Literal["network", "file", "web", "host", "lab"]
    profiles: tuple[str, ...]
    description: str


SPECS = (
    PluginSpec(
        "nmap",
        "network",
        ("discovery", "quick", "custom", "services"),
        "Host and TCP service inventory",
    ),
    PluginSpec("tcpdump", "file", ("tcpdump",), "Offline packet header preview"),
    PluginSpec(
        "openssl", "file", ("openssl",), "PEM certificate validity and fingerprint"
    ),
    PluginSpec("tshark", "file", ("tshark",), "Offline packet summary"),
    PluginSpec("capinfos", "file", ("capinfos",), "Capture metadata"),
    PluginSpec("yara", "file", ("yara",), "Bundled static file indicators"),
    PluginSpec("clamscan", "file", ("clamscan",), "Local malware signature scan"),
    PluginSpec("sha384sum", "file", ("sha384sum",), "SHA-384 file integrity hash"),
    PluginSpec("sha512sum", "file", ("sha512sum",), "SHA-512 file integrity hash"),
    PluginSpec("b2sum", "file", ("b2sum",), "BLAKE2b file integrity hash"),
    PluginSpec("size", "file", ("size",), "ELF section size summary"),
    PluginSpec("sha256sum", "file", ("sha256sum",), "File integrity hash"),
    PluginSpec("file", "file", ("file",), "MIME type identification"),
    PluginSpec("exiftool", "file", ("exiftool",), "Selected file metadata"),
    PluginSpec("binwalk", "file", ("binwalk",), "Binary signature identification"),
    PluginSpec("objdump", "file", ("objdump",), "Object file header inspection"),
    PluginSpec("nm", "file", ("nm",), "Defined symbol inventory"),
    PluginSpec("readelf", "file", ("readelf",), "ELF binary header inspection"),
    PluginSpec("strings", "file", ("strings",), "Limited printable text preview"),
    PluginSpec("whatweb", "web", ("whatweb",), "Basic HTTP identification"),
    PluginSpec("sslscan", "web", ("sslscan",), "TLS protocol review"),
)
SPECS += tuple(PluginSpec(x.id, "file", (x.id,), x.description) for x in EXTRA_SPECS)
SPECS += tuple(PluginSpec(x.id, "host", (x.id,), x.description) for x in HOST_SPECS)
SPECS += (
    PluginSpec(
        "msfconsole",
        "lab",
        ("msfconsole",),
        "Framework version and offline reference inventory",
    ),
    PluginSpec(
        "msfvenom", "lab", ("msfvenom",), "Native format counts, no payload generation"
    ),
)
REGISTRY = {spec.id: spec for spec in SPECS}
FILE_TOOLS = frozenset(spec.id for spec in SPECS if spec.mode == "file")
WEB_TOOLS = frozenset(spec.id for spec in SPECS if spec.mode == "web")


def manifests():
    return [asdict(spec) for spec in SPECS]


# Standard Kali signature directory; scanner never retrieves or edits definitions.
CLAMAV_DB = Path("/var/lib/clamav")


def clamav_database_ready():
    # Both standard main and daily databases are required for this adapter.
    try:
        return all(
            any(
                (path := CLAMAV_DB / f"{name}.{ext}").is_file()
                and path.stat().st_size > 0
                for ext in ("cvd", "cld")
            )
            for name in ("main", "daily")
        )
    except OSError:
        return False
