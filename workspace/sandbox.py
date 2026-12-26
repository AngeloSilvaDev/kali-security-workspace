"""Fail-closed native-tool filesystem isolation, with offline network isolation."""

import shutil
import sys
from pathlib import Path

NETWORK_PROFILES = {"discovery", "quick", "custom", "services", "whatweb", "sslscan"}
ROOT = Path(__file__).resolve().parents[1]


def sandbox_command(argv, profile, input_path=None):
    bwrap = shutil.which("bwrap", path="/usr/bin:/bin")
    prlimit = shutil.which("prlimit", path="/usr/bin:/bin")
    if not bwrap or not prlimit:
        raise ValueError("Bubblewrap and prlimit required; tool execution is disabled")
    args = [
        prlimit,
        "--cpu=45" if profile == "malware" else "--cpu=30",
        "--fsize=2097152",
        "--as=2147483648",
        "--nofile=128",
        "--",
        bwrap,
        "--unshare-all",
        "--unshare-user",
        "--die-with-parent",
        "--disable-userns",
        "--cap-drop",
        "ALL",
    ]
    if profile in NETWORK_PROFILES:
        args += ["--share-net"]
    args += [
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/sbin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/etc",
        "--setenv",
        "HOME",
        "/tmp",
        "--chdir",
        "/tmp",
    ]
    for path in (
        "/etc/ld.so.cache",
        "/etc/alternatives",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/services",
        "/etc/protocols",
        "/etc/ssl/certs",
        "/etc/localtime",
    ):
        if Path(path).exists():
            args += ["--ro-bind", path, path]
    if profile in {"clamscan", "malware"} and Path("/var/lib/clamav").is_dir():
        args += ["--ro-bind", "/var/lib/clamav", "/var/lib/clamav"]
    if input_path is not None:
        path = str(Path(input_path).resolve(strict=True))
        args += ["--ro-bind", path, path]
    if profile == "malware":
        source = str(ROOT / "workspace")
        args += ["--ro-bind", source, source]
    if profile == "yara":
        worker = str(ROOT / "workspace/yara_worker.py")
        args += ["--ro-bind", worker, worker]
    if profile in {"yara", "malware"}:
        prefix = Path(sys.prefix)
        if prefix != Path(sys.base_prefix) and prefix.is_dir():
            args += ["--ro-bind", str(prefix), str(prefix)]
    return args + ["--", *argv]
