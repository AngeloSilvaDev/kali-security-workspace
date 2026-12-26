"""Bounded HTTP fingerprinting and TLS configuration checks for lab hosts."""

import ipaddress
import json
import re
import shutil
import subprocess
from typing import Literal

from pydantic import BaseModel, Field

from .plugins import SEARCH_PATH, allowed_targets


class WebRequest(BaseModel):
    model_config = {"extra": "forbid"}
    tool: Literal["whatweb", "sslscan"]
    target: str = Field(default="127.0.0.1", max_length=45)
    port: int = Field(default=8080, ge=1, le=65535)
    authorized: bool = False


def whatweb_cookie_args(binary):
    """Cookie handling was added in WhatWeb 0.6.3; older releases lack the flag."""
    try:
        # The system package metadata avoids slow Ruby/plugin startup on loaded CI hosts.
        version = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${Version}", "whatweb"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout.strip()
        match = re.match(r"^(?:[0-9]+:)?(\d+)\.(\d+)\.(\d+)", version)
    except (OSError, subprocess.SubprocessError):
        match = None
    if not match:
        try:
            version = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Could not verify the installed WhatWeb version") from exc
        match = re.search(r"WhatWeb version (\d+)\.(\d+)\.(\d+)", version)
    if not match:
        raise ValueError("Unsupported WhatWeb version output")
    release = tuple(int(x) for x in match.groups())
    if release >= (0, 6, 3):
        return ["--no-cookies"]
    if release == (0, 5, 5):
        # This older tested release only sends explicitly configured cookies;
        # none are supplied and redirects remain disabled.
        return []
    raise ValueError("Unsupported WhatWeb version; use 0.5.5 or 0.6.3+")


def web_command(req, allowed=None):
    if not req.authorized:
        raise ValueError("Confirm authorization for this lab service")
    try:
        addr = ipaddress.ip_address(req.target.strip())
    except ValueError:
        raise ValueError("Provide a single IPv4 address") from None
    if addr not in (allowed_targets() if allowed is None else allowed):
        raise ValueError("Target is not on the configured lab allowlist")
    binary = shutil.which(req.tool, path=SEARCH_PATH)
    if not binary:
        raise ValueError("Tool is not installed")
    if req.tool == "whatweb":
        return [
            binary,
            "--aggression=1",
            "--follow-redirect=never",
            *whatweb_cookie_args(binary),
            "--color=never",
            "--quiet",
            "--log-json=/dev/stdout",
            "--plugins=Title,HTTPServer,HTML5,Apache,nginx,WordPress",
            "--open-timeout=3",
            "--read-timeout=3",
            f"http://{addr}:{req.port}/",
        ]
    return [
        binary,
        "--ipv4",
        "--no-colour",
        "--no-heartbleed",
        "--no-ciphersuites",
        "--no-groups",
        "--no-compression",
        "--no-fallback",
        "--no-renegotiation",
        "--timeout=2",
        "--connect-timeout=3",
        f"{addr}:{req.port}",
    ]


def parse_web_output(tool, raw):
    text = raw.decode("utf-8", errors="replace")
    if tool == "whatweb":
        data = json.loads(text)
        if not isinstance(data, list) or not data or not data[0].get("http_status"):
            raise ValueError("No HTTP response recorded")
        row = data[0]
        fields = {"HTTP status": row["http_status"]}
        for name, info in row.get("plugins", {}).items():
            if not isinstance(info, dict):
                continue
            values = info.get("string", []) + info.get("version", [])
            fields[name] = ", ".join(map(str, values))[:500] or "Detected"
        return {"kind": "web", "tool": tool, "fields": fields}
    protocols = dict(
        re.findall(r"(?im)^\s*(SSLv[23]|TLSv1\.[0-3])\s+(enabled|disabled)\s*$", text)
    )
    if not protocols:
        raise ValueError("No TLS protocol results returned")
    return {"kind": "web", "tool": tool, "fields": protocols}
