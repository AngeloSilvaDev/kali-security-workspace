"""Bounded HTTP fingerprinting and TLS configuration checks for lab hosts."""

import ipaddress
import json
import re
import shutil
from typing import Literal

from pydantic import BaseModel, Field

from .plugins import SEARCH_PATH, allowed_targets


class WebRequest(BaseModel):
    model_config = {"extra": "forbid"}
    tool: Literal["whatweb", "sslscan"]
    target: str = Field(default="127.0.0.1", max_length=45)
    port: int = Field(default=8080, ge=1, le=65535)
    authorized: bool = False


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
            "--no-cookies",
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
