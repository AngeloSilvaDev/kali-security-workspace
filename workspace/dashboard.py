"""Historical overview, scan comparison and non-executing guided configuration."""

import re
import unicodedata
from collections import Counter

from pydantic import BaseModel, Field

from .plugins import ScanRequest, command, normalize_ports
from .reports import discoveries, findings


class CompareRequest(BaseModel):
    model_config = {"extra": "forbid"}
    before: str = Field(min_length=1, max_length=64)
    after: str = Field(min_length=1, max_length=64)


class GuideRequest(BaseModel):
    model_config = {"extra": "forbid"}
    target: str = Field(max_length=45)
    goal: str = Field(min_length=1, max_length=1000)


def dashboard(jobs, assets, schedules):
    d = discoveries(jobs)
    f = findings(jobs)
    dates = Counter(j["created"][:10] for j in jobs)
    return {
        "assets": {
            "registered": len(assets),
            "enabled": sum(a["enabled"] for a in assets),
        },
        "jobs": dict(Counter(j["status"] for j in jobs)),
        "hosts": d["host_count"],
        "services": d["service_count"],
        "priorities": f["counts"],
        "sources": d["sources"],
        "activity": [
            {"date": day, "count": count} for day, count in sorted(dates.items())[-14:]
        ],
        "recent": [
            {k: j[k] for k in ("id", "target", "profile", "status", "created")}
            for j in jobs[:8]
        ],
        "scheduled": sum(s["status"] == "pending" for s in schedules),
        "note": "Historical retained records only. Observed services and review priorities are not verified vulnerabilities.",
    }


def compare(before, after):
    if not before or not after or before["id"] == after["id"]:
        raise ValueError("Select two different completed scans")
    for j in (before, after):
        if j["status"] != "completed" or "hosts" not in (j.get("result") or {}):
            raise ValueError("Only completed network scans can be compared")
    if (
        before["target"] != after["target"]
        or before["profile"] != after["profile"]
        or before["command"] != after["command"]
    ):
        raise ValueError(
            "Choose scans with the same target, profile and scan parameters"
        )
    if before["created"] >= after["created"]:
        raise ValueError("The baseline must be older than the comparison scan")

    def observed(j):
        return {
            (h["address"], p["protocol"], p["port"]): p
            for h in j["result"]["hosts"]
            for p in h["ports"]
            if p["state"] == "open"
        }

    a, b = observed(before), observed(after)
    ha = {h["address"]: h.get("status", "unknown") for h in before["result"]["hosts"]}
    hb = {h["address"]: h.get("status", "unknown") for h in after["result"]["hosts"]}

    def row(key, p):
        return {
            "address": key[0],
            "protocol": key[1],
            "port": key[2],
            "service": p.get("service", ""),
            "product": p.get("product", ""),
            "version": p.get("version", ""),
        }

    return {
        "target": before["target"],
        "before": before["created"],
        "after": after["created"],
        "host_changes": [
            {
                "address": k,
                "before": ha.get(k, "not reported"),
                "after": hb.get(k, "not reported"),
            }
            for k in sorted(ha.keys() | hb.keys())
            if ha.get(k) != hb.get(k)
        ],
        "new": [row(k, b[k]) for k in sorted(b.keys() - a.keys())],
        "not_observed": [row(k, a[k]) for k in sorted(a.keys() - b.keys())],
        "changed": [
            {"before": row(k, a[k]), "after": row(k, b[k])}
            for k in sorted(a.keys() & b.keys())
            if row(k, a[k]) != row(k, b[k])
        ],
        "unchanged": sum(row(k, a[k]) == row(k, b[k]) for k in a.keys() & b.keys()),
        "note": "Not observed does not mean closed or remediated; differences can reflect sampling, timeouts, or service detection.",
    }


def guide(req, allowed):
    goal = "".join(
        c
        for c in unicodedata.normalize("NFKD", req.goal.lower())
        if not unicodedata.combining(c)
    )
    match = re.search(
        r"\b(?:ports?|portas?|puertos?)\s*[:=]?\s*([0-9]+(?:\s*[-,]\s*[0-9]+)*)", goal
    )
    ports = (
        normalize_ports(re.sub(r"\s+", "", match.group(1)))
        if match
        else ScanRequest().ports
    )
    if any(
        w in goal
        for w in ("version", "versao", "versoes", "service", "servico", "servicios")
    ):
        profile, reason = (
            "services",
            "Identify selected TCP services with light version probes.",
        )
    elif match:
        profile, reason = "custom", "Use only the explicitly listed TCP ports."
    elif any(
        w in goal
        for w in (
            "reachable",
            "reachability",
            "discovery",
            "descob",
            "alcance",
            "ativo",
            "online",
        )
    ):
        profile, reason = "discovery", "Check host reachability without a port scan."
    else:
        profile, reason = "quick", "Use the standard bounded TCP inventory profile."
    draft = ScanRequest(
        target=req.target, profile=profile, ports=ports, authorized=True
    )
    command(draft, allowed)
    return {
        "draft": draft.model_copy(update={"authorized": False}).model_dump(),
        "reason": reason,
        "note": "Rule-based configuration assistant; no model call or scan is performed. Review the draft before authorizing.",
    }
