"""Structured exports and conservative correlation of prior lab results."""

import csv
import io
import json


def safe_cell(value):
    text = str(value or "")
    return (
        "'" + text
        if text.lstrip().startswith(("=", "+", "-", "@"))
        or text.startswith(("\t", "\r", "\n"))
        else text
    )


def export_csv(jobs):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "created", "target", "profile", "status", "result", "error"])
    for job in jobs:
        writer.writerow(
            [
                safe_cell(job.get(k))
                for k in ("id", "created", "target", "profile", "status")
            ]
            + [
                safe_cell(json.dumps(job.get("result"), ensure_ascii=False)),
                safe_cell(job.get("error")),
            ]
        )
    return buffer.getvalue()


def correlate(jobs):
    hosts = {}

    def host(address):
        return hosts.setdefault(
            address, {"address": address, "ports": {}, "capture_sightings": []}
        )

    def port(address, number):
        return host(address)["ports"].setdefault(
            number, {"port": number, "observations": []}
        )

    for job in jobs:
        if job.get("status") != "completed" or not job.get("result"):
            continue
        result = job["result"]
        for item in result.get("hosts", []):
            address = item.get("address")
            if not address:
                continue
            host(address)
            for p in item.get("ports", []):
                if p.get("state") != "open":
                    continue
                port(address, p["port"])["observations"].append(
                    {
                        "source": "nmap",
                        "job_id": job["id"],
                        "created": job["created"],
                        "service": p.get("service", ""),
                        "method": p.get("method", ""),
                        "version": p.get("version", ""),
                    }
                )
        if result.get("kind") == "web":
            address, sep, number = job["target"].rpartition(":")
            if sep and number.isdecimal():
                port(address, int(number))["observations"].append(
                    {
                        "source": job["profile"],
                        "job_id": job["id"],
                        "created": job["created"],
                        "fields": result.get("fields", {}),
                    }
                )
        if result.get("kind") == "pcap":
            for endpoint in result.get("endpoints", []):
                host(endpoint["name"])["capture_sightings"].append(
                    {
                        "job_id": job["id"],
                        "created": job["created"],
                        "occurrences": endpoint["count"],
                    }
                )
    for h in hosts.values():
        h["ports"] = sorted(h["ports"].values(), key=lambda p: p["port"])
    return {
        "hosts": sorted(hosts.values(), key=lambda h: h["address"]),
        "note": "Historical observations grouped by address and port, not current verification. Capture sightings do not establish ownership or reachability.",
    }


def discoveries(jobs):
    data = correlate(jobs)
    hosts = data["hosts"]
    sources = {}
    for job in jobs:
        if job["status"] == "completed":
            sources[job["profile"]] = sources.get(job["profile"], 0) + 1
    return {
        "host_count": len(hosts),
        "service_count": sum(len(h["ports"]) for h in hosts),
        "capture_host_count": sum(bool(h["capture_sightings"]) for h in hosts),
        "completed_jobs": sum(sources.values()),
        "sources": sources,
        "hosts": hosts[:30],
        "truncated": len(hosts) > 30,
        "note": data["note"]
        + " Diagram links hosts to observed service ports only; physical network topology is not inferred.",
    }


def findings(jobs):
    """Evidence-based review priorities, not confirmed vulnerabilities."""
    data = correlate(jobs)
    result = []
    for host in data["hosts"]:
        for port in host["ports"]:
            for o in port["observations"]:
                fields = o.get("fields", {})
                legacy = [
                    k
                    for k in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
                    if fields.get(k) == "enabled"
                ]
                if legacy:
                    result.append(
                        {
                            "priority": "high",
                            "title": "Legacy TLS protocol reported enabled",
                            "address": host["address"],
                            "port": port["port"],
                            "source": o["source"],
                            "job_id": o["job_id"],
                            "created": o["created"],
                            "detail": ", ".join(legacy),
                            "next_step": "Verify current TLS policy and disable legacy protocols where compatible.",
                        }
                    )
                elif o["source"] == "nmap":
                    result.append(
                        {
                            "priority": "info",
                            "title": "Open TCP service observed",
                            "address": host["address"],
                            "port": port["port"],
                            "source": o["source"],
                            "job_id": o["job_id"],
                            "created": o["created"],
                            "detail": o.get("service") or "Unknown service",
                            "next_step": "Confirm the service is expected and access is appropriately limited.",
                        }
                    )
                elif o["source"] == "whatweb":
                    result.append(
                        {
                            "priority": "info",
                            "title": "HTTP response observed",
                            "address": host["address"],
                            "port": port["port"],
                            "source": o["source"],
                            "job_id": o["job_id"],
                            "created": o["created"],
                            "detail": "HTTP status "
                            + str(fields.get("HTTP status", "unknown")),
                            "next_step": "Review the service configuration and access requirements.",
                        }
                    )
    result.sort(
        key=lambda x: (0 if x["priority"] == "high" else 1, x["address"], x["port"])
    )
    return {
        "items": result[:500],
        "total": len(result),
        "counts": {
            p: sum(x["priority"] == p for x in result) for p in ("high", "info")
        },
        "note": "Review priorities are based on historical tool output, not confirmed vulnerabilities or current reachability.",
    }
