"""Bounded case management, imported evidence, incident timeline and local notifications."""

import hashlib
import ipaddress
import json
import re
import threading
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Literal

from defusedxml import ElementTree
from pydantic import BaseModel, Field

from .plugins import parse_nmap


def now():
    return datetime.now(UTC).isoformat()


class CaseUpdate(BaseModel):
    model_config = {"extra": "forbid"}
    status: Literal["open", "in_progress", "resolved", "closed"]
    priority: Literal["low", "medium", "high"]


class TimelineNote(BaseModel):
    model_config = {"extra": "forbid"}
    text: str = Field(min_length=1, max_length=1000)


def auth_summary(raw):
    counts = Counter()
    examples = []
    lines = raw.decode("utf-8", errors="replace").splitlines()
    for line in lines[:10000]:
        low = line.lower()
        kind = None
        if "sshd" in low and (
            "failed password" in low
            or "authentication failure" in low
            or "invalid user" in low
        ):
            kind = "ssh_auth_failure"
        elif "sshd" in low and (
            "accepted password" in low or "accepted publickey" in low
        ):
            kind = "ssh_auth_success"
        elif "sudo" in low and (
            "authentication failure" in low or "incorrect password" in low
        ):
            kind = "sudo_auth_failure"
        if not kind:
            continue
        counts[kind] += 1
        if len(examples) < 100:
            timestamp = re.match(
                r"^(\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
                line,
            )
            addr = re.search(r"\bfrom\s+([0-9a-fA-F:.]+)", line)
            source = None
            if addr:
                try:
                    source = str(ipaddress.ip_address(addr.group(1)))
                except ValueError:
                    pass
            examples.append(
                {
                    "type": kind,
                    "source_timestamp": timestamp.group(1)[:48] if timestamp else None,
                    "source_address": source,
                }
            )
    return {
        "counts": dict(counts),
        "lines_processed": min(len(lines), 10000),
        "truncated": len(lines) > 10000 or sum(counts.values()) > len(examples),
        "events": examples,
        "note": "Pattern-based observations, not proof of compromise. Syslog dates without a year are retained as reported.",
    }


def nmap_summary(raw):
    root = ElementTree.fromstring(raw)
    if root.tag != "nmaprun":
        raise ValueError("Expected Nmap XML")
    parsed = parse_nmap(raw)
    hosts = []
    for h in parsed["hosts"][:100]:
        try:
            address = str(ipaddress.ip_address(h["address"]))
        except ValueError:
            continue
        ports = [
            {
                "port": p["port"],
                "protocol": p["protocol"][:8],
                "state": p["state"][:30],
                "service": p["service"][:80],
            }
            for p in h["ports"][:256]
            if 1 <= p["port"] <= 65535
        ]
        hosts.append({"address": address, "status": h["status"][:20], "ports": ports})
    return {
        "hosts": hosts,
        "host_count": len(hosts),
        "open_count": sum(p["state"] == "open" for h in hosts for p in h["ports"]),
        "truncated": len(parsed["hosts"]) > 100
        or any(len(h["ports"]) > 256 for h in parsed["hosts"]),
        "note": "External, unverified evidence. Not a workspace scan or authorization to assess these addresses.",
    }


class SOC:
    def __init__(self, store, investigations):
        self.store, self.investigations = store, investigations
        self.lock = threading.Lock()
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS case_metadata (case_id TEXT PRIMARY KEY,status TEXT NOT NULL,priority TEXT NOT NULL)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS incident_notes (id TEXT PRIMARY KEY,case_id TEXT NOT NULL,created TEXT NOT NULL,text TEXT NOT NULL)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS external_evidence (id TEXT PRIMARY KEY,case_id TEXT NOT NULL,created TEXT NOT NULL,kind TEXT NOT NULL,digest TEXT NOT NULL,summary TEXT NOT NULL,UNIQUE(case_id,kind,digest))"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY,created TEXT NOT NULL,kind TEXT NOT NULL,message TEXT NOT NULL,read INTEGER NOT NULL DEFAULT 0)"
            )

    def require_case(self, c, id):
        if not c.execute("SELECT 1 FROM cases WHERE id=?", (id,)).fetchone():
            raise ValueError("Case not found")

    def notify(self, key, kind, message, c=None):
        if c is None:
            with self.store.connect() as conn:
                self.notify(key, kind, message, conn)
            return
        c.execute(
            "INSERT OR IGNORE INTO notifications(id,created,kind,message) VALUES (?,?,?,?)",
            (key, now(), kind, message[:300]),
        )
        c.execute(
            "DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY created DESC LIMIT 500)"
        )

    def check_jobs(self):
        since = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        with self.store.connect() as c:
            rows = c.execute(
                "SELECT id,profile,status,result FROM jobs WHERE created>=? AND (status='failed' OR (status='completed' AND profile IN ('clamscan','malware','sslscan')))",
                (since,),
            ).fetchall()
            for r in rows:
                fields = json.loads(r["result"] or "{}").get("fields", {})
                if r["status"] == "failed":
                    self.notify(
                        "job-" + r["id"],
                        "job_failed",
                        "Job " + r["profile"] + " failed · " + r["id"][:8],
                        c,
                    )
                elif (
                    r["profile"] in {"clamscan", "malware"}
                    and fields.get("Detection count", 0) > 0
                ):
                    self.notify(
                        "job-" + r["id"],
                        "signature_review",
                        "ClamAV reported a signature match. Review job " + r["id"][:8],
                        c,
                    )
                elif r["profile"] == "sslscan" and any(
                    fields.get(p) == "enabled"
                    for p in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
                ):
                    self.notify(
                        "job-" + r["id"],
                        "tls_review",
                        "Legacy TLS protocol reported enabled. Review job "
                        + r["id"][:8],
                        c,
                    )

    def notifications(self):
        with self.store.connect() as c:
            return [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM notifications ORDER BY created DESC LIMIT 100"
                )
            ]

    def acknowledge(self, id):
        with self.store.connect() as c:
            return (
                c.execute("UPDATE notifications SET read=1 WHERE id=?", (id,)).rowcount
                == 1
            )

    def summary(self):
        with self.store.connect() as c:
            return {
                "open_cases": c.execute(
                    "SELECT count(*) FROM cases LEFT JOIN case_metadata ON cases.id=case_metadata.case_id WHERE COALESCE(case_metadata.status,'open') IN ('open','in_progress')"
                ).fetchone()[0],
                "unread_notifications": c.execute(
                    "SELECT count(*) FROM notifications WHERE read=0"
                ).fetchone()[0],
                "monitored_files": c.execute(
                    "SELECT count(*) FROM integrity_files WHERE enabled=1"
                ).fetchone()[0],
                "integrity_alerts": c.execute(
                    "SELECT count(*) FROM integrity_files WHERE enabled=1 AND status!='unchanged'"
                ).fetchone()[0],
            }

    def cases(self):
        rows = self.investigations.cases()
        with self.store.connect() as c:
            meta = {
                r["case_id"]: dict(r) for r in c.execute("SELECT * FROM case_metadata")
            }
            counts = dict(
                c.execute(
                    "SELECT case_id,count(*) FROM external_evidence GROUP BY case_id"
                ).fetchall()
            )
        return [
            {
                **r,
                "status": meta.get(r["id"], {}).get("status", "open"),
                "priority": meta.get(r["id"], {}).get("priority", "medium"),
                "import_count": counts.get(r["id"], 0),
            }
            for r in rows
        ]

    def update_case(self, id, req):
        with self.lock, self.store.connect() as c:
            self.require_case(c, id)
            prev = c.execute(
                "SELECT status,priority FROM case_metadata WHERE case_id=?", (id,)
            ).fetchone()
            if (tuple(prev) if prev else ("open", "medium")) == (
                req.status,
                req.priority,
            ):
                return
            c.execute(
                "INSERT INTO case_metadata VALUES (?,?,?) ON CONFLICT(case_id) DO UPDATE SET status=excluded.status,priority=excluded.priority",
                (id, req.status, req.priority),
            )
            self._note(
                c, id, "Case status: " + req.status + "; priority: " + req.priority
            )

    def _note(self, c, id, text):
        if (
            c.execute(
                "SELECT count(*) FROM incident_notes WHERE case_id=?", (id,)
            ).fetchone()[0]
            >= 200
        ):
            raise ValueError("Timeline note limit reached")
        c.execute(
            "INSERT INTO incident_notes VALUES (?,?,?,?)",
            (uuid.uuid4().hex, id, now(), text),
        )

    def add_note(self, id, text):
        if not text.strip():
            raise ValueError("Enter a note")
        with self.lock, self.store.connect() as c:
            self.require_case(c, id)
            self._note(c, id, text.strip())

    def import_evidence(self, id, kind, raw):
        digest = hashlib.sha256(raw).hexdigest()
        summary = auth_summary(raw) if kind == "auth_log" else nmap_summary(raw)
        with self.lock, self.store.connect() as c:
            self.require_case(c, id)
            old = c.execute(
                "SELECT id FROM external_evidence WHERE case_id=? AND kind=? AND digest=?",
                (id, kind, digest),
            ).fetchone()
            if old:
                return old[0]
            if (
                c.execute(
                    "SELECT count(*) FROM external_evidence WHERE case_id=?", (id,)
                ).fetchone()[0]
                >= 30
            ):
                raise ValueError("Evidence import limit reached")
            payload = json.dumps(summary)
            size = len(payload.encode())
            used = c.execute(
                "SELECT coalesce(sum(length(CAST(summary AS BLOB))),0) FROM external_evidence WHERE case_id=?",
                (id,),
            ).fetchone()[0]
            total = c.execute(
                "SELECT coalesce(sum(length(CAST(summary AS BLOB))),0) FROM external_evidence"
            ).fetchone()[0]
            if used + size > 8 * 1024 * 1024 or total + size > 256 * 1024 * 1024:
                raise ValueError("Imported evidence storage limit reached")
            eid = uuid.uuid4().hex
            c.execute(
                "INSERT INTO external_evidence VALUES (?,?,?,?,?,?)",
                (eid, id, now(), kind, digest, payload),
            )
            if kind == "auth_log" and summary["counts"].get("ssh_auth_failure", 0) >= 5:
                self.notify(
                    "import-" + eid,
                    "log_review",
                    "Imported log contains repeated SSH authentication failure observations. Review case "
                    + id[:8]
                    + ".",
                    c,
                )
            return eid

    def details(self, id, summary=False):
        case = self.investigations.case(id, summary)
        if case is None:
            raise ValueError("Case not found")
        with self.store.connect() as c:
            meta = c.execute(
                "SELECT status,priority FROM case_metadata WHERE case_id=?", (id,)
            ).fetchone()
            imports = [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM external_evidence WHERE case_id=? ORDER BY created DESC",
                    (id,),
                )
            ]
            notes = [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM incident_notes WHERE case_id=?", (id,)
                )
            ]
        for x in imports:
            x["summary"] = json.loads(x["summary"])
        timeline = [
            {"created": case["created"], "kind": "case", "text": "Case created"}
        ]
        timeline.extend(
            {"created": n["created"], "kind": "note", "text": n["text"]} for n in notes
        )
        timeline.extend(
            {
                "created": j["created"],
                "kind": "job",
                "text": j["profile"] + " evidence · " + j["id"][:8],
            }
            for j in case["evidence"]
        )
        timeline.extend(
            {
                "created": w["created"],
                "kind": "workflow",
                "text": w["template"] + " · " + w["status"],
            }
            for w in case["workflows"]
        )
        timeline.extend(
            {
                "created": x["created"],
                "kind": "import",
                "text": x["kind"] + " imported · " + x["id"][:8],
            }
            for x in imports
        )
        for x in imports:
            if x["kind"] != "auth_log":
                continue
            for event in x["summary"].get("events", [])[:25]:
                timestamp = event.get("source_timestamp")
                created = x["created"]
                if timestamp:
                    try:
                        parsed = datetime.fromisoformat(timestamp)
                        if parsed.tzinfo is not None:
                            created = parsed.astimezone(UTC).isoformat()
                    except (ValueError, OverflowError):
                        pass
                message = event["type"] + " · imported log"
                if timestamp:
                    message += " · source time " + timestamp
                if event.get("source_address"):
                    message += " · " + event["source_address"]
                timeline.append(
                    {"created": created, "kind": "log_observation", "text": message}
                )
        return {
            **case,
            "status": meta["status"] if meta else "open",
            "priority": meta["priority"] if meta else "medium",
            "imports": imports,
            "timeline": sorted(timeline, key=lambda x: x["created"], reverse=True)[
                :500
            ],
        }

    def ai_context(self, id):
        d = self.details(id, summary=True)
        with self.store.connect() as c:
            selected = [
                json.loads(r[0])
                for r in c.execute(
                    "SELECT snapshot FROM case_evidence WHERE case_id=? ORDER BY rowid DESC LIMIT 8",
                    (id,),
                )
            ]
        imports = []
        for x in d["imports"][:10]:
            s = x["summary"]
            imports.append(
                {
                    "kind": x["kind"],
                    "counts": s.get("counts", {}),
                    "host_count": s.get("host_count", 0),
                    "open_count": s.get("open_count", 0),
                    "unverified": True,
                }
            )
        return {
            "status": d["status"],
            "priority": d["priority"],
            "external_summaries": imports,
            "timeline_event_count": len(d["timeline"]),
        }, selected
