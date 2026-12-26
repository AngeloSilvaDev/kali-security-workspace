"""Persistent one-time assessments; no shell input or unattended recurrence."""

import threading
import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field

from .plugins import ScanRequest, command


class ScheduleRequest(BaseModel):
    model_config = {"extra": "forbid"}
    scan: ScanRequest
    run_at: datetime
    name: str = Field(min_length=1, max_length=100)


class Schedules:
    def __init__(self, store, assets):
        self.store, self.assets = store, assets
        self.lock = threading.Lock()
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS schedules (id TEXT PRIMARY KEY,name TEXT NOT NULL,run_at TEXT NOT NULL,scan TEXT NOT NULL,status TEXT NOT NULL,job_id TEXT,error TEXT)"
            )
            c.execute(
                "UPDATE schedules SET status='interrupted',error='Workspace restarted during dispatch; not replayed' WHERE status='dispatching'"
            )

    def list(self):
        with self.store.connect() as c:
            rows = [
                dict(r)
                for r in c.execute(
                    "SELECT schedules.*, jobs.status AS job_status FROM schedules LEFT JOIN jobs ON schedules.job_id=jobs.id ORDER BY schedules.run_at DESC LIMIT 100"
                )
            ]
        for row in rows:
            row["scan"] = ScanRequest.model_validate_json(row["scan"]).model_dump()
        return rows

    def create(self, req):
        if req.run_at.tzinfo is None:
            raise ValueError("Specify a timezone-aware date")
        now = datetime.now(UTC)
        when = req.run_at.astimezone(UTC)
        if not now < when <= now + timedelta(days=30):
            raise ValueError("Choose a future time within 30 days")
        if not req.name.strip():
            raise ValueError("Enter an assessment name")
        command(req.scan, self.assets.targets())
        with self.lock, self.store.connect() as c:
            if (
                c.execute(
                    "SELECT count(*) FROM schedules WHERE status='pending'"
                ).fetchone()[0]
                >= 10
            ):
                raise ValueError("Maximum 10 pending assessments")
            id = uuid.uuid4().hex
            c.execute(
                "INSERT INTO schedules VALUES (?,?,?,?, 'pending',NULL,NULL)",
                (id, req.name.strip(), when.isoformat(), req.scan.model_dump_json()),
            )
            c.execute(
                "DELETE FROM schedules WHERE status NOT IN ('pending','dispatching') AND id NOT IN (SELECT id FROM schedules ORDER BY run_at DESC LIMIT 100)"
            )
        return id

    def cancel(self, id):
        with self.lock, self.store.connect() as c:
            return (
                c.execute(
                    "UPDATE schedules SET status='cancelled' WHERE id=? AND status='pending'",
                    (id,),
                ).rowcount
                == 1
            )

    def tick(self, now=None):
        now = now or datetime.now(UTC)
        with self.lock:
            with self.store.connect() as c:
                rows = c.execute(
                    "SELECT * FROM schedules WHERE status='pending' AND run_at<=? ORDER BY run_at LIMIT 1",
                    (now.isoformat(),),
                ).fetchall()
                if not rows:
                    return
                row = dict(rows[0])
                if (
                    c.execute(
                        "UPDATE schedules SET status='dispatching' WHERE id=? AND status='pending'",
                        (row["id"],),
                    ).rowcount
                    != 1
                ):
                    return
            status, job_id, error = "submitted", None, None
            try:
                if now - datetime.fromisoformat(row["run_at"]) > timedelta(minutes=5):
                    status, error = "expired", "Missed scheduled time; not replayed"
                else:
                    scan = ScanRequest.model_validate_json(row["scan"])
                    argv = command(scan, self.assets.targets())
                    job_id = self.store.create(scan, argv)
            except (ValueError, RuntimeError) as exc:
                status, error = "failed", str(exc)[:300]
            with self.store.connect() as c:
                c.execute(
                    "UPDATE schedules SET status=?,job_id=?,error=? WHERE id=?",
                    (status, job_id, error, row["id"]),
                )
