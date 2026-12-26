"""Local case evidence and predefined, explicitly authorized lab workflows."""

import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import partial
from typing import Literal

from pydantic import BaseModel, Field

from .jobs import ACTIVE
from .plugins import ScanRequest, command, parse_nmap
from .web_plugins import WebRequest, parse_web_output, web_command

METASPLOITABLE_PORTS = "21,22,23,25,53,80,111,139,445,3306,5432,8080"

TEMPLATES = {
    "metasploitable": {
        "name": "Metasploitable — defensive lab inventory",
        "description": "Reachability and common TCP service inventory of an explicitly authorized private lab VM. No exploit tests; observations are not vulnerability confirmation.",
        "steps": ["discovery", "services"],
    },
    "inventory": {
        "name": "Service inventory",
        "description": "Quick TCP inventory followed by light service identification on the same selected ports.",
        "steps": ["quick", "services"],
    },
    "http": {
        "name": "HTTP service review",
        "description": "Check one authorized TCP port, then fingerprint HTTP.",
        "steps": ["custom", "whatweb"],
    },
    "tls": {
        "name": "TLS service review",
        "description": "Check one authorized TCP port, then review protocol support.",
        "steps": ["custom", "sslscan"],
    },
}


class CaseRequest(BaseModel):
    model_config = {"extra": "forbid"}
    name: str = Field(min_length=1, max_length=120)
    notes: str = Field(default="", max_length=2000)


class AttachRequest(BaseModel):
    model_config = {"extra": "forbid"}
    job_id: str = Field(min_length=1, max_length=64)


class WorkflowRequest(BaseModel):
    model_config = {"extra": "forbid"}
    template: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9]+$")
    target: str = Field(default="127.0.0.1", max_length=45)
    port: int = Field(default=8080, ge=1, le=65535)
    authorized: bool = False


def now():
    return datetime.now(UTC).isoformat()


class TemplateRequest(BaseModel):
    model_config = {"extra": "forbid"}
    name: str = Field(min_length=1, max_length=100)
    steps: list[
        Literal["discovery", "quick", "custom", "services", "whatweb", "sslscan"]
    ] = Field(min_length=1, max_length=4)


def compile_steps(req, allowed=None, template=None):
    steps = []
    for profile in (template or TEMPLATES[req.template])["steps"]:
        if profile in ("discovery", "quick", "services", "custom"):
            ports = (
                "22,80,443,2222,5432,8000,8080,8443"
                if req.template == "inventory"
                else METASPLOITABLE_PORTS
                if req.template == "metasploitable"
                else str(req.port)
            )
            scan = ScanRequest(
                target=req.target,
                profile=profile,
                ports=ports,
                authorized=req.authorized,
            )
            steps.append((req.target, profile, command(scan, allowed), parse_nmap))
        else:
            web = WebRequest(
                target=req.target,
                port=req.port,
                tool=profile,
                authorized=req.authorized,
            )
            steps.append(
                (
                    f"{req.target}:{req.port}",
                    profile,
                    web_command(web, allowed),
                    partial(parse_web_output, profile),
                )
            )
    return steps


class Investigations:
    def __init__(self, store, target_provider=None):
        self.store = store
        self.target_provider = target_provider
        self.lock = threading.Lock()
        self.events = {}
        self.pool = ThreadPoolExecutor(max_workers=1)
        with store.connect() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, name TEXT NOT NULL, notes TEXT NOT NULL, created TEXT NOT NULL)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS case_evidence (case_id TEXT NOT NULL,job_id TEXT NOT NULL,snapshot TEXT NOT NULL,PRIMARY KEY(case_id,job_id))"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS workflows (id TEXT PRIMARY KEY,case_id TEXT NOT NULL,template TEXT NOT NULL,target TEXT NOT NULL,created TEXT NOT NULL,status TEXT NOT NULL,steps TEXT NOT NULL,error TEXT)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS ai_history (id TEXT PRIMARY KEY,created TEXT NOT NULL,provider TEXT NOT NULL,model TEXT NOT NULL,task TEXT NOT NULL,question TEXT NOT NULL,answer TEXT NOT NULL,job_ids TEXT NOT NULL)"
            )
            c.execute(
                "CREATE TABLE IF NOT EXISTS workflow_templates (id TEXT PRIMARY KEY,name TEXT NOT NULL,steps TEXT NOT NULL)"
            )
            if "parent_id" not in {
                row[1] for row in c.execute("PRAGMA table_info(ai_history)")
            }:
                c.execute("ALTER TABLE ai_history ADD COLUMN parent_id TEXT")
            if "case_id" not in {
                row[1] for row in c.execute("PRAGMA table_info(ai_history)")
            }:
                c.execute("ALTER TABLE ai_history ADD COLUMN case_id TEXT")
            c.execute(
                "UPDATE workflows SET status='interrupted',error='Workspace restarted' WHERE status IN ('queued','running','cancelling')"
            )

    def create_case(self, req):
        with self.lock, self.store.connect() as c:
            if c.execute("SELECT count(*) FROM cases").fetchone()[0] >= 100:
                raise ValueError("Case limit reached")
            id = uuid.uuid4().hex
            c.execute(
                "INSERT INTO cases VALUES (?,?,?,?)",
                (id, req.name.strip(), req.notes, now()),
            )
        return id

    def cases(self):
        with self.store.connect() as c:
            return [
                dict(x)
                for x in c.execute(
                    "SELECT cases.*, (SELECT count(*) FROM case_evidence WHERE case_id=cases.id) AS evidence_count FROM cases ORDER BY created DESC"
                ).fetchall()
            ]

    def case(self, id, summary=False):
        with self.store.connect() as c:
            row = c.execute("SELECT * FROM cases WHERE id=?", (id,)).fetchone()
            if row is None:
                return None
            data = dict(row)
            if summary:
                data["evidence"] = [
                    dict(x)
                    for x in c.execute(
                        "SELECT job_id AS id,json_extract(snapshot,'$.created') AS created,json_extract(snapshot,'$.profile') AS profile FROM case_evidence WHERE case_id=?",
                        (id,),
                    )
                ]
            else:
                data["evidence"] = [
                    json.loads(x[0])
                    for x in c.execute(
                        "SELECT snapshot FROM case_evidence WHERE case_id=?", (id,)
                    )
                ]
            data["workflows"] = [
                self.decode(x)
                for x in c.execute(
                    "SELECT * FROM workflows WHERE case_id=? ORDER BY created DESC",
                    (id,),
                )
            ]
        return data

    def attach(self, id, job):
        if job["status"] != "completed":
            raise ValueError("Only completed jobs can be attached")
        with self.lock, self.store.connect() as c:
            if c.execute("SELECT 1 FROM cases WHERE id=?", (id,)).fetchone() is None:
                raise ValueError("Case not found")
            if c.execute(
                "SELECT 1 FROM case_evidence WHERE case_id=? AND job_id=?",
                (id, job["id"]),
            ).fetchone():
                return
            if (
                c.execute(
                    "SELECT count(*) FROM case_evidence WHERE case_id=?", (id,)
                ).fetchone()[0]
                >= 100
            ):
                raise ValueError("Case evidence limit reached")
            payload = json.dumps(job)
            size = len(payload.encode())
            used = c.execute(
                "SELECT coalesce(sum(length(CAST(snapshot AS BLOB))),0) FROM case_evidence WHERE case_id=?",
                (id,),
            ).fetchone()[0]
            total = c.execute(
                "SELECT coalesce(sum(length(CAST(snapshot AS BLOB))),0) FROM case_evidence"
            ).fetchone()[0]
            if used + size > 16 * 1024 * 1024 or total + size > 256 * 1024 * 1024:
                raise ValueError(
                    "Evidence storage limit reached; existing evidence retained"
                )
            c.execute(
                "INSERT INTO case_evidence VALUES (?,?,?)", (id, job["id"], payload)
            )

    @staticmethod
    def decode(row):
        d = dict(row)
        d["steps"] = json.loads(d["steps"])
        return d

    def workflow(self, id):
        with self.store.connect() as c:
            row = c.execute("SELECT * FROM workflows WHERE id=?", (id,)).fetchone()
            return self.decode(row) if row else None

    def update(self, id, status, steps, error=None):
        with self.store.connect() as c:
            c.execute(
                "UPDATE workflows SET status=?,steps=?,error=? WHERE id=?",
                (status, json.dumps(steps), error, id),
            )

    def templates(self):
        with self.store.connect() as c:
            custom = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "description": "Operator-defined sequence of approved tools",
                    "steps": json.loads(r["steps"]),
                }
                for r in c.execute("SELECT * FROM workflow_templates ORDER BY name")
            ]
        return [{"id": k, **v} for k, v in TEMPLATES.items()] + custom

    def save_template(self, req):
        if not req.name.strip():
            raise ValueError("Template name is required")
        with self.lock, self.store.connect() as c:
            if c.execute("SELECT count(*) FROM workflow_templates").fetchone()[0] >= 50:
                raise ValueError("Template limit reached")
            id = uuid.uuid4().hex
            c.execute(
                "INSERT INTO workflow_templates VALUES (?,?,?)",
                (id, req.name.strip(), json.dumps(req.steps)),
            )
        return id

    def start(self, case_id, req):
        template = next((t for t in self.templates() if t["id"] == req.template), None)
        if template is None:
            raise ValueError("Unknown workflow template")
        if not req.authorized:
            raise ValueError("Confirm authorization for each workflow step")
        allowed = self.target_provider() if self.target_provider is not None else None
        compiled = compile_steps(req, allowed, template)
        steps = [
            {"profile": p, "status": "pending", "job_id": None}
            for _, p, _, _ in compiled
        ]
        with self.lock:
            with self.store.connect() as c:
                if not c.execute(
                    "SELECT 1 FROM cases WHERE id=?", (case_id,)
                ).fetchone():
                    raise ValueError("Case not found")
                if len(self.events) >= 2:
                    raise ValueError("Workflow queue full")
                if (
                    c.execute(
                        "SELECT count(*) FROM workflows WHERE case_id=?", (case_id,)
                    ).fetchone()[0]
                    >= 50
                ):
                    raise ValueError("Case workflow limit reached")
                id = uuid.uuid4().hex
                c.execute(
                    "INSERT INTO workflows VALUES (?,?,?,?,?,?,?,NULL)",
                    (
                        id,
                        case_id,
                        req.template,
                        req.target,
                        now(),
                        "queued",
                        json.dumps(steps),
                    ),
                )
            event = threading.Event()
            self.events[id] = event
            self.pool.submit(self.run, id, case_id, compiled, steps, event)
        return id

    def cancel(self, id):
        with self.lock:
            event = self.events.get(id)
            if not event:
                return False
            event.set()
            return True

    def run(self, id, case_id, compiled, steps, event):
        status = "completed"
        error = None
        try:
            for index, (target, profile, argv, parser) in enumerate(compiled):
                if self.target_provider is not None and target.split(":")[
                    0
                ].strip() not in {str(a) for a in self.target_provider()}:
                    raise ValueError("Target authorization is no longer enabled")
                if event.is_set():
                    status = "cancelled"
                    break
                job_id = self.store.submit(target, profile, argv, parser, sandbox=True)
                steps[index].update({"job_id": job_id, "status": "running"})
                self.update(id, "running", steps)
                while True:
                    if event.is_set():
                        self.store.cancel(job_id)
                    job = self.store.get(job_id)
                    if not job or job["status"] not in ACTIVE:
                        break
                    time.sleep(0.15)
                steps[index]["status"] = job["status"] if job else "missing"
                if event.is_set():
                    status = "cancelled"
                    break
                if not job or job["status"] != "completed":
                    status = "failed"
                    error = "A workflow step did not complete"
                    break
                self.attach(case_id, job)
                self.update(id, "running", steps)
        except (ValueError, RuntimeError) as e:
            status = "failed"
            error = str(e)[:200]
        finally:
            with self.lock:
                if event.is_set():
                    status = "cancelled"
                self.update(id, status, steps, error)
                self.events.pop(id, None)

    def shutdown(self):
        with self.lock:
            for event in self.events.values():
                event.set()
        self.pool.shutdown(wait=True)

    def save_ai(self, req, result):
        id = uuid.uuid4().hex
        with self.store.connect() as c:
            c.execute(
                "INSERT INTO ai_history (id,created,provider,model,task,question,answer,job_ids,parent_id,case_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    id,
                    now(),
                    req.provider,
                    req.model,
                    req.task,
                    req.question,
                    result["answer"],
                    json.dumps(req.job_ids),
                    req.previous_id,
                    req.case_id,
                ),
            )
            c.execute(
                "DELETE FROM ai_history WHERE id NOT IN (SELECT id FROM ai_history ORDER BY created DESC LIMIT 100)"
            )
        return id

    def ai_history(self):
        with self.store.connect() as c:
            rows = [
                dict(x)
                for x in c.execute("SELECT * FROM ai_history ORDER BY created DESC")
            ]
        for row in rows:
            row["job_ids"] = json.loads(row["job_ids"])
        return rows

    def conversation(self, id):
        history = {row["id"]: row for row in self.ai_history()}
        result = []
        while id and len(result) < 4:
            row = history.get(id)
            if row is None:
                if not result:
                    raise ValueError("Saved conversation not found")
                break
            result.append(
                {"question": row["question"][:2000], "answer": row["answer"][:4000]}
            )
            id = row.get("parent_id")
        return list(reversed(result))
