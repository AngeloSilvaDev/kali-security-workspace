import asyncio
import json
import logging
import os
import sqlite3
import tempfile
import time
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .ai import AIRequest, ModelsRequest, analyze, config, list_models, recommendations
from .assets import AssetRequest, Assets, AssetState
from .backup import snapshot
from .dashboard import CompareRequest, GuideRequest, compare, dashboard, guide
from .extra_tools import EXTRA
from .file_plugins import MAX_UPLOAD, file_command, parse_file_output
from .host_tools import HOST, HostRequest, command_host, parse_host
from .integrity import Integrity, WatchRequest
from .investigations import (
    AttachRequest,
    CaseRequest,
    Investigations,
    TemplateRequest,
    WorkflowRequest,
)
from .jobs import JobStore
from .malware import ReputationRequest, malware_command, parse_malware, reputation
from .metasploit_lab import (
    LabRequest,
    SampleRequest,
    command_lab,
    cve_reference,
    lab_status,
    parse_lab,
    sample_bytes,
)
from .pdf_report import export_incident_pdf, export_pdf
from .plugins import ScanRequest, command, inventory
from .registry import FILE_TOOLS, manifests
from .reports import correlate, discoveries, export_csv, findings
from .request_limits import RequestLimits
from .schedules import ScheduleRequest, Schedules
from .settings import AISettings, Settings
from .soc import SOC, CaseUpdate, TimelineNote
from .tool_manager import package_inventory, resources
from .web_plugins import WebRequest, parse_web_output, web_command

ROOT = Path(__file__).resolve().parents[1]


def create_app(db_path=None):
    store = JobStore(
        db_path or Path(os.getenv("KSW_DATA_DIR", str(ROOT / "data"))) / "jobs.sqlite3"
    )

    settings = Settings(store)
    assets = Assets(store)
    store.target_provider = assets.targets
    investigations = Investigations(store, assets.targets)
    schedules = Schedules(store, assets)
    soc = SOC(store, investigations)
    integrity = Integrity(store, soc)

    @asynccontextmanager
    async def lifespan(app):
        stop = asyncio.Event()

        async def dispatcher():
            last_check = 0.0
            while not stop.is_set():
                try:
                    await asyncio.to_thread(schedules.tick)
                    if time.monotonic() - last_check >= 10:
                        last_check = time.monotonic()
                        await asyncio.to_thread(integrity.check)
                        await asyncio.to_thread(soc.check_jobs)
                except Exception:
                    logging.getLogger(__name__).exception("Schedule dispatch failed")
                try:
                    await asyncio.wait_for(stop.wait(), timeout=1)
                except TimeoutError:
                    pass

        runner = asyncio.create_task(dispatcher())
        try:
            yield
        finally:
            stop.set()
            await runner
            investigations.shutdown()
            store.shutdown()

    app = FastAPI(
        lifespan=lifespan,
        title="Kali Security Workspace",
        version="1.5.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
    )
    app.add_middleware(RequestLimits)
    app.state.store = store
    app.state.schedules = schedules
    app.state.soc = soc
    app.state.integrity = integrity
    app.state.investigations = investigations

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return JSONResponse(
            {
                "detail": [
                    {"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]}
                    for e in exc.errors()
                ]
            },
            status_code=422,
        )

    @app.middleware("http")
    async def security(request: Request, call_next):
        if (
            request.url.path.startswith("/api/")
            and request.headers.get("sec-fetch-site") == "cross-site"
        ):
            return JSONResponse(
                {"detail": "Cross-site API access denied"}, status_code=403
            )
        if request.method == "POST":
            origin = request.headers.get("origin")
            if request.headers.get("x-ksw-request") != "1" or (
                origin
                and not (
                    request.url.hostname in ("127.0.0.1", "localhost")
                    and origin == f"{request.url.scheme}://{request.url.netloc}"
                )
            ):
                return JSONResponse(
                    {"detail": "Invalid request origin"}, status_code=403
                )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/") and request.url.path != "/api/events":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/settings")
    def get_settings():
        return settings.get()

    @app.post("/api/settings")
    def set_settings(req: AISettings):
        try:
            settings.save(req)
            return {"saved": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/backup")
    def backup():
        temp = tempfile.TemporaryDirectory(prefix="ksw-backup-")
        path = Path(temp.name) / "workspace.sqlite3"
        try:
            snapshot(store.path, path)
        except (OSError, ValueError, sqlite3.Error):
            temp.cleanup()
            raise HTTPException(500, "Backup could not be created") from None
        return FileResponse(
            path,
            media_type="application/vnd.sqlite3",
            filename="workspace-backup.sqlite3",
            background=BackgroundTask(temp.cleanup),
        )

    @app.get("/api/cases/{id}/report")
    def incident_pdf(id: str):
        try:
            data = soc.details(id, summary=True)
        except ValueError as e:
            raise HTTPException(404, str(e)) from e
        return Response(
            export_incident_pdf(data),
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="incident-report.pdf"'
            },
        )

    @app.get("/api/tools")
    def tools():
        return inventory()

    @app.get("/api/tool-packages")
    def tool_packages():
        return package_inventory()

    @app.post("/api/host-jobs/{tool}", status_code=202)
    def host_job(tool: str, req: HostRequest):
        if not req.authorized:
            raise HTTPException(400, "Confirm authorization for local host diagnostics")
        try:
            argv = command_host(tool)
            return {
                "id": store.submit(
                    "Local Kali host",
                    tool,
                    argv,
                    partial(parse_host, tool),
                    success_codes=HOST[tool].codes,
                )
            }
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/metasploit-lab/status")
    def metasploit_status():
        return lab_status(assets.list(), store.get())

    @app.get("/api/metasploit-lab/cve")
    def metasploit_cve(cve: str):
        try:
            return cve_reference(cve)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/metasploit-lab/jobs/{tool}", status_code=202)
    def metasploit_job(tool: str, req: LabRequest):
        if not req.authorized:
            raise HTTPException(400, "Confirm read-only laboratory diagnostic")
        try:
            return {
                "id": store.submit(
                    "Metasploit lab",
                    tool,
                    command_lab(tool),
                    partial(parse_lab, tool),
                    sandbox=True,
                )
            }
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/metasploit-lab/sample")
    def metasploit_sample(req: SampleRequest):
        if not req.authorized:
            raise HTTPException(400, "Confirm authorization to test detection")
        return Response(sample_bytes(req.sample), media_type="application/octet-stream")

    @app.get("/api/resources")
    def resource_status():
        return resources(ROOT)

    @app.get("/api/targets")
    def targets():
        return sorted(map(str, assets.targets()))

    @app.get("/api/assets")
    def asset_list():
        return assets.list()

    @app.post("/api/assets", status_code=201)
    def asset_save(req: AssetRequest):
        try:
            return {"address": assets.save(req)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/assets/{address}/state")
    def asset_state(address: str, req: AssetState):
        try:
            assets.state(address, req)
            return {"updated": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/dashboard")
    def overview():
        return {
            **dashboard(store.get(), assets.list(), schedules.list()),
            "soc": soc.summary(),
        }

    @app.get("/api/asset-history")
    def asset_history():
        return assets.history()

    @app.post("/api/compare")
    def comparison(req: CompareRequest):
        try:
            return compare(store.get(req.before), store.get(req.after))
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/guide")
    def guided_configuration(req: GuideRequest):
        try:
            return guide(req, assets.targets())
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/schedules")
    def schedule_list():
        return schedules.list()

    @app.post("/api/schedules", status_code=201)
    def schedule_create(req: ScheduleRequest):
        try:
            return {"id": schedules.create(req)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/schedules/{id}/cancel")
    def schedule_cancel(id: str):
        if not schedules.cancel(id):
            raise HTTPException(409, "Schedule is not pending")
        return {"cancelled": True}

    @app.get("/api/findings")
    def finding_list():
        return findings(store.get())

    @app.post("/api/workflow-templates", status_code=201)
    def save_template(req: TemplateRequest):
        try:
            return {"id": investigations.save_template(req)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": "1.5.0"}

    @app.post("/api/preview")
    def preview(req: ScanRequest):
        try:
            return {"argv": command(req, assets.targets())}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/jobs", status_code=202)
    def start(req: ScanRequest):
        try:
            return {"id": store.create(req, command(req, assets.targets()))}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/file-jobs/{tool}", status_code=202)
    async def file_job(tool: str, request: Request):
        if tool not in FILE_TOOLS and tool != "malware":
            raise HTTPException(400, "Unsupported offline tool")
        if request.headers.get("content-type") != "application/octet-stream":
            raise HTTPException(415, "Send a binary file")
        if request.headers.get("x-ksw-authorized") != "1":
            raise HTTPException(400, "Confirm authorization to analyze this file")
        length = request.headers.get("content-length")
        if length and (not length.isdecimal() or int(length) > MAX_UPLOAD):
            raise HTTPException(413, "Maximum file size is 8 MiB")
        temp = tempfile.TemporaryDirectory(prefix="ksw-upload-")
        path = Path(temp.name) / ("input.arj" if tool == "arj" else "input")
        size = 0
        transferred = False
        try:
            with path.open("wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        raise HTTPException(413, "Maximum file size is 8 MiB")
                    f.write(chunk)
            if size == 0:
                raise HTTPException(400, "File is empty")
            argv = (
                malware_command(path) if tool == "malware" else file_command(tool, path)
            )
            safe_argv = (
                ["static-analysis", "<uploaded-file>"]
                if tool == "malware"
                else ["<uploaded-file>" if arg == str(path) else arg for arg in argv]
            )
            job_id = store.submit(
                "Uploaded file",
                tool,
                argv,
                parse_malware
                if tool == "malware"
                else partial(parse_file_output, tool),
                temp.cleanup,
                safe_argv,
                (0, 1)
                if tool == "clamscan"
                else EXTRA[tool].codes
                if tool in EXTRA
                else (0,),
                sandbox=True,
                input_path=path,
            )
            transferred = True
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        finally:
            if not transferred:
                temp.cleanup()
        return {"id": job_id}

    @app.post("/api/malware/{id}/reputation")
    def malware_reputation(id: str, req: ReputationRequest):
        job = store.get(id)
        if not job or job["profile"] != "malware" or job["status"] != "completed":
            raise HTTPException(404, "Completed malware analysis not found")
        try:
            return reputation(job["result"]["hashes"]["sha256"], req.consent)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/web-preview")
    def web_preview(req: WebRequest):
        try:
            return {"argv": web_command(req, assets.targets())}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/web-jobs", status_code=202)
    def web_job(req: WebRequest):
        try:
            argv = web_command(req, assets.targets())
            return {
                "id": store.submit(
                    f"{req.target.strip()}:{req.port}",
                    req.tool,
                    argv,
                    partial(parse_web_output, req.tool),
                    sandbox=True,
                )
            }
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/jobs")
    def jobs(summary: bool = False):
        return store.metadata() if summary else store.get()

    @app.get("/api/plugins")
    def plugins():
        return manifests()

    @app.get("/api/summary")
    def summary():
        return {
            "counts": store.status_snapshot()["counts"],
            "workers": 2,
            "queue_limit": 4,
        }

    @app.post("/api/jobs/{id}/cancel")
    def cancel(id: str):
        if store.get(id) is None:
            raise HTTPException(404, "Job not found")
        if not store.cancel(id):
            raise HTTPException(409, "Job is no longer active")
        return {"id": id, "status": "cancelling"}

    @app.get("/api/correlation")
    def correlation():
        return correlate(store.get())

    @app.get("/api/reports/export")
    def report(format: str = "json"):
        jobs = store.get()
        if format == "json":
            return JSONResponse(
                {"version": "1.5.0", "jobs": jobs, "correlation": correlate(jobs)},
                headers={
                    "Content-Disposition": 'attachment; filename="workspace-report.json"'
                },
            )
        if format == "pdf":
            return Response(
                export_pdf(jobs),
                media_type="application/pdf",
                headers={
                    "Content-Disposition": 'attachment; filename="workspace-report.pdf"'
                },
            )
        if format == "csv":
            return Response(
                export_csv(jobs),
                media_type="text/csv",
                headers={
                    "Content-Disposition": 'attachment; filename="workspace-report.csv"'
                },
            )
        raise HTTPException(400, "Use json, csv or pdf")

    @app.get("/api/ai/config")
    def ai_config():
        return config(settings.get())

    @app.post("/api/ai/models")
    def ai_models(req: ModelsRequest):
        try:
            return list_models(req, settings.get())
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/ai/recommend")
    def ai_recommend(goal: str = ""):
        return {"recommendations": recommendations(goal[:2000])}

    @app.post("/api/ai/analyze")
    def ai_analyze(req: AIRequest):
        selected = []
        for id in dict.fromkeys(req.job_ids):
            item = store.get(id)
            if not item or item["status"] != "completed":
                raise HTTPException(400, "Only completed jobs can be selected")
            selected.append(item)
        try:
            conversation = (
                investigations.conversation(req.previous_id)
                if req.previous_id
                else None
            )
            context = None
            if req.case_id:
                context, case_jobs = soc.ai_context(req.case_id)
                by_id = {j["id"]: j for j in selected + case_jobs}
                selected = list(by_id.values())[:8]
            result = analyze(req, selected, conversation, context, settings.get())
            if req.save_history:
                result["history_id"] = investigations.save_ai(req, result)
            return result
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/ai/history")
    def ai_history():
        return investigations.ai_history()

    @app.get("/api/discoveries")
    def discovery_dashboard():
        return discoveries(store.get())

    @app.get("/api/workflow-templates")
    def workflow_templates():
        return investigations.templates()

    @app.get("/api/cases")
    def cases():
        return soc.cases()

    @app.post("/api/cases", status_code=201)
    def new_case(req: CaseRequest):
        try:
            if not req.name.strip():
                raise ValueError("Case name is required")
            return {"id": investigations.create_case(req)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/cases/{id}/details")
    def case_details(id: str, summary: bool = False):
        try:
            return soc.details(id, summary)
        except ValueError as e:
            raise HTTPException(404, str(e)) from e

    @app.post("/api/cases/{id}/metadata")
    def case_metadata(id: str, req: CaseUpdate):
        try:
            soc.update_case(id, req)
            return {"updated": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/cases/{id}/notes")
    def case_note(id: str, req: TimelineNote):
        try:
            soc.add_note(id, req.text)
            return {"added": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/cases/{id}/imports/{kind}", status_code=201)
    async def case_import(id: str, kind: str, request: Request):
        if kind not in ("nmap_xml", "auth_log"):
            raise HTTPException(400, "Unsupported evidence format")
        if (
            request.headers.get("content-type") != "application/octet-stream"
            or request.headers.get("x-ksw-authorized") != "1"
        ):
            raise HTTPException(400, "Confirm authorization and send a binary file")
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > 1024 * 1024:
                raise HTTPException(413, "Maximum evidence size is 1 MiB")
            raw.extend(chunk)
        if not raw:
            raise HTTPException(400, "Evidence file is empty")
        try:
            return {
                "id": await asyncio.to_thread(soc.import_evidence, id, kind, bytes(raw))
            }
        except (ValueError, ParseError, DefusedXmlException, KeyError, TypeError) as e:
            raise HTTPException(
                400, "Invalid evidence or case; verify format and limits"
            ) from e

    @app.get("/api/notifications")
    def notification_list():
        return soc.notifications()

    @app.post("/api/notifications/{id}/read")
    def notification_read(id: str):
        if not soc.acknowledge(id):
            raise HTTPException(404, "Notification not found")
        return {"read": True}

    @app.get("/api/integrity")
    def integrity_list():
        return integrity.list()

    @app.post("/api/integrity/enroll", status_code=201)
    def integrity_enroll(req: WatchRequest):
        try:
            integrity.enroll(req)
            return {"enrolled": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/integrity/disable")
    def integrity_disable(req: WatchRequest):
        if not integrity.disable(req.name):
            raise HTTPException(400, "File is not enabled")
        return {"disabled": True}

    @app.post("/api/integrity/enable")
    def integrity_enable(req: WatchRequest):
        try:
            integrity.enable(req)
            return {"enabled": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/integrity/check")
    def integrity_check():
        integrity.check()
        return integrity.list()

    @app.get("/api/cases/{id}")
    def case(id: str):
        data = investigations.case(id)
        if not data:
            raise HTTPException(404, "Case not found")
        return data

    @app.post("/api/cases/{id}/evidence")
    def attach(id: str, req: AttachRequest):
        job = store.get(req.job_id)
        if not job:
            raise HTTPException(404, "Job not found")
        try:
            investigations.attach(id, job)
            return {"attached": True}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.post("/api/cases/{id}/workflows", status_code=202)
    def workflow_start(id: str, req: WorkflowRequest):
        try:
            return {"id": investigations.start(id, req)}
        except ValueError as e:
            raise HTTPException(400, str(e)) from e

    @app.get("/api/workflows/{id}")
    def workflow_status(id: str):
        data = investigations.workflow(id)
        if not data:
            raise HTTPException(404, "Workflow not found")
        return data

    @app.post("/api/workflows/{id}/cancel")
    def workflow_cancel(id: str):
        if not investigations.cancel(id):
            raise HTTPException(409, "Workflow not active")
        return {"cancel_requested": True}

    @app.get("/api/events")
    async def events(request: Request):
        async def stream():
            previous = None
            while not await request.is_disconnected():
                state = await asyncio.to_thread(store.status_snapshot)
                current = json.dumps(state)
                if current != previous:
                    yield "data: " + current + "\n\n"
                    previous = current
                else:
                    yield ": heartbeat\n\n"
                await asyncio.sleep(1)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/jobs/{id}")
    def job(id: str):
        result = store.get(id)
        if result is None:
            raise HTTPException(404, "Job not found")
        return result

    @app.get("/")
    def home():
        return FileResponse(ROOT / "static/index.html")

    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
    return app
