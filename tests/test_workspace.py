import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest
from defusedxml.common import EntitiesForbidden
from fastapi.testclient import TestClient

from workspace.app import create_app
from workspace.plugins import ScanRequest, command, normalize_ports, parse_nmap

HEADERS = {"X-KSW-Request": "1"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.delenv("KSW_LAB_TARGETS", raising=False)
    app = create_app(tmp_path / "jobs.sqlite3")
    with TestClient(app) as c:
        yield c
    app.state.store.pool.shutdown(wait=True)


def test_inventory(client):
    r = client.get("/api/tools")
    assert r.status_code == 200
    items = r.json()
    from workspace.extra_tools import EXTRA
    from workspace.host_tools import HOST

    assert len(items) == 43 + len(EXTRA) + len(HOST)
    from workspace.registry import clamav_database_ready

    assert sum(
        x["integrated"] for x in items if x["id"] not in EXTRA and x["id"] not in HOST
    ) == 19 + sum(
        x["installed"] and (x["id"] != "clamscan" or clamav_database_ready())
        for x in items
        if x["id"] in ("yara", "clamscan")
    )


def test_ui(client):
    assert "Network scanner" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/").headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("ports", ["0", "65536", "22;id", "1-257", "3-2", "22,"])
def test_bad_ports(ports):
    with pytest.raises(ValueError):
        normalize_ports(ports)


def test_valid_ports():
    assert normalize_ports("22,80,80,8000-8002") == "22,80,8000,8001,8002"


@pytest.mark.parametrize(
    "target", ["8.8.8.8", "192.168.1.1", "127.0.0.1/24", "localhost", "--script=foo"]
)
def test_target_scope(client, target):
    assert (
        client.post(
            "/api/preview", headers=HEADERS, json={"target": target, "authorized": True}
        ).status_code
        == 400
    )


def test_authorization(client):
    assert client.post("/api/jobs", headers=HEADERS, json={}).status_code == 400
    assert client.post("/api/jobs", json={"authorized": True}).status_code == 403
    assert (
        client.post(
            "/api/jobs",
            headers={**HEADERS, "origin": "https://example.com"},
            json={"authorized": True},
        ).status_code
        == 403
    )


def test_no_custom_flags(client):
    assert (
        client.post(
            "/api/preview", headers=HEADERS, json={"authorized": True, "flags": "-A"}
        ).status_code
        == 422
    )


def test_lab_scope(monkeypatch):
    monkeypatch.setenv("KSW_LAB_TARGETS", "192.168.56.101")
    assert (
        command(ScanRequest(target="192.168.56.101", authorized=True))[-1]
        == "192.168.56.101"
    )


def wait_job(client, id):
    for _ in range(300):
        j = client.get("/api/jobs/" + id).json()
        if j["status"] not in ("queued", "running", "cancelling"):
            return j
        time.sleep(0.1)
    pytest.fail("job timeout")


@pytest.mark.parametrize("profile", ["custom", "services"])
def test_real_nmap(client, profile):
    server = ThreadingHTTPServer(("127.0.0.1", 0), SimpleHTTPRequestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        request = {"authorized": True, "profile": profile, "ports": str(port)}
        r = client.post("/api/jobs", headers=HEADERS, json=request)
        assert r.status_code == 202
        j = wait_job(client, r.json()["id"])
        assert j["status"] == "completed", j
        assert any(
            p["port"] == port and p["state"] == "open"
            for h in j["result"]["hosts"]
            for p in h["ports"]
        )
        assert client.get("/api/jobs").json()[0]["id"] == j["id"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_discovery(client):
    r = client.post(
        "/api/jobs", headers=HEADERS, json={"authorized": True, "profile": "discovery"}
    )
    j = wait_job(client, r.json()["id"])
    assert j["status"] == "completed", j
    assert any(h["status"] == "up" for h in j["result"]["hosts"])


def test_xml_entities_rejected():
    with pytest.raises(EntitiesForbidden):
        parse_nmap(b'<!DOCTYPE x [<!ENTITY y "bad">]><x>&y;</x>')


FILE_HEADERS = {
    **HEADERS,
    "X-KSW-Authorized": "1",
    "Content-Type": "application/octet-stream",
}


def upload(client, tool, data):
    r = client.post("/api/file-jobs/" + tool, headers=FILE_HEADERS, content=data)
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json()["id"])
    assert job["status"] == "completed", job
    assert "<uploaded-file>" in job["command"]
    assert "ksw-upload-" not in str(job)
    return job["result"]


def test_file_sha256(client):
    import hashlib

    data = b"synthetic lab sample"
    r = upload(client, "sha256sum", data)
    assert r["fields"]["SHA-256"] == hashlib.sha256(data).hexdigest()


def test_file_mime(client):
    r = upload(client, "file", b"synthetic plain text\n")
    assert r["fields"]["MIME type"] == "text/plain"


def test_exiftool(client):
    import base64

    data = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aF9sAAAAASUVORK5CYII="
    )
    r = upload(client, "exiftool", data)
    assert r["fields"]["FileType"] == "PNG"
    assert r["fields"]["ImageWidth"] == 1
    assert "SourceFile" not in r["fields"]


def test_pcap(client):
    import struct

    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = bytes.fromhex("4500001c0001000040110000c0000201c6336401")
    udp = struct.pack("!HHHH", 12345, 9999, 8, 0)
    packet = ethernet + ipv4 + udp
    capture = (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1, 0, len(packet), len(packet))
        + packet
    )
    r = upload(client, "tshark", capture)
    assert r["packets"] == 1
    assert r["bytes"] == len(packet)
    assert any(x["name"] == "192.0.2.1" for x in r["endpoints"])
    assert any(x["name"] == "UDP" for x in r["protocols"])


@pytest.mark.parametrize(
    "tool,data,status",
    [
        ("tshark", b"not pcap", 400),
        ("file", b"", 400),
        ("unknown", b"x", 400),
        ("file", b"x" * (8 * 1024 * 1024 + 1), 413),
    ],
)
def test_bad_upload(client, tool, data, status):
    assert (
        client.post(
            "/api/file-jobs/" + tool, headers=FILE_HEADERS, content=data
        ).status_code
        == status
    )


def test_upload_authorization(client):
    assert (
        client.post(
            "/api/file-jobs/file",
            headers={**HEADERS, "Content-Type": "application/octet-stream"},
            content=b"x",
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/file-jobs/file",
            headers={"Content-Type": "application/octet-stream"},
            content=b"x",
        ).status_code
        == 403
    )


def test_strings(client):
    r = upload(
        client, "strings", b"\x00synthetic printable text\x00\x01another phrase\x00"
    )
    assert r["fields"]["Total strings"] == 2
    assert (
        "synthetic printable text"
        in r["fields"]["Preview (first 100, max 200 chars per line)"]
    )


def test_binwalk(client):
    import gzip

    r = upload(client, "binwalk", gzip.compress(b"synthetic lab sample"))
    assert r["fields"]["Signature matches"] >= 1
    assert "gzip" in r["fields"]["Matches (first 100)"].lower()


def test_capinfos(client):
    import struct

    pcap = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    r = upload(client, "capinfos", pcap)
    assert r["fields"]["Number of packets"] == "0"
    assert r["fields"]["File size (bytes)"] == "24"


@pytest.mark.parametrize("tool", ["whatweb", "sslscan"])
def test_web_scope(client, tool):
    body = {"tool": tool, "target": "192.0.2.1", "port": 8080, "authorized": True}
    assert client.post("/api/web-jobs", headers=HEADERS, json=body).status_code == 400
    body["target"] = "127.0.0.1"
    body["authorized"] = False
    assert client.post("/api/web-jobs", headers=HEADERS, json=body).status_code == 400
    body["authorized"] = True
    body["port"] = 65536
    assert client.post("/api/web-jobs", headers=HEADERS, json=body).status_code == 422


def web_job(client, tool, port):
    r = client.post(
        "/api/web-jobs",
        headers=HEADERS,
        json={"tool": tool, "port": port, "authorized": True},
    )
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json()["id"])
    assert job["status"] == "completed", job
    return job["result"]


def test_whatweb(client):
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>Workspace lab fixture</title></html>")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = web_job(client, "whatweb", server.server_port)
        assert result["fields"]["HTTP status"] == 200
        assert result["fields"]["Title"] == "Workspace lab fixture"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_whatweb_redirect(client):
    from http.server import BaseHTTPRequestHandler

    paths = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/redirected")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = web_job(client, "whatweb", server.server_port)
        assert result["fields"]["HTTP status"] == 302
        assert paths == ["/"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_sslscan(client, tmp_path):
    import ssl
    import subprocess

    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        capture_output=True,
        check=True,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), SimpleHTTPRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = web_job(client, "sslscan", server.server_port)
        assert result["fields"]["TLSv1.2"] == "enabled"
        assert result["fields"]["SSLv3"] == "disabled"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_plugin_registry(client):
    data = client.get("/api/plugins").json()
    from workspace.extra_tools import EXTRA
    from workspace.host_tools import HOST

    assert len(data) == 23 + len(EXTRA) + len(HOST)
    assert {x["mode"] for x in data} == {"network", "file", "web", "host", "lab"}
    assert {x["id"] for x in data} >= {
        x["id"] for x in client.get("/api/tools").json() if x["integrated"]
    }


def test_cancel_running(client, tmp_path):
    import sys

    store = client.app.state.store
    marker = tmp_path / "started"
    id = store.submit(
        "synthetic",
        "test",
        [
            sys.executable,
            "-c",
            f"from pathlib import Path; import time; Path({str(marker)!r}).write_text('started'); time.sleep(20)",
        ],
        lambda raw: {},
    )
    for _ in range(100):
        if marker.exists():
            break
        time.sleep(0.02)
    assert marker.exists()
    assert (
        client.post("/api/jobs/" + id + "/cancel", headers=HEADERS, json={}).status_code
        == 200
    )
    assert wait_job(client, id)["status"] == "cancelled"
    assert (
        client.post("/api/jobs/" + id + "/cancel", headers=HEADERS, json={}).status_code
        == 409
    )
    assert client.get("/api/summary").json()["counts"]["cancelled"] == 1


def test_cancel_queued_and_cleanup(client):
    import sys

    store = client.app.state.store
    ids = [
        store.submit(
            "synthetic",
            "test",
            [sys.executable, "-c", "import time; time.sleep(20)"],
            lambda raw: {},
        )
        for _ in range(2)
    ]
    cleaned = threading.Event()
    queued = store.submit(
        "synthetic",
        "test",
        [sys.executable, "-c", "raise SystemExit(1)"],
        lambda raw: {},
        cleanup=cleaned.set,
    )
    assert store.get(queued)["status"] == "queued"
    assert (
        client.post(
            "/api/jobs/" + queued + "/cancel", headers=HEADERS, json={}
        ).status_code
        == 200
    )
    for id in ids:
        assert store.cancel(id)
    assert wait_job(client, queued)["status"] == "cancelled"
    assert cleaned.is_set()


def test_output_bound(client):
    import sys

    store = client.app.state.store
    id = store.submit(
        "synthetic",
        "test",
        [sys.executable, "-c", "print('x'*2100000)"],
        lambda raw: {},
    )
    job = wait_job(client, id)
    assert job["status"] == "failed"
    assert "output exceeded" in job["error"]


def test_export_history(client):
    upload(client, "sha256sum", b"report fixture")
    r = client.get("/api/reports/export?format=json")
    assert r.status_code == 200
    assert r.json()["jobs"][0]["status"] == "completed"
    assert "attachment" in r.headers["content-disposition"]
    r = client.get("/api/reports/export?format=csv")
    assert r.status_code == 200 and "sha256sum" in r.text
    assert client.get("/api/reports/export?format=bad").status_code == 400


def test_correlation(client):
    import sys

    store = client.app.state.store
    nmap = {
        "hosts": [
            {
                "address": "127.0.0.1",
                "ports": [
                    {
                        "port": 8080,
                        "state": "open",
                        "service": "http",
                        "method": "table",
                    },
                    {"port": 22, "state": "closed"},
                ],
            }
        ]
    }
    web = {"kind": "web", "fields": {"HTTP status": 200}}
    pcap = {"kind": "pcap", "endpoints": [{"name": "127.0.0.1", "count": 3}]}
    for address, profile, data in [
        ("127.0.0.1", "quick", nmap),
        ("127.0.0.1:8080", "whatweb", web),
        ("Uploaded file", "tshark", pcap),
    ]:
        id = store.submit(
            address, profile, [sys.executable, "-c", "pass"], lambda raw, d=data: d
        )
        assert wait_job(client, id)["status"] == "completed"
    r = client.get("/api/correlation").json()
    host = r["hosts"][0]
    assert host["address"] == "127.0.0.1"
    assert len(host["ports"]) == 1
    assert {x["source"] for x in host["ports"][0]["observations"]} == {
        "nmap",
        "whatweb",
    }
    assert host["capture_sightings"][0]["occurrences"] == 3


def test_csv_formula_escape():
    from workspace.reports import safe_cell

    assert safe_cell("=1+1") == "'=1+1"
    assert safe_cell("  @formula") == "'  @formula"
    assert safe_cell("\tdata") == "'\tdata"


def test_cancel_not_found(client):
    assert (
        client.post("/api/jobs/missing/cancel", headers=HEADERS, json={}).status_code
        == 404
    )
    assert client.post("/api/jobs/missing/cancel", json={}).status_code == 403


def test_tcpdump(client):
    import struct

    eth = bytes.fromhex("00112233445566778899aabb0800")
    ip = bytes.fromhex("4500001c0001000040110000c0000201c6336401")
    udp = struct.pack("!HHHH", 12345, 9999, 8, 0)
    packet = eth + ip + udp
    data = (
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1, 0, len(packet), len(packet))
        + packet
    )
    r = upload(client, "tcpdump", data)
    assert r["fields"]["Packet headers"] == 1
    assert "192.0.2.1" in r["fields"]["Preview (up to 100 packets)"]


def test_openssl_file(client, tmp_path):
    import subprocess

    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        capture_output=True,
        check=True,
    )
    result = upload(client, "openssl", cert.read_bytes())
    assert "notBefore" in result["fields"]
    assert "notAfter" in result["fields"]
    assert any("Fingerprint" in k for k in result["fields"])


def test_ai_recommend_local(client):
    r = client.get("/api/ai/recommend", params={"goal": "analisar uma captura PCAP"})
    assert r.status_code == 200
    assert "tshark" in {x["id"] for x in r.json()["recommendations"]}


def test_cloud_consent(client, monkeypatch):
    monkeypatch.setenv("KSW_OPENROUTER_API_KEY", "synthetic-key")
    assert client.get("/api/ai/config").json()["providers"][1]["configured"]
    body = {
        "provider": "openrouter",
        "model": "test/model",
        "task": "recommend",
        "question": "network inventory",
    }
    r = client.post("/api/ai/analyze", headers=HEADERS, json=body)
    assert r.status_code == 400 and "consent" in r.json()["detail"]
    assert (
        client.post(
            "/api/ai/models", headers=HEADERS, json={"provider": "openrouter"}
        ).status_code
        == 400
    )


def test_private_provider_scope(client, monkeypatch):
    monkeypatch.setenv("KSW_LMSTUDIO_URL", "http://203.0.113.1:1234/v1")
    r = client.post("/api/ai/models", headers=HEADERS, json={"provider": "lmstudio"})
    assert r.status_code == 400


def test_ai_no_raw_context():
    from workspace.ai import evidence

    obs = evidence(
        [
            {
                "id": "a" * 32,
                "profile": "strings",
                "status": "completed",
                "created": "2026-01-01",
                "target": "Uploaded file",
                "command": ["private"],
                "result": {
                    "kind": "file",
                    "fields": {
                        "Total strings": 2,
                        "Preview (first 100, max 200 chars per line)": "PRIVATE_MARKER",
                    },
                },
            },
            {
                "id": "b" * 32,
                "profile": "quick",
                "status": "completed",
                "created": "2026-01-01",
                "target": "127.0.0.1",
                "result": {
                    "hosts": [
                        {
                            "address": "127.0.0.1",
                            "status": "up",
                            "ports": [{"port": 80, "state": "open"}],
                        }
                    ]
                },
            },
        ]
    )
    assert "PRIVATE_MARKER" not in str(obs)
    assert "127.0.0.1" not in str(obs)
    assert "host-1" in str(obs)
    assert obs[0]["fields"]["Total strings"] == 2


def test_ai_local_provider(client, monkeypatch):
    import json
    from http.server import BaseHTTPRequestHandler

    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == "/v1/models"
            self.reply({"data": [{"id": "fixture-model"}]})

        def do_POST(self):
            assert self.path == "/v1/chat/completions"
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append(json.loads(body))
            self.reply(
                {"choices": [{"message": {"content": "Synthetic analysis result"}}]}
            )

        def reply(self, data):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv(
            "KSW_LMSTUDIO_URL", f"http://127.0.0.1:{server.server_port}/v1"
        )
        r = client.post(
            "/api/ai/models", headers=HEADERS, json={"provider": "lmstudio"}
        )
        assert r.json()["models"] == ["fixture-model"]
        upload(client, "strings", b"PRIVATE_MARKER_ONLY\x00")
        id = client.get("/api/jobs").json()[0]["id"]
        r = client.post(
            "/api/ai/analyze",
            headers=HEADERS,
            json={"model": "fixture-model", "task": "report", "job_ids": [id]},
        )
        assert r.status_code == 200, r.text
        assert r.json()["answer"] == "Synthetic analysis result"
        assert "PRIVATE_MARKER_ONLY" not in str(requests)
        assert requests[0]["stream"] is False
        assert "tools" not in requests[0]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_ai_openrouter_protocol(client, monkeypatch):
    from workspace import ai

    monkeypatch.setenv("KSW_OPENROUTER_API_KEY", "synthetic-key")

    def fake(method, url, headers, payload=None):
        assert method == "POST"
        assert url == "https://openrouter.ai/api/v1/chat/completions"
        assert headers["Authorization"] == "Bearer synthetic-key"
        assert payload["model"] == "fixture/model"
        return {"choices": [{"message": {"content": "Fixture cloud response"}}]}

    monkeypatch.setattr(ai, "request_json", fake)
    r = client.post(
        "/api/ai/analyze",
        headers=HEADERS,
        json={
            "provider": "openrouter",
            "model": "fixture/model",
            "task": "recommend",
            "question": "network inventory",
            "cloud_consent": True,
        },
    )
    assert r.status_code == 200
    assert r.json()["answer"] == "Fixture cloud response"
    assert "synthetic-key" not in r.text


def test_readelf(client):
    from pathlib import Path

    result = upload(client, "readelf", Path("/usr/bin/true").read_bytes())
    assert result["fields"]["Class"] in ("ELF64", "ELF32")
    assert "Machine" in result["fields"]


def test_case_evidence_snapshot(client):
    r = client.post(
        "/api/cases",
        headers=HEADERS,
        json={"name": "Lab test", "notes": "Synthetic evidence"},
    )
    assert r.status_code == 201
    id = r.json()["id"]
    upload(client, "sha256sum", b"case evidence")
    job = client.get("/api/jobs").json()[0]
    for _ in range(2):
        assert (
            client.post(
                f"/api/cases/{id}/evidence", headers=HEADERS, json={"job_id": job["id"]}
            ).status_code
            == 200
        )
    with client.app.state.store.connect() as c:
        c.execute("DELETE FROM jobs WHERE id=?", (job["id"],))
    case = client.get("/api/cases/" + id).json()
    assert len(case["evidence"]) == 1
    assert case["evidence"][0]["id"] == job["id"]
    assert client.get("/api/cases").json()[0]["evidence_count"] == 1


def test_workflow_scope(client):
    id = client.post("/api/cases", headers=HEADERS, json={"name": "Scope"}).json()["id"]
    body = {
        "template": "http",
        "target": "203.0.113.1",
        "port": 8080,
        "authorized": True,
    }
    assert (
        client.post(
            f"/api/cases/{id}/workflows", headers=HEADERS, json=body
        ).status_code
        == 400
    )
    body["target"] = "127.0.0.1"
    body["authorized"] = False
    assert (
        client.post(
            f"/api/cases/{id}/workflows", headers=HEADERS, json=body
        ).status_code
        == 400
    )
    assert len(client.get("/api/workflow-templates").json()) == 4


def wait_workflow(client, id):
    for _ in range(200):
        data = client.get("/api/workflows/" + id).json()
        if data["status"] not in ("queued", "running", "cancelling"):
            return data
        time.sleep(0.1)
    pytest.fail("workflow timeout")


def test_real_http_workflow(client):
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html><title>Workflow fixture</title></html>")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        case = client.post(
            "/api/cases", headers=HEADERS, json={"name": "HTTP lab"}
        ).json()["id"]
        r = client.post(
            f"/api/cases/{case}/workflows",
            headers=HEADERS,
            json={"template": "http", "port": server.server_port, "authorized": True},
        )
        assert r.status_code == 202, r.text
        workflow = wait_workflow(client, r.json()["id"])
        assert workflow["status"] == "completed", workflow
        assert [s["status"] for s in workflow["steps"]] == ["completed", "completed"]
        assert len(client.get("/api/cases/" + case).json()["evidence"]) == 2
        d = client.get("/api/discoveries").json()
        assert d["host_count"] == 1 and d["service_count"] == 1
        assert len(d["hosts"][0]["ports"][0]["observations"]) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_workflow_cancel(client, monkeypatch):
    import sys

    import workspace.investigations as inv

    monkeypatch.setattr(
        inv,
        "compile_steps",
        lambda req, *args: [
            (
                "127.0.0.1",
                "quick",
                [sys.executable, "-c", "import time; time.sleep(20)"],
                lambda raw: {},
            )
        ],
    )
    case = client.post(
        "/api/cases", headers=HEADERS, json={"name": "Cancel test"}
    ).json()["id"]
    id = client.post(
        f"/api/cases/{case}/workflows",
        headers=HEADERS,
        json={"template": "inventory", "authorized": True},
    ).json()["id"]
    for _ in range(100):
        status = client.get("/api/workflows/" + id).json()
        if status["status"] == "running":
            break
        time.sleep(0.02)
    assert (
        client.post(
            "/api/workflows/" + id + "/cancel", headers=HEADERS, json={}
        ).status_code
        == 200
    )
    assert wait_workflow(client, id)["status"] == "cancelled"


def test_ai_history_opt_in(client, monkeypatch):
    from workspace import ai

    monkeypatch.setenv("KSW_OPENROUTER_API_KEY", "synthetic-key")
    monkeypatch.setattr(
        ai,
        "request_json",
        lambda *a, **kw: {"choices": [{"message": {"content": "fixture answer"}}]},
    )
    body = {
        "provider": "openrouter",
        "model": "fixture/model",
        "task": "recommend",
        "question": "Test objective",
        "cloud_consent": True,
    }
    assert client.post("/api/ai/analyze", headers=HEADERS, json=body).status_code == 200
    assert client.get("/api/ai/history").json() == []
    body["save_history"] = True
    r = client.post("/api/ai/analyze", headers=HEADERS, json=body)
    assert r.status_code == 200
    assert r.json()["history_id"] == client.get("/api/ai/history").json()[0]["id"]
    assert client.get("/api/ai/history").json()[0]["answer"] == "fixture answer"


def test_registered_asset_scope(client):
    body = {"address": "192.168.56.101", "name": "Lab VM", "authorized": False}
    assert client.post("/api/assets", headers=HEADERS, json=body).status_code == 400
    body["authorized"] = True
    assert client.post("/api/assets", headers=HEADERS, json=body).status_code == 201
    assert body["address"] in client.get("/api/targets").json()
    scan = {"target": body["address"], "authorized": True}
    assert client.post("/api/preview", headers=HEADERS, json=scan).status_code == 200
    assert (
        client.post(
            "/api/web-preview",
            headers=HEADERS,
            json={**scan, "tool": "whatweb", "port": 8080},
        ).status_code
        == 200
    )
    route = "/api/assets/" + body["address"] + "/state"
    assert (
        client.post(route, headers=HEADERS, json={"enabled": False}).status_code == 200
    )
    assert client.post("/api/preview", headers=HEADERS, json=scan).status_code == 400
    assert (
        client.post(route, headers=HEADERS, json={"enabled": True}).status_code == 400
    )
    assert (
        client.post(
            route, headers=HEADERS, json={"enabled": True, "authorized": True}
        ).status_code
        == 200
    )
    assert body["address"] in client.get("/api/targets").json()


@pytest.mark.parametrize("address", ["8.8.8.8", "192.168.0.0/24", "localhost", "::1"])
def test_asset_rejects_out_of_scope(client, address):
    assert (
        client.post(
            "/api/assets",
            headers=HEADERS,
            json={"address": address, "name": "test", "authorized": True},
        ).status_code
        == 400
    )


def test_custom_workflow(client):
    endpoint = "/api/workflow-templates"
    assert (
        client.post(
            endpoint, headers=HEADERS, json={"name": "bad", "steps": ["shell"]}
        ).status_code
        == 422
    )
    r = client.post(
        endpoint, headers=HEADERS, json={"name": "Reachability", "steps": ["discovery"]}
    )
    assert r.status_code == 201
    template = r.json()["id"]
    assert any(t["id"] == template for t in client.get(endpoint).json())
    case = client.post(
        "/api/cases", headers=HEADERS, json={"name": "Custom lab"}
    ).json()["id"]
    r = client.post(
        f"/api/cases/{case}/workflows",
        headers=HEADERS,
        json={"template": template, "authorized": True},
    )
    assert r.status_code == 202, r.text
    assert wait_workflow(client, r.json()["id"])["status"] == "completed"


def test_ai_saved_conversation(client, monkeypatch):
    import json

    from workspace import ai

    monkeypatch.setenv("KSW_OPENROUTER_API_KEY", "fixture")
    seen = []

    def fake(method, url, headers, payload):
        seen.append(json.loads(payload["messages"][1]["content"]))
        return {"choices": [{"message": {"content": "Fixture response"}}]}

    monkeypatch.setattr(ai, "request_json", fake)
    body = {
        "provider": "openrouter",
        "model": "fixture/model",
        "task": "recommend",
        "question": "First question",
        "cloud_consent": True,
        "save_history": True,
    }
    first = client.post("/api/ai/analyze", headers=HEADERS, json=body).json()[
        "history_id"
    ]
    body.update(previous_id=first, task="explain", question="Follow-up")
    r = client.post("/api/ai/analyze", headers=HEADERS, json=body)
    assert r.status_code == 200, r.text
    assert seen[-1]["prior_exchange_context"] == [
        {"question": "First question", "answer": "Fixture response"}
    ]
    assert client.get("/api/ai/history").json()[0]["parent_id"] == first
    body["cloud_consent"] = False
    assert client.post("/api/ai/analyze", headers=HEADERS, json=body).status_code == 400
    assert len(seen) == 2


@pytest.mark.parametrize(
    "tool,key", [("objdump", "Architecture"), ("nm", "Defined symbols")]
)
def test_elf_adapters(client, tool, key):
    from pathlib import Path

    result = upload(client, tool, Path("/usr/bin/true").read_bytes())
    assert key in result["fields"]


def test_findings_empty(client):
    report = client.get("/api/findings").json()
    assert report["counts"] == {"high": 0, "info": 0}
    assert report["items"] == []


def test_dashboard_summary(client):
    d = client.get("/api/dashboard").json()
    assert d["assets"]["enabled"] == 1
    assert d["hosts"] == 0 and d["scheduled"] == 0
    upload(client, "sha256sum", b"summary")
    d = client.get("/api/dashboard").json()
    assert d["jobs"]["completed"] == 1
    assert d["sources"]["sha256sum"] == 1
    assert d["recent"][0]["profile"] == "sha256sum"


def test_asset_history(client):
    body = {"address": "192.168.56.101", "name": "test asset", "authorized": True}
    assert client.post("/api/assets", headers=HEADERS, json=body).status_code == 201
    client.post("/api/assets", headers=HEADERS, json={**body, "name": "renamed"})
    route = "/api/assets/192.168.56.101/state"
    client.post(route, headers=HEADERS, json={"enabled": False})
    client.post(route, headers=HEADERS, json={"enabled": True, "authorized": True})
    assert [x["action"] for x in client.get("/api/asset-history").json()] == [
        "enabled",
        "disabled",
        "updated",
        "registered",
    ]


def test_guided_configuration(client):
    r = client.post(
        "/api/guide",
        headers=HEADERS,
        json={
            "target": "127.0.0.1",
            "goal": "Identificar serviços nas portas 22, 80,443",
        },
    )
    assert r.status_code == 200, r.text
    draft = r.json()["draft"]
    assert (
        draft["profile"] == "services"
        and draft["ports"] == "22,80,443"
        and not draft["authorized"]
    )
    assert client.get("/api/jobs").json() == []
    assert (
        client.post(
            "/api/guide",
            headers=HEADERS,
            json={"target": "8.8.8.8", "goal": "check ports 80"},
        ).status_code
        == 400
    )


def test_real_scan_comparison(client):
    server = ThreadingHTTPServer(("127.0.0.1", 0), SimpleHTTPRequestHandler)
    port = server.server_port
    body = {
        "target": "127.0.0.1",
        "profile": "custom",
        "ports": str(port),
        "authorized": True,
    }
    try:
        before = client.post("/api/jobs", headers=HEADERS, json=body).json()["id"]
        assert wait_job(client, before)["status"] == "completed"
    finally:
        server.server_close()
    after = client.post("/api/jobs", headers=HEADERS, json=body).json()["id"]
    assert wait_job(client, after)["status"] == "completed"
    r = client.post(
        "/api/compare", headers=HEADERS, json={"before": before, "after": after}
    )
    assert r.status_code == 200, r.text
    assert [p["port"] for p in r.json()["not_observed"]] == [port]
    assert r.json()["new"] == []
    assert (
        client.post(
            "/api/compare", headers=HEADERS, json={"before": after, "after": before}
        ).status_code
        == 400
    )
    other = client.post(
        "/api/jobs", headers=HEADERS, json={**body, "ports": "1"}
    ).json()["id"]
    wait_job(client, other)
    assert (
        client.post(
            "/api/compare", headers=HEADERS, json={"before": before, "after": other}
        ).status_code
        == 400
    )


def test_pdf_export(client):
    upload(client, "sha256sum", b"PDF test")
    r = client.get("/api/reports/export?format=pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert r.headers["content-type"] == "application/pdf"
    assert len(r.content) > 1000


@pytest.mark.parametrize("tool,key", [("sha512sum", "SHA-512"), ("b2sum", "BLAKE2b")])
def test_new_digest_adapters(client, tool, key):
    import hashlib

    raw = b"test integrity"
    expected = (
        hashlib.sha512(raw).hexdigest()
        if tool == "sha512sum"
        else hashlib.blake2b(raw).hexdigest()
    )
    assert upload(client, tool, raw)["fields"][key] == expected


def test_elf_size(client):
    from pathlib import Path

    r = upload(client, "size", Path("/usr/bin/true").read_bytes())
    assert r["fields"]["Text bytes"] > 0


def test_schedule_dispatch_once(client):
    from datetime import UTC, datetime, timedelta

    when = datetime.now(UTC) + timedelta(minutes=1)
    body = {
        "name": "Local test",
        "run_at": when.isoformat(),
        "scan": {"target": "127.0.0.1", "profile": "discovery", "authorized": True},
    }
    r = client.post("/api/schedules", headers=HEADERS, json=body)
    assert r.status_code == 201, r.text
    s = client.app.state.schedules
    s.tick(when + timedelta(seconds=1))
    s.tick(when + timedelta(seconds=2))
    row = s.list()[0]
    assert row["status"] == "submitted"
    assert wait_job(client, row["job_id"])["status"] == "completed"
    assert len(client.get("/api/jobs").json()) == 1


def test_schedule_cancel_and_expire(client):
    from datetime import UTC, datetime, timedelta

    when = datetime.now(UTC) + timedelta(minutes=1)
    body = {
        "name": "Test",
        "run_at": when.isoformat(),
        "scan": {"target": "127.0.0.1", "authorized": True},
    }
    id = client.post("/api/schedules", headers=HEADERS, json=body).json()["id"]
    assert (
        client.post(f"/api/schedules/{id}/cancel", headers=HEADERS, json={}).status_code
        == 200
    )
    id2 = client.post("/api/schedules", headers=HEADERS, json=body).json()["id"]
    s = client.app.state.schedules
    s.tick(when + timedelta(minutes=6))
    assert {r["id"]: r["status"] for r in s.list()} == {id: "cancelled", id2: "expired"}
    assert not client.get("/api/jobs").json()


def test_schedule_revoked_scope(client):
    from datetime import UTC, datetime, timedelta

    target = "192.168.56.101"
    when = datetime.now(UTC) + timedelta(minutes=1)
    body = {
        "name": "Scope test",
        "run_at": when.isoformat(),
        "scan": {"target": target, "authorized": True},
    }
    assert client.post("/api/schedules", headers=HEADERS, json=body).status_code == 400
    client.post(
        "/api/assets",
        headers=HEADERS,
        json={"address": target, "name": "Lab fixture", "authorized": True},
    )
    assert client.post("/api/schedules", headers=HEADERS, json=body).status_code == 201
    client.post(
        "/api/assets/" + target + "/state", headers=HEADERS, json={"enabled": False}
    )
    s = client.app.state.schedules
    s.tick(when)
    assert s.list()[0]["status"] == "failed" and not client.get("/api/jobs").json()


def test_local_same_origin(client):
    headers = {**HEADERS, "host": "127.0.0.1:8766", "origin": "http://127.0.0.1:8766"}
    body = {"target": "127.0.0.1", "goal": "verificar portas 80,443"}
    assert client.post("/api/guide", headers=headers, json=body).status_code == 200
    headers["origin"] = "http://127.0.0.1:8765"
    assert client.post("/api/guide", headers=headers, json=body).status_code == 403


def new_soc_case(client):
    return client.post(
        "/api/cases", headers=HEADERS, json={"name": "Incident lab", "notes": "fixture"}
    ).json()["id"]


def import_fixture(client, case, kind, data):
    return client.post(
        f"/api/cases/{case}/imports/{kind}",
        headers={
            **HEADERS,
            "Content-Type": "application/octet-stream",
            "X-KSW-Authorized": "1",
        },
        content=data,
    )


def test_soc_case_lifecycle(client):
    case = new_soc_case(client)
    r = client.post(
        f"/api/cases/{case}/metadata",
        headers=HEADERS,
        json={"status": "in_progress", "priority": "high"},
    )
    assert r.status_code == 200
    assert (
        client.post(
            f"/api/cases/{case}/notes",
            headers=HEADERS,
            json={"text": "Reviewed evidence"},
        ).status_code
        == 200
    )
    details = client.get(f"/api/cases/{case}/details").json()
    assert details["status"] == "in_progress" and details["priority"] == "high"
    assert any(x["text"] == "Reviewed evidence" for x in details["timeline"])
    assert client.get("/api/cases").json()[0]["status"] == "in_progress"


def test_auth_log_import_and_notifications(client):
    case = new_soc_case(client)
    raw = (
        b"Dec 25 12:00:01 lab sshd[1]: Failed password for secret-user from 192.168.56.99 port 1234 ssh2\n"
        * 5
        + b"Dec 25 12:01:01 lab sshd: Accepted publickey for secret-user from 192.168.56.99 port 1234 ssh2\n"
    )
    r = import_fixture(client, case, "auth_log", raw)
    assert r.status_code == 201, r.text
    assert import_fixture(client, case, "auth_log", raw).json()["id"] == r.json()["id"]
    d = client.get(f"/api/cases/{case}/details").json()
    assert len(d["imports"]) == 1
    assert d["imports"][0]["summary"]["counts"] == {
        "ssh_auth_failure": 5,
        "ssh_auth_success": 1,
    }
    assert "secret-user" not in str(d["imports"])
    notifications = client.get("/api/notifications").json()
    assert len(notifications) == 1 and notifications[0]["kind"] == "log_review"
    assert (
        client.post(
            "/api/notifications/" + notifications[0]["id"] + "/read",
            headers=HEADERS,
            json={},
        ).status_code
        == 200
    )
    assert client.get("/api/notifications").json()[0]["read"] == 1


def test_external_nmap_evidence_scope(client):
    case = new_soc_case(client)
    payload = b'<nmaprun><host><status state="up"/><address addr="192.168.56.99" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
    r = import_fixture(client, case, "nmap_xml", payload)
    assert r.status_code == 201, r.text
    d = client.get(f"/api/cases/{case}/details").json()["imports"][0]["summary"]
    assert d["open_count"] == 1 and d["host_count"] == 1
    assert "192.168.56.99" not in client.get("/api/targets").json()
    assert not client.get("/api/jobs").json()


def test_import_limits(client):
    case = new_soc_case(client)
    assert (
        import_fixture(
            client,
            case,
            "nmap_xml",
            b'<!DOCTYPE foo [<!ENTITY x "x">]><nmaprun>&x;</nmaprun>',
        ).status_code
        == 400
    )
    assert (
        import_fixture(client, case, "auth_log", b"x" * (1024 * 1024 + 1)).status_code
        == 413
    )
    assert (
        client.post(
            f"/api/cases/{case}/imports/auth_log", headers=HEADERS, content=b"text"
        ).status_code
        == 400
    )


def test_real_yara(client):
    import importlib.util
    from pathlib import Path

    if importlib.util.find_spec("yara") is None:
        pytest.skip("YARA library not installed")
    r = upload(client, "yara", Path("/usr/bin/true").read_bytes())
    assert "ELF_File_Header" in r["fields"]["Rules"]
    assert upload(client, "yara", b"ordinary sample")["fields"]["Rule matches"] == 0


def test_clamav_parser_and_exit_code(client):
    import sys
    from functools import partial

    from workspace.file_plugins import parse_file_output

    assert (
        parse_file_output("clamscan", b"/tmp/input: OK\n")["fields"]["Detection count"]
        == 0
    )
    with pytest.raises(ValueError):
        parse_file_output("clamscan", b"ERROR: missing database")
    store = client.app.state.store
    id = store.submit(
        "Uploaded file",
        "clamscan",
        [
            sys.executable,
            "-c",
            "print('input: Fixture.Signature FOUND'); raise SystemExit(1)",
        ],
        partial(parse_file_output, "clamscan"),
        success_codes=(0, 1),
    )
    job = wait_job(client, id)
    assert (
        job["status"] == "completed" and job["result"]["fields"]["Detection count"] == 1
    )
    client.app.state.soc.check_jobs()
    assert any(
        n["kind"] == "signature_review" for n in client.get("/api/notifications").json()
    )


def test_real_clamav_sandbox_and_soc(client):
    import shutil

    from workspace.registry import clamav_database_ready

    if not shutil.which("clamscan") or not clamav_database_ready():
        pytest.skip("ClamAV engine or local signature database not installed")
    assert (
        upload(client, "clamscan", b"ordinary laboratory text")["fields"][
            "Detection count"
        ]
        == 0
    )
    client.app.state.soc.check_jobs()
    assert not client.get("/api/notifications").json()
    # Official EICAR harmless antivirus test marker, not executable malware.
    marker = (
        b"X5O!P%@AP[4" + b"\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    response = client.post(
        "/api/file-jobs/clamscan", headers=FILE_HEADERS, content=marker
    )
    assert response.status_code == 202, response.text
    job_id = response.json()["id"]
    job = wait_job(client, job_id)
    assert job["status"] == "completed", job
    assert job["result"]["fields"]["Detection count"] == 1, job
    assert "Eicar" in job["result"]["fields"]["Signature"].title(), job
    assert "<uploaded-file>" in job["command"]
    assert "ksw-upload-" not in str(job)
    # Wait for the real background SOC dispatcher, then check deduplication.
    for _ in range(150):
        notifications = client.get("/api/notifications").json()
        if notifications:
            break
        time.sleep(0.1)
    assert notifications, "SOC dispatcher did not publish the ClamAV alert"
    client.app.state.soc.check_jobs()
    notifications = client.get("/api/notifications").json()
    assert len(notifications) == 1, notifications
    assert notifications[0]["id"] == "job-" + job_id
    assert notifications[0]["kind"] == "signature_review"


def test_integrity_real_changes(client):
    root = client.app.state.integrity.root
    file = root / "fixture.txt"
    file.write_text("original")
    body = {"name": file.name, "authorized": True}
    assert (
        client.post("/api/integrity/enroll", headers=HEADERS, json=body).status_code
        == 201
    )
    baseline = client.get("/api/integrity").json()["files"][0]["baseline"]
    file.write_text("modified")
    d = client.post("/api/integrity/check", headers=HEADERS, json={}).json()
    assert d["files"][0]["status"] == "changed"
    assert d["files"][0]["baseline"] == baseline
    assert len(d["events"]) == 1
    client.post("/api/integrity/check", headers=HEADERS, json={})
    assert len(client.get("/api/integrity").json()["events"]) == 1
    file.unlink()
    assert (
        client.post("/api/integrity/check", headers=HEADERS, json={}).json()["files"][
            0
        ]["status"]
        == "missing"
    )
    file.write_text("original")
    assert (
        client.post("/api/integrity/check", headers=HEADERS, json={}).json()["files"][
            0
        ]["status"]
        == "unchanged"
    )
    assert len(client.get("/api/notifications").json()) == 3
    assert (
        client.post("/api/integrity/disable", headers=HEADERS, json=body).status_code
        == 200
    )
    file.write_text("different")
    client.post("/api/integrity/check", headers=HEADERS, json={})
    assert client.get("/api/integrity").json()["files"][0]["status"] == "unchanged"


def test_integrity_rejects_paths_links(client, tmp_path):
    root = client.app.state.integrity.root
    outside = tmp_path / "outside.txt"
    outside.write_text("fixture")
    (root / "link.txt").symlink_to(outside)
    for name in ("../outside.txt", "link.txt"):
        assert (
            client.post(
                "/api/integrity/enroll",
                headers=HEADERS,
                json={"name": name, "authorized": True},
            ).status_code
            == 400
        )
    assert (
        client.post(
            "/api/integrity/enroll",
            headers=HEADERS,
            json={"name": "missing.txt", "authorized": False},
        ).status_code
        == 400
    )


def test_ai_case_minimized(client, monkeypatch):
    import json

    from workspace import ai

    case = new_soc_case(client)
    import_fixture(
        client,
        case,
        "auth_log",
        b"sshd: Failed password for secret-user from 192.168.56.99 port 1234",
    )
    client.post(
        f"/api/cases/{case}/notes", headers=HEADERS, json={"text": "private note"}
    )
    seen = []
    monkeypatch.setenv("KSW_OPENROUTER_API_KEY", "fixture")

    def fake(method, url, headers, payload):
        seen.append(json.loads(payload["messages"][1]["content"]))
        return {"choices": [{"message": {"content": "Fixture analysis"}}]}

    monkeypatch.setattr(ai, "request_json", fake)
    body = {
        "provider": "openrouter",
        "model": "fixture/model",
        "task": "investigate",
        "case_id": case,
        "question": "Review incident",
        "cloud_consent": True,
        "save_history": True,
    }
    r = client.post("/api/ai/analyze", headers=HEADERS, json=body)
    assert r.status_code == 200, r.text
    context = seen[0]["case_context"]
    assert context["external_summaries"][0]["counts"]["ssh_auth_failure"] == 1
    assert (
        "secret-user" not in str(seen)
        and "192.168.56.99" not in str(seen)
        and "private note" not in str(seen)
    )
    assert client.get("/api/ai/history").json()[0]["case_id"] == case
    body["cloud_consent"] = False
    assert client.post("/api/ai/analyze", headers=HEADERS, json=body).status_code == 400
    assert len(seen) == 1


def test_soc_dashboard_and_log_timeline(client):
    case = new_soc_case(client)
    raw = b"2026-12-25T12:00:00-06:00 lab sshd: Failed password for fixture from 127.0.0.1 port 1234"
    assert import_fixture(client, case, "auth_log", raw).status_code == 201
    d = client.get(f"/api/cases/{case}/details").json()
    event = next(x for x in d["timeline"] if x["kind"] == "log_observation")
    assert event["created"] == "2026-12-25T18:00:00+00:00"
    assert client.get("/api/dashboard").json()["soc"]["open_cases"] == 1


def test_sha384_adapter(client):
    import hashlib

    data = b"release regression"
    assert (
        upload(client, "sha384sum", data)["fields"]["SHA-384"]
        == hashlib.sha384(data).hexdigest()
    )


def test_settings_persistence_and_scope(client, monkeypatch):
    body = {
        "lmstudio_url": "http://192.168.56.1:1234/v1",
        "lmstudio_model": "fixture/model",
        "openrouter_model": "fixture/cloud",
    }
    assert client.post("/api/settings", headers=HEADERS, json=body).status_code == 200
    assert client.get("/api/settings").json() == body
    assert (
        client.get("/api/ai/config").json()["providers"][0]["default_model"]
        == "fixture/model"
    )
    for url in (
        "http://8.8.8.8/v1",
        "http://localhost:99999/v1",
        "http://localhost/v1?x=1",
    ):
        assert (
            client.post(
                "/api/settings", headers=HEADERS, json={**body, "lmstudio_url": url}
            ).status_code
            == 400
        )
    assert (
        client.post(
            "/api/settings", headers=HEADERS, json={**body, "api_key": "test"}
        ).status_code
        == 422
    )
    assert client.get("/api/settings").json() == body
    from workspace import ai

    seen = []

    def fake(method, url, headers, payload=None):
        seen.append(url)
        return {"data": [{"id": "fixture/model"}]}

    monkeypatch.setattr(ai, "request_json", fake)
    assert (
        client.post(
            "/api/ai/models", headers=HEADERS, json={"provider": "lmstudio"}
        ).status_code
        == 200
    )
    assert seen == ["http://192.168.56.1:1234/v1/models"]


def test_backup_download_restore(client, tmp_path):
    import sqlite3

    from workspace.backup import restore, snapshot

    case = new_soc_case(client)
    r = client.get("/api/backup")
    assert r.status_code == 200 and r.content.startswith(b"SQLite format 3")
    backup = tmp_path / "saved.sqlite3"
    backup.write_bytes(r.content)
    dest = tmp_path / "restore.sqlite3"
    snapshot(client.app.state.store.path, dest)
    with sqlite3.connect(dest) as c:
        c.execute("DELETE FROM cases")
    safety = restore(backup, dest)
    assert safety.is_file()
    with sqlite3.connect(dest) as c:
        assert c.execute("SELECT id FROM cases").fetchone()[0] == case
    with sqlite3.connect(safety) as c:
        assert c.execute("SELECT count(*) FROM cases").fetchone()[0] == 0
    with pytest.raises(ValueError):
        snapshot(dest, backup)


def test_incident_pdf(client):
    case = new_soc_case(client)
    client.post(
        f"/api/cases/{case}/notes",
        headers=HEADERS,
        json={"text": "Reviewed fixture <test>"},
    )
    r = client.get(f"/api/cases/{case}/report")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")


def test_cross_site_api_and_cache(client):
    assert (
        client.get("/api/backup", headers={"sec-fetch-site": "cross-site"}).status_code
        == 403
    )
    r = client.get("/api/settings")
    assert (
        r.headers["cache-control"] == "no-store"
        and r.headers["referrer-policy"] == "no-referrer"
    )


def test_lightweight_status(client, monkeypatch):
    def forbidden(*args):
        raise AssertionError("Full results should not be loaded")

    monkeypatch.setattr(client.app.state.store, "get", forbidden)
    assert client.get("/api/summary").status_code == 200


def test_audit_request_limit_and_validation_redaction(client):
    assert (
        client.post(
            "/api/settings", headers=HEADERS, json={"lmstudio_model": "x" * 70000}
        ).status_code
        == 413
    )
    r = client.post(
        "/api/settings", headers=HEADERS, json={"api_key": "fixture_secret_do_not_echo"}
    )
    assert r.status_code == 422 and "fixture_secret_do_not_echo" not in r.text
    assert client.post("/api/settings", headers=HEADERS, json={}).status_code == 200


def test_audit_database_lock(client):
    from workspace.jobs import JobStore

    with pytest.raises(RuntimeError, match="already in use"):
        JobStore(client.app.state.store.path)


def test_audit_empty_job_id(client):
    assert client.app.state.store.get("") is None
    r = client.post(
        "/api/ai/analyze",
        headers=HEADERS,
        json={"provider": "lmstudio", "model": "fixture/model", "job_ids": [""]},
    )
    assert r.status_code == 400


def test_audit_malformed_model_list(client, monkeypatch):
    from workspace import ai

    monkeypatch.setattr(ai, "request_json", lambda *a, **k: {"data": None})
    r = client.post("/api/ai/models", headers=HEADERS, json={"provider": "lmstudio"})
    assert r.status_code == 400


def test_audit_revoked_queued_target(client, tmp_path):
    import sys

    store = client.app.state.store
    target = "192.168.56.101"
    client.post(
        "/api/assets",
        headers=HEADERS,
        json={"address": target, "name": "test fixture", "authorized": True},
    )
    running = [
        store.submit(
            "synthetic",
            "test",
            [sys.executable, "-c", "import time;time.sleep(20)"],
            lambda raw: {},
        )
        for _ in range(2)
    ]
    marker = tmp_path / "must_not_start"
    queued = store.submit(
        target,
        "custom",
        [
            sys.executable,
            "-c",
            f"from pathlib import Path;Path({str(marker)!r}).touch()",
        ],
        lambda raw: {},
    )
    client.post(f"/api/assets/{target}/state", headers=HEADERS, json={"enabled": False})
    for id in running:
        store.cancel(id)
    job = wait_job(client, queued)
    assert job["status"] == "failed" and "authorization" in job["error"]
    assert not marker.exists()


def test_audit_unexpected_parser_failure(client):
    import sys

    store = client.app.state.store

    def broken(raw):
        raise AttributeError("fixture")

    id = store.submit(
        "synthetic", "test", [sys.executable, "-c", "print('fixture')"], broken
    )
    assert wait_job(client, id)["status"] == "failed"


def test_audit_metadata_and_case_summary(client):
    upload(client, "sha256sum", b"fixture")
    job = client.get("/api/jobs").json()[0]
    row = client.get("/api/jobs?summary=true").json()[0]
    assert row["id"] == job["id"] and "result" not in row
    case = new_soc_case(client)
    client.post(
        f"/api/cases/{case}/evidence", headers=HEADERS, json={"job_id": job["id"]}
    )
    data = client.get(f"/api/cases/{case}/details?summary=true").json()
    assert (
        data["evidence"][0]["id"] == job["id"] and "result" not in data["evidence"][0]
    )


def test_audit_active_scope_revocation(client, tmp_path):
    import sys

    store = client.app.state.store
    target = "192.168.56.101"
    client.post(
        "/api/assets",
        headers=HEADERS,
        json={"address": target, "name": "fixture", "authorized": True},
    )
    marker = tmp_path / "started"
    id = store.submit(
        target,
        "custom",
        [
            sys.executable,
            "-c",
            f"from pathlib import Path;import time;Path({str(marker)!r}).touch();time.sleep(20)",
        ],
        lambda raw: {},
    )
    for _ in range(100):
        if marker.exists():
            break
        time.sleep(0.02)
    assert marker.exists()
    client.post(f"/api/assets/{target}/state", headers=HEADERS, json={"enabled": False})
    job = wait_job(client, id)
    assert job["status"] == "failed" and "authorization" in job["error"]


def test_audit_chunked_body_limit(client):
    chunks = (b"x" * 20000 for _ in range(4))
    r = client.post(
        "/api/settings",
        headers={**HEADERS, "Content-Type": "application/json"},
        content=chunks,
    )
    assert r.status_code == 413


def test_malware_center_composite(client):
    import hashlib

    sample = b"ordinary fixture https://example.invalid/private?token=secret 192.0.2.7"
    r = upload(client, "malware", sample)
    assert r["hashes"]["sha256"] == hashlib.sha256(sample).hexdigest()
    assert r["indicators"]["url_origins_defanged"] == ["hxxps://example[.]invalid"]
    assert r["indicators"]["ipv4"] == ["192.0.2.7"]
    assert "token=secret" not in str(r)
    assert r["fields"]["Risk classification"] in {
        "no_signature_reported",
        "inconclusive",
    }
    assert r["tools"]["file"]["status"] == "completed"
    assert r["fields"]["Detection count"] == 0
    assert r["executable"]["format"] == "Other or unknown"
    assert "malware" in client.get("/").text


def test_malware_center_eicar_and_soc(client):
    import shutil

    from workspace.registry import clamav_database_ready

    if not shutil.which("clamscan") or not clamav_database_ready():
        pytest.skip("ClamAV definitions unavailable")
    marker = (
        b"X5O!P%@AP[4" + b"\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    response = client.post(
        "/api/file-jobs/malware", headers=FILE_HEADERS, content=marker
    )
    assert response.status_code == 202
    job_id = response.json()["id"]
    job = wait_job(client, job_id)
    assert job["status"] == "completed", job
    assert job["result"]["fields"]["Risk classification"] == "review_signature"
    assert job["result"]["fields"]["Detection count"] == 1
    assert job["result"]["fields"]["Rule matches"] >= 1
    client.app.state.soc.check_jobs()
    assert any(
        n["id"] == "job-" + job_id and n["kind"] == "signature_review"
        for n in client.get("/api/notifications").json()
    )
    assert (
        client.post(
            f"/api/malware/{job_id}/reputation",
            headers=HEADERS,
            json={"consent": False},
        ).status_code
        == 400
    )


def test_metasploitable_lab_workflow(client):
    from workspace.investigations import (
        METASPLOITABLE_PORTS,
        WorkflowRequest,
        compile_steps,
    )

    template = next(
        t
        for t in client.get("/api/workflow-templates").json()
        if t["id"] == "metasploitable"
    )
    assert template["steps"] == ["discovery", "services"]
    with pytest.raises(ValueError):
        compile_steps(
            WorkflowRequest(
                template="metasploitable", target="8.8.8.8", authorized=True
            )
        )
    with pytest.raises(ValueError):
        compile_steps(WorkflowRequest(template="metasploitable", authorized=False))
    steps = compile_steps(WorkflowRequest(template="metasploitable", authorized=True))
    assert steps[1][2][steps[1][2].index("-p") + 1] == METASPLOITABLE_PORTS
    assert "-sV" in steps[1][2] and "--version-light" in steps[1][2]
    case = client.post(
        "/api/cases", headers=HEADERS, json={"name": "Metasploitable simulated lab"}
    ).json()["id"]
    r = client.post(
        f"/api/cases/{case}/workflows",
        headers=HEADERS,
        json={"template": "metasploitable", "target": "127.0.0.1", "authorized": True},
    )
    assert r.status_code == 202, r.text
    w = wait_workflow(client, r.json()["id"])
    assert w["status"] == "completed", w
    assert len(client.get("/api/cases/" + case).json()["evidence"]) == 2
