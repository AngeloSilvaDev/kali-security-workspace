import json
import shutil
import time

import pytest
from fastapi.testclient import TestClient

from workspace import metasploit_lab as lab
from workspace.app import create_app
from workspace.plugins import inventory

HEADERS = {"X-KSW-Request": "1"}


def wait_job(client, job_id):
    for _ in range(350):
        job = client.get("/api/jobs/" + job_id).json()
        if job["status"] not in {"queued", "running", "cancelling"}:
            return job
        time.sleep(0.1)
    pytest.fail("Job did not finish")


@pytest.mark.parametrize("tool", list(lab.TOOLS))
def test_native_lab_job(tmp_path, tool):
    if not shutil.which(tool, path=lab.PATH):
        pytest.skip("Metasploit package unavailable")
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        response = client.post(
            "/api/metasploit-lab/jobs/" + tool,
            headers=HEADERS,
            json={"authorized": True},
        )
        assert response.status_code == 202
        job = wait_job(client, response.json()["id"])
        assert job["status"] == "completed", job
        assert job["result"]["kind"] == "lab"
        assert job["result"]["fields"]
        assert job["command"][1:] == list(lab.TOOLS[tool])
        assert not next(t for t in inventory() if t["id"] == tool)["integrated"]
        assert next(t for t in inventory() if t["id"] == tool)["limited"]
        assert any(
            j["id"] == job["id"]
            for j in client.get("/api/reports/export").json()["jobs"]
        )


def test_metadata_and_asset_observations(tmp_path, monkeypatch):
    path = tmp_path / "fixture.json"
    path.write_text(
        json.dumps(
            {
                "a": {
                    "type": "auxiliary",
                    "references": ["CVE-2025-12345", "CVE-2025-12345"],
                    "name": "not returned",
                },
                "b": {"type": "exploit", "references": ["CVE-2025-12345"]},
            }
        )
    )
    monkeypatch.setattr(lab, "METADATA", path)
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        a = client.post(
            "/api/assets",
            headers=HEADERS,
            json={
                "name": "Metasploitable 2",
                "address": "192.168.56.100",
                "authorized": True,
            },
        )
        assert a.status_code == 201
        data = client.get("/api/metasploit-lab/status").json()
        assert data["module_counts"] == {"auxiliary": 1, "exploit": 1}
        assert data["distinct_cve_references"] == 1
        assert data["network"]["isolation_verified"] is False
        assert data["assets"][0]["address"] == "192.168.56.100"
        assert data["assets"][0]["completed_network_observations"] == 0
        assert "not returned" not in str(data)
        r = client.get("/api/metasploit-lab/cve?cve=CVE-2025-12345")
        assert r.status_code == 200 and r.json()["reference_count"] == 2
        assert client.get("/api/metasploit-lab/cve?cve=invalid").status_code == 400


def test_lab_no_arbitrary_commands(tmp_path):
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        for tool, body, code in [
            ("msfvenom", {}, 400),
            ("msfvenom", {"authorized": True, "args": ["unexpected"]}, 422),
            ("msfconsole", {"authorized": True, "target": "127.0.0.1"}, 422),
            ("other", {"authorized": True}, 400),
        ]:
            assert (
                client.post(
                    "/api/metasploit-lab/jobs/" + tool, headers=HEADERS, json=body
                ).status_code
                == code
            )
        assert (
            client.post(
                "/api/metasploit-lab/sample",
                headers=HEADERS,
                json={"sample": "unknown", "authorized": True},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/metasploit-lab/sample", headers=HEADERS, json={"sample": "clean"}
            ).status_code
            == 400
        )


@pytest.mark.parametrize("sample", ["clean", "eicar"])
def test_generated_fixture_pipeline(tmp_path, sample):
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        r = client.post(
            "/api/metasploit-lab/sample",
            headers=HEADERS,
            json={"sample": sample, "authorized": True},
        )
        assert r.status_code == 200 and r.content == lab.sample_bytes(sample)
        r = client.post(
            "/api/file-jobs/malware",
            headers={
                **HEADERS,
                "X-KSW-Authorized": "1",
                "Content-Type": "application/octet-stream",
            },
            content=r.content,
        )
        assert r.status_code == 202
        job = wait_job(client, r.json()["id"])
        assert job["status"] == "completed", job
        fields = job["result"]["fields"]
        from workspace.registry import clamav_database_ready

        if sample == "clean":
            assert fields["Detection count"] == 0
            assert fields["Rule matches"] == 0
            assert fields["Risk classification"] in {
                "no_signature_reported",
                "inconclusive",
            }
        else:
            assert fields["Rule matches"] >= 1
            if shutil.which("clamscan") and clamav_database_ready():
                assert fields["Detection count"] == 1
                assert fields["Risk classification"] == "review_signature"
                client.app.state.soc.check_jobs()
                assert any(
                    n["id"] == "job-" + job["id"] and n["kind"] == "signature_review"
                    for n in client.get("/api/notifications").json()
                )
            else:
                assert fields["Risk classification"] == "inconclusive"
