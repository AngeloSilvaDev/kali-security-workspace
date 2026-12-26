import os
import shutil
import time

import pytest
from fastapi.testclient import TestClient

from workspace.app import create_app
from workspace.host_tools import PATH, SPECS, command_host

HEADERS = {"X-KSW-Request": "1"}


@pytest.mark.parametrize("spec", SPECS, ids=lambda x: x.id)
def test_real_host_job(tmp_path, spec):
    if not shutil.which(spec.id, path=PATH):
        pytest.skip("Native diagnostic not installed")
    assert command_host(spec.id)[1:] == list(spec.args)
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        response = client.post(
            "/api/host-jobs/" + spec.id, headers=HEADERS, json={"authorized": True}
        )
        assert response.status_code == 202, response.text
        for _ in range(300):
            job = client.get("/api/jobs/" + response.json()["id"]).json()
            if job["status"] not in {"queued", "running", "cancelling"}:
                break
            time.sleep(0.1)
        if job["status"] == "failed" and os.getenv("CI") == "true" and spec.id in {
            "timedatectl", "loginctl", "lsusb", "last", "journalctl", "getcap"
        }:
            pytest.skip("Hosted runner does not expose required local host observations")
        assert job["status"] == "completed", job
        assert job["result"]["kind"] == "host"
        assert job["result"]["fields"]


def test_host_authorization_and_fixed_arguments(tmp_path):
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        for tool, body, code in [
            ("ss", {}, 400),
            ("ss", {"authorized": True, "args": ["-p"]}, 422),
            ("nmap", {"authorized": True}, 400),
        ]:
            assert client.post(
                "/api/host-jobs/" + tool, headers=HEADERS, json=body
            ).status_code == code
