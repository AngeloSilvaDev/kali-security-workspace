import bz2
import gzip
import hashlib
import io
import lzma
import shutil
import sqlite3
import struct
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from workspace.app import create_app
from workspace.extra_tools import PATH, SPECS

TEXT = b"hello fixture\n"


def sample(kind):
    if kind == "text":
        return TEXT
    if kind == "zip":
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            z.writestr("fixture.txt", TEXT)
        return stream.getvalue()
    if kind == "tar":
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as t:
            info = tarfile.TarInfo("fixture.txt")
            info.size = len(TEXT)
            t.addfile(info, io.BytesIO(TEXT))
        return stream.getvalue()
    if kind == "gzip":
        return gzip.compress(TEXT)
    if kind == "bzip":
        return bz2.compress(TEXT)
    if kind == "xz":
        return lzma.compress(TEXT)
    if kind == "xml":
        return b"<fixture/>"
    if kind == "elf":
        return Path("/usr/bin/true").read_bytes()
    if kind == "disk":
        return bytes(4096)
    if kind == "cap":
        return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    if kind == "pdf":
        data = b"%PDF-1.4\n"
        offsets = []
        for i, obj in enumerate(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
            ],
            1,
        ):
            offsets.append(len(data))
            data += str(i).encode() + b" 0 obj\n" + obj + b"\nendobj\n"
        start = len(data)
        return (
            data
            + b"xref\n0 4\n0000000000 65535 f \n"
            + b"".join(f"{o:010} 00000 n \n".encode() for o in offsets)
            + b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n"
            + str(start).encode()
            + b"\n%%EOF\n"
        )
    if kind == "mbr":
        disk = bytearray(4096)
        disk[450] = 0x83
        struct.pack_into("<II", disk, 454, 1, 5)
        disk[510:512] = b"\x55\xaa"
        return bytes(disk)
    if kind == "png":
        return (Path(__file__).resolve().parents[1] / "static/favicon.png").read_bytes()
    if kind == "hash":
        return b"a" * 64 + b"\n"
    if kind == "pgp":
        return b"\xca\x03PGP"
    if kind == "rawx86":
        return b"\x90\x90\xc3"
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "input"
        path.write_bytes(TEXT)
        out = Path(d) / "output"
        if kind == "ext":
            mkfs = shutil.which("mkfs.ext2", path=PATH)
            if not mkfs:
                pytest.skip("mkfs.ext2 fixture builder unavailable")
            out.write_bytes(bytes(2 * 1024 * 1024))
            subprocess.run(
                [mkfs, "-q", "-F", str(out)], check=True, capture_output=True
            )
        elif kind == "ar":
            subprocess.run(
                ["ar", "rcs", str(out), str(path)], check=True, capture_output=True
            )
        elif kind == "zstd":
            subprocess.run(
                ["zstd", "-q", "-o", str(out), str(path)],
                check=True,
                capture_output=True,
            )
        elif kind == "ssh":
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(out)],
                check=True,
                capture_output=True,
            )
            out = Path(str(out) + ".pub")
        elif kind == "deb":
            pkg = Path(d) / "pkg"
            (pkg / "DEBIAN").mkdir(parents=True)
            (pkg / "DEBIAN/control").write_text(
                "Package: ksw-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Fixture <fixture@example.invalid>\nDescription: Fixture package\n"
            )
            subprocess.run(
                ["dpkg-deb", "--build", str(pkg), str(out)],
                check=True,
                capture_output=True,
            )
        elif kind == "rpm":
            if not shutil.which("rpmbuild", path=PATH):
                pytest.skip("RPM fixture builder unavailable")
            spec = Path(d) / "fixture.spec"
            spec.write_text(
                "Name: ksw-fixture\nVersion: 1\nRelease: 1\nSummary: Synthetic fixture\nLicense: MIT\nBuildArch: noarch\n%description\nSynthetic fixture\n%install\nmkdir -p %{buildroot}/usr/share/ksw-fixture\necho fixture > %{buildroot}/usr/share/ksw-fixture/test.txt\n%files\n/usr/share/ksw-fixture/test.txt\n"
            )
            subprocess.run(
                [
                    "rpmbuild",
                    "--define",
                    f"_topdir {d}",
                    "--define",
                    "_build_id_links none",
                    "-bb",
                    str(spec),
                ],
                check=True,
                capture_output=True,
                timeout=30,
            )
            out = next(Path(d).rglob("*.rpm"))
        elif kind == "cpio":
            out.write_bytes(
                subprocess.run(
                    ["cpio", "-o", "-H", "newc"],
                    input=b"input\n",
                    cwd=d,
                    check=True,
                    capture_output=True,
                ).stdout
            )
        elif kind == "arj":
            out = Path(d) / "fixture.arj"
            subprocess.run(
                ["arj", "a", "-y", str(out), "input"],
                cwd=d,
                check=True,
                capture_output=True,
            )
        elif kind == "db":
            with sqlite3.connect(out) as db:
                db.execute("CREATE TABLE fixture(value TEXT)")
        else:
            raise AssertionError(kind)
        return out.read_bytes()


@pytest.mark.parametrize("spec", SPECS, ids=lambda x: x.id)
def test_extra_real_job(spec, tmp_path):
    if not shutil.which(spec.id, path=PATH):
        pytest.skip("Native tool not installed")
    app = create_app(tmp_path / "jobs.sqlite3")
    with TestClient(app) as client:
        r = client.post(
            "/api/file-jobs/" + spec.id,
            headers={
                "X-KSW-Request": "1",
                "X-KSW-Authorized": "1",
                "Content-Type": "application/octet-stream",
            },
            content=sample(spec.fixture),
        )
        assert r.status_code == 202, r.text
        for _ in range(120):
            job = client.get("/api/jobs/" + r.json()["id"]).json()
            if job["status"] not in {"queued", "running", "cancelling"}:
                break
            time.sleep(0.1)
        assert job["status"] == "completed", job
        fields = job["result"]["fields"]
        assert fields and job["result"]["tool"] == spec.id
        assert "ksw-upload-" not in str(job)
        if spec.id == "hashdeep":
            assert fields["SHA-256"] == hashlib.sha256(TEXT).hexdigest()
        if spec.id in {"xxd", "hexdump", "od"}:
            assert fields["Hex preview (64 bytes max)"] == TEXT.hex()
        if spec.id in {"zipinfo", "7z", "tar"}:
            assert fields["Listed entries"] == 1
        if spec.id == "pdfinfo":
            assert fields["Pages"] == "1"
        if spec.id == "wc":
            assert fields["Bytes"] == len(TEXT)


def test_manager(tmp_path):
    with TestClient(create_app(tmp_path / "jobs.sqlite3")) as client:
        r = client.get("/api/resources").json()
        assert 0 < r["memory_available"] <= r["memory_total"]
        assert 0 <= r["disk_free"] <= r["disk_total"]
        d = client.get("/api/tool-packages").json()
        assert isinstance(d["items"], list)
        tools = client.get("/api/tools").json()
        ready = {x["id"] for x in tools if x["integrated"]}
        rec = client.get("/api/ai/recommend?goal=pdf").json()["recommendations"]
        assert all(x["id"] in ready for x in rec)
