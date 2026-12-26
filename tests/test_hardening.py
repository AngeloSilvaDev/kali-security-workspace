import sqlite3
import subprocess
import sys

import pytest

from workspace.encrypted_backup import decrypt_file, encrypted_snapshot
from workspace.sandbox import sandbox_command


def test_encrypted_backup_roundtrip(tmp_path):
    db = tmp_path / "source.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE evidence (value TEXT)")
        conn.execute("INSERT INTO evidence VALUES ('private evidence')")
    encrypted = tmp_path / "backup.ksw"
    destination = tmp_path / "restored.db"
    password = "example-only-long-passphrase"
    encrypted_snapshot(db, encrypted, password)
    assert b"private evidence" not in encrypted.read_bytes()
    assert encrypted.stat().st_mode & 0o777 == 0o600
    decrypt_file(encrypted, destination, password)
    assert destination.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(destination) as conn:
        assert conn.execute("SELECT value FROM evidence").fetchone() == (
            "private evidence",
        )
    with pytest.raises(FileExistsError):
        decrypt_file(encrypted, destination, password)
    with pytest.raises(ValueError):
        decrypt_file(encrypted, tmp_path / "wrong.db", "incorrect")
    assert not (tmp_path / "wrong.db").exists()
    raw = bytearray(encrypted.read_bytes())
    raw[40] ^= 1
    encrypted.write_bytes(raw)
    with pytest.raises(ValueError):
        decrypt_file(encrypted, tmp_path / "tampered.db", password)
    assert not (tmp_path / "tampered.db").exists()


def test_native_sandbox_isolates_files_and_network(tmp_path):
    sample = tmp_path / "sample"
    sample.write_text("allowed")
    private = tmp_path / "private"
    private.write_text("private")
    code = (
        "import pathlib,socket,sys;"
        "assert pathlib.Path(sys.argv[1]).read_text()=='allowed';"
        "assert not pathlib.Path(sys.argv[2]).exists();"
        "assert not pathlib.Path('/home/kali').exists() or not pathlib.Path('/home/kali/.config').exists();"
        "assert [x[1] for x in socket.if_nameindex()]==['lo']"
    )
    result = subprocess.run(
        sandbox_command(
            ["/usr/bin/python3", "-c", code, str(sample), str(private)], "hash", sample
        ),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_sandbox_no_insecure_fallback(monkeypatch):
    monkeypatch.setattr("workspace.sandbox.shutil.which", lambda *a, **kw: None)
    with pytest.raises(ValueError):
        sandbox_command([sys.executable], "hash")


def test_clamav_database_readiness(tmp_path, monkeypatch):
    from workspace import registry
    from workspace.file_plugins import file_command

    monkeypatch.setattr(registry, "CLAMAV_DB", tmp_path)
    monkeypatch.setattr(
        "workspace.file_plugins.shutil.which", lambda *a, **kw: "/usr/bin/clamscan"
    )
    assert not registry.clamav_database_ready()
    with pytest.raises(ValueError, match="signatures are missing"):
        file_command("clamscan", tmp_path / "input")
    (tmp_path / "main.cvd").write_bytes(b"fixture")
    assert not registry.clamav_database_ready()
    (tmp_path / "daily.cld").write_bytes(b"fixture")
    assert registry.clamav_database_ready()
    argv = file_command("clamscan", tmp_path / "input")
    assert "--scan-archive=no" in argv
    assert "--alert-exceeds-max=yes" in argv
    assert not any(arg.startswith("--remove") for arg in argv)


@pytest.mark.parametrize(
    ("version", "expected"),
    [("0.5.5", []), ("0.6.3", ["--no-cookies"]), ("0.6.4", ["--no-cookies"])],
)
def test_whatweb_cookie_compatibility(monkeypatch, version, expected):
    from subprocess import CompletedProcess

    from workspace.web_plugins import whatweb_cookie_args

    monkeypatch.setattr(
        "workspace.web_plugins.subprocess.run",
        lambda *a, **kw: CompletedProcess(a, 0, f"{version}-1", ""),
    )
    assert whatweb_cookie_args("/usr/bin/whatweb") == expected


def test_reputation_only_sends_hash(monkeypatch):
    import httpx

    from workspace.malware import reputation

    seen = []
    original = httpx.Client

    def handler(request):
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 2, "harmless": 4}
                    }
                }
            },
        )

    monkeypatch.setenv("KSW_VIRUSTOTAL_API_KEY", "fixture-only")
    monkeypatch.setattr(
        "workspace.malware.httpx.Client",
        lambda **kwargs: original(transport=httpx.MockTransport(handler), **kwargs),
    )
    with pytest.raises(ValueError, match="consent"):
        reputation("a" * 64, False)
    assert not seen
    result = reputation("a" * 64, True)
    assert result["stats"]["malicious"] == 2
    assert seen[0].method == "GET"
    assert str(seen[0].url) == "https://www.virustotal.com/api/v3/files/" + "a" * 64
    assert seen[0].content == b""


def test_malware_pe_header_bounds():
    import struct

    from workspace.malware_worker import executable_header

    data = bytearray(128)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 0xFFFFFFFF)
    assert executable_header(data)["format"].startswith("MZ")
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 68, 0x8664, 3, 0, 0, 0, 0, 2)
    assert executable_header(data)["sections"] == 3
