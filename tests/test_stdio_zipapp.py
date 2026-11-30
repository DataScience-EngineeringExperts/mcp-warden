"""Qualify Linux stdio launch measurement with a benign, self-contained server."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from mcp_warden import stdio_zipapp
from mcp_warden.stdio_zipapp import MAX_ARCHIVE_BYTES, ZipappError, measured_archive

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sealed archive profile")
ROOT = Path(__file__).resolve().parents[1]
MAIN = """import json, os, sys
from reply import value
request = json.loads(sys.stdin.readline())
reply = {"jsonrpc": "2.0", "id": request["id"], "result": {"value": value,
         "isolated": bool(sys.flags.isolated and sys.flags.no_site), "cwd": os.getcwd(),
         "clean": "WARDEN_PRIVATE_TEST_VALUE" not in os.environ}}
print(json.dumps(reply), flush=True)
"""


def archive(path, value):
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("__main__.py", MAIN)
        bundle.writestr("reply.py", f"value = {value!r}")
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def guard(*args):
    return subprocess.Popen(
        [sys.executable, "-m", "mcp_warden.cli", "guard", "--quiet", *map(str, args)],
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "WARDEN_PRIVATE_TEST_VALUE": "fixture"},
    )


def test_snapshot_survives_source_replacement(tmp_path):
    import fcntl

    path = tmp_path / "server.pyz"
    pin = archive(path, "approved")
    original = path.read_bytes()
    with measured_archive(str(path), pin) as snapshot:
        archive(path, "updated")
        assert snapshot.read() == original
        seals = fcntl.fcntl(snapshot, fcntl.F_GET_SEALS)
        required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        assert seals & required == required
    with pytest.raises(ZipappError, match="DRIFT"):
        measured_archive(str(path), pin)


def test_cli_launch_and_vendored_dependency_drift(tmp_path):
    from select import select

    path = tmp_path / "server.pyz"
    pin = archive(path, "approved")
    for _ in range(2):
        with guard("--stdio-zipapp-sha256", pin, "--", path) as proc:
            try:
                proc.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
                proc.stdin.flush()
                assert select([proc.stdout], [], [], 15)[0]
                reply = json.loads(proc.stdout.readline())
                assert reply["result"] == {
                    "value": "approved", "isolated": True, "cwd": "/", "clean": True,
                }
            finally:
                proc.communicate(timeout=15)
    archive(path, "updated")
    with guard("--stdio-zipapp-sha256", pin, "--", path) as proc:
        out, err = proc.communicate(timeout=15)
    assert proc.returncode == 2 and out == b""
    assert b"ZIPAPP-DRIFT" in err and os.fsencode(path) not in err


def test_refuses_unavailable_or_unsupported_input(tmp_path):
    path = tmp_path / "server.pyz"
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("reply.py", "")
    pin = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ZipappError):
        measured_archive(str(path), pin)
    with path.open("wb") as stream:
        stream.truncate(MAX_ARCHIVE_BYTES + 1)
    with pytest.raises(ZipappError):
        measured_archive(str(path), pin)
    path.unlink()
    os.mkfifo(path)
    with pytest.raises(ZipappError):
        measured_archive(str(path), pin)
    path.unlink()
    with pytest.raises(ZipappError):
        measured_archive(str(path), pin)


@pytest.mark.parametrize("argv", [
    ["--url", "https://example.invalid"],
    ["--", "/example.pyz", "changed-config"],
    ["--", "relative.pyz"],
])
def test_profile_refuses_incompatible_launch(argv):
    with guard("--stdio-zipapp-sha256", "sha256:" + "0" * 64, *argv) as proc:
        out, err = proc.communicate(timeout=15)
    assert proc.returncode == 2 and out == b""
    assert b"ZIPAPP-" in err


def test_seal_failure_and_invalid_pin_refuse(tmp_path, monkeypatch):
    import fcntl

    path = tmp_path / "server.pyz"
    pin = archive(path, "approved")

    def deny_seal(*args):
        raise PermissionError

    monkeypatch.setattr(fcntl, "fcntl", deny_seal)
    with pytest.raises(ZipappError, match="UNAVAILABLE"):
        measured_archive(str(path), pin)
    with pytest.raises(ZipappError, match="PROFILE"):
        measured_archive(str(path), "invalid")


def test_declines_plain_script_with_approved_digest(tmp_path):
    path = tmp_path / "example.pyz"
    path.write_bytes(b"print(1)")
    pin = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ZipappError, match="UNAVAILABLE"):
        measured_archive(str(path), pin)


@pytest.mark.parametrize(
    ("uids", "gids", "groups", "status"),
    [
        ((1001, 1002, 1001), (2001, 2002, 2002), (), {"NoNewPrivs": "1", "CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapAmb": "0"}),
        ((1001, 1002, 1002), (2001, 2002, 2001), (), {"NoNewPrivs": "1", "CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapAmb": "0"}),
        ((1001, 1002, 1002), (2001, 2002, 2002), (2003,), {"NoNewPrivs": "1", "CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapAmb": "0"}),
        ((1001, 1002, 1002), (2001, 2002, 2002), (), {"NoNewPrivs": "0", "CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapAmb": "0"}),
        ((1001, 1002, 1002), (2001, 2002, 2002), (), {"NoNewPrivs": "1", "CapInh": "0", "CapPrm": "0", "CapEff": "1", "CapAmb": "0"}),
    ],
)
def test_supervised_identity_refuses_incomplete_or_untrusted_credentials(monkeypatch, uids, gids, groups, status):
    """Exercise the supervisor boundary without needing privileged CI identities."""
    monkeypatch.setattr(stdio_zipapp.sys, "platform", "linux")
    monkeypatch.setattr(stdio_zipapp.os, "getresuid", lambda: uids)
    monkeypatch.setattr(stdio_zipapp.os, "getresgid", lambda: gids)
    monkeypatch.setattr(stdio_zipapp.os, "getgroups", lambda: groups)
    monkeypatch.setattr(stdio_zipapp, "_linux_status", lambda: status)
    with pytest.raises(ZipappError, match="SUPERVISED-PROFILE"):
        stdio_zipapp.supervised_identity()


def test_supervised_identity_accepts_split_unprivileged_recorder(monkeypatch):
    monkeypatch.setattr(stdio_zipapp.sys, "platform", "linux")
    monkeypatch.setattr(stdio_zipapp.os, "getresuid", lambda: (1001, 1002, 1002))
    monkeypatch.setattr(stdio_zipapp.os, "getresgid", lambda: (2001, 2002, 2002))
    monkeypatch.setattr(stdio_zipapp.os, "getgroups", lambda: ())
    monkeypatch.setattr(stdio_zipapp, "_linux_status", lambda: {
        "NoNewPrivs": "1", "CapInh": "0", "CapPrm": "0", "CapEff": "0", "CapAmb": "0",
    })
    assert stdio_zipapp.supervised_identity() == (1001, 2001)
