"""Qualify the supervised Linux zipapp launch profile across Unix identities."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import select
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0 or os.environ.get("WARDEN_SUPERVISED_LAUNCH") != "1",
    reason="opt-in synthetic qualification on an isolated Linux builder with sudo",
)

DAEMON = 65301
REVIEWER = 65302
OTHER = 65303
SOCKET_GROUP = 65304
BLUE_RECORDER, BLUE_TOOL = 65311, 65312
GREEN_RECORDER, GREEN_TOOL = 65313, 65314
SOURCE = Path(os.environ.get("WARDEN_SYSTEM_SOURCE", Path(__file__).resolve().parents[1] / "src"))
PYTHON = os.environ.get("WARDEN_SYSTEM_PYTHON", sys.executable)
SETPRIV = "/usr/bin/setpriv"
MARKER = "synthetic supervised finding blueberry lantern"


def _run_as(uid, group, cwd, *args, launch=False):
    command = [PYTHON, "-m", "mcp_warden.cli", *map(str, args)]
    kwargs = {
        "user": uid,
        "group": group,
        "cwd": cwd,
        "env": {"PYTHONPATH": str(SOURCE), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8", "PATH": os.defpath},
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if launch:
        return subprocess.Popen(command, stdin=subprocess.PIPE, **kwargs)
    return subprocess.run(command, stdin=subprocess.DEVNULL, timeout=15, **kwargs)


def _supervised_guard(recorder, tool, cwd, *args):
    return subprocess.Popen(
        [
            SETPRIV,
            f"--ruid={tool}",
            f"--euid={recorder}",
            f"--rgid={tool}",
            f"--egid={SOCKET_GROUP}",
            "--clear-groups",
            "--no-new-privs",
            "--",
            PYTHON,
            "-m",
            "mcp_warden.cli",
            *map(str, args),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env={"PYTHONPATH": str(SOURCE), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8", "PATH": os.defpath},
    )


def _private_json(path, value, uid, group):
    path.write_text(json.dumps(value))
    os.chown(path, uid, group)
    path.chmod(0o600)


def _wait(predicate):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    pytest.fail("the isolated service did not reach its expected state")


def _ok(result):
    assert result.returncode == 0, result.stderr.decode()


def _stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _request(guard, identifier):
    message = {"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": {"name": "fixture", "arguments": {}}}
    guard.stdin.write((json.dumps(message) + "\n").encode())
    guard.stdin.flush()


def _act(uid, fixture, socket, tenant, command, *args, purpose="incident-review"):
    return _run_as(
        uid,
        SOCKET_GROUP,
        fixture,
        "evidence",
        "act",
        command,
        "--socket",
        socket,
        "--service-uid",
        DAEMON,
        "--tenant",
        tenant,
        "--category",
        "tool-result",
        "--purpose",
        purpose,
        *args,
    )


def _make_archive(path):
    worker = "from pathlib import Path\ncontrol = Path(" + repr(str(path.parent / "sync")) + ")\n"
    worker += """import json, os, sys, time
def status():
    values = dict(line.split(":", 1) for line in open("/proc/self/status"))
    return {"uids": os.getresuid(), "gids": os.getresgid(), "groups": os.getgroups(),
            "nonewprivs": values["NoNewPrivs"].strip(), "capeff": values["CapEff"].strip()}
for line in sys.stdin:
    request = json.loads(line)
    if request["id"] == 3:
        (control / "inflight").touch()
        deadline = time.monotonic() + 30
        while not (control / "release").exists():
            if time.monotonic() >= deadline:
                sys.exit(1)
            time.sleep(0.02)
    if request["id"] == 4:
        (control / "unexpected-request").touch()
    text = """ + repr(MARKER) + """ if request["id"] == 2 else json.dumps(status(), separators=(",", ":"))
    response = {"jsonrpc": "2.0", "id": request["id"], "result": {"content": [{"type": "text", "text": text}]}}
    print(json.dumps(response), flush=True)
"""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("__main__.py", worker)
        archive.writestr("vendor.py", "value = 'same archive for both deployments'\n")
    path.chmod(0o644)
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def test_supervised_launch_binds_identical_archive_to_separate_deployments():
    with tempfile.TemporaryDirectory(prefix="warden-supervised-") as directory:
        fixture = Path(directory)
        fixture.chmod(0o755)
        vault, settings, runtime, apps, exports = (fixture / name for name in ("vault", "settings", "socket", "apps", "exports"))
        for path, uid, group, mode in (
            (vault, DAEMON, SOCKET_GROUP, 0o700),
            (settings, DAEMON, SOCKET_GROUP, 0o700),
            (runtime, DAEMON, SOCKET_GROUP, 0o2750),
            (apps, DAEMON, SOCKET_GROUP, 0o755),
            (exports, REVIEWER, SOCKET_GROUP, 0o700),
        ):
            path.mkdir()
            os.chown(path, uid, group)
            path.chmod(mode)
        archive = apps / "same.pyz"
        digest = _make_archive(archive)
        socket, keyring, policy, deployments = runtime / "key.sock", settings / "keys.json", settings / "policy.json", settings / "deployments.json"
        grants = []
        for recorder in (BLUE_RECORDER, GREEN_RECORDER):
            grants.extend(
                {
                    "uid": recorder,
                    "tenant": "synthetic",
                    "category": category,
                    "action": action,
                    "role": "recorder",
                    "purpose": "evidence-capture",
                }
                for category, action in (
                    ("tool-arguments", "capture"),
                    ("tool-result", "capture"),
                    ("tool-result", "incident"),
                )
            )
        grants.extend(
            {"uid": REVIEWER, "tenant": "synthetic", "category": "tool-result", "action": action, "role": "reviewer", "purpose": purpose}
            for action, purpose in (("audit", "incident-review"), ("export", "incident-review"), ("incident-summary", "approved-report"))
        )
        _private_json(keyring, {"version": 1, "active": "fixture", "keys": {"fixture": secrets.token_hex(32)}}, DAEMON, SOCKET_GROUP)
        _private_json(policy, {"version": 1, "grants": grants}, DAEMON, SOCKET_GROUP)
        _private_json(deployments, {"version": 1, "deployments": [
            {"tenant": "synthetic", "deployment_id": "blue-fixture", "recorder_uid": BLUE_RECORDER, "tool_uid": BLUE_TOOL, "artifact_digest": digest},
            {"tenant": "synthetic", "deployment_id": "green-fixture", "recorder_uid": GREEN_RECORDER, "tool_uid": GREEN_TOOL, "artifact_digest": digest},
        ]}, DAEMON, SOCKET_GROUP)
        _ok(_run_as(DAEMON, SOCKET_GROUP, fixture, "evidence", "init", "--store", vault))

        def serve():
            return _run_as(DAEMON, SOCKET_GROUP, fixture, "evidence", "serve", "--store", vault, "--socket", socket, "--keyring", keyring, "--policy", policy, "--deployments", deployments, "--retention-seconds", "3600", launch=True)

        service = serve()
        guards = []
        try:
            _wait(lambda: socket.exists() or service.poll() is not None)
            assert service.poll() is None, service.stderr.read().decode()
            phrases = fixture / "phrases.txt"
            phrases.write_text(MARKER + "\n")
            phrases.chmod(0o644)

            def launch(recorder, tool):
                return _supervised_guard(
                    recorder,
                    tool,
                    fixture,
                    "guard",
                    "--quiet",
                    "--supervised-launch",
                    "--contain-incidents",
                    "--stdio-zipapp-sha256",
                    digest,
                    "--evidence-socket",
                    socket,
                    "--evidence-service-uid",
                    DAEMON,
                    "--evidence-tenant",
                    "synthetic",
                    "--inject-phrases",
                    phrases,
                    "--block-inject-phrase-only",
                    phrases,
                    "--",
                    archive,
                )

            wrong_enrollment = launch(BLUE_RECORDER, GREEN_TOOL)
            wrong_output, wrong_error = wrong_enrollment.communicate(timeout=15)
            assert wrong_enrollment.returncode == 2
            assert not wrong_output and b"EVD-CHILD" in wrong_error
            control = archive.parent / "sync"
            control.mkdir(mode=0o700)
            os.chown(control, BLUE_TOOL, BLUE_TOOL)
            same_deployment = ("blue", BLUE_RECORDER, BLUE_TOOL)
            for deployment, recorder, tool in (
                same_deployment, ("green", GREEN_RECORDER, GREEN_TOOL), same_deployment, same_deployment,
            ):
                guard = launch(recorder, tool)
                guards.append((deployment, recorder, tool, guard))
            for _, _, tool, guard in guards:
                _request(guard, 1)
                assert select.select([guard.stdout], [], [], 15)[0]
                raw = guard.stdout.readline()
                assert raw, (guard.poll(), guard.stderr.read().decode())
                child = json.loads(json.loads(raw)["result"]["content"][0]["text"])
                assert child == {"uids": [tool, tool, tool], "gids": [tool, tool, tool], "groups": [], "nonewprivs": "1", "capeff": "0000000000000000"}
            blue, green, idle_blue, inflight_blue = guards
            _request(inflight_blue[3], 3)
            _wait((control / "inflight").exists)
            _request(blue[3], 2)
            assert blue[3].wait(timeout=15) == 3
            response = blue[3].stdout.read()
            assert MARKER.encode() not in response
            assert blue[3].stderr.read() == b'{"event":"protected_session_terminated"}\n'

            # Both were admitted before Blue's quarantine committed.
            _request(idle_blue[3], 4)
            (control / "release").touch()
            for peer in (idle_blue[3], inflight_blue[3]):
                assert peer.wait(timeout=15) == 3
                assert b'"result"' not in peer.stdout.read()
                assert peer.stderr.read() == b'{"event":"protected_session_terminated"}\n'
            assert not (control / "unexpected-request").exists()
            _request(green[3], 5)
            assert select.select([green[3].stdout], [], [], 15)[0]
            assert "result" in json.loads(green[3].stdout.readline())

            # A launch ticket belongs to the daemon instance that issued it.  A
            # still-running guard must contain and withhold after daemon restart,
            # rather than minting an unattributed incident with its stale ticket.
            _stop(service)
            service = serve()
            _wait(lambda: socket.exists() or service.poll() is not None)
            assert service.poll() is None
            _request(green[3], 5)
            assert green[3].wait(timeout=15) == 3
            response = green[3].stdout.read()
            assert b'"result"' not in response
            assert green[3].stderr.read() == b'{"event":"protected_session_terminated"}\n'

            quarantined = launch(BLUE_RECORDER, BLUE_TOOL)
            denied_output, denied_error = quarantined.communicate(timeout=15)
            assert quarantined.returncode == 2 and not denied_output
            assert b"EVD-CHILD" in denied_error
            assert digest.encode() not in denied_error and b"blue-fixture" not in denied_error

            fresh_green = launch(GREEN_RECORDER, GREEN_TOOL)
            guards.append(("green", GREEN_RECORDER, GREEN_TOOL, fresh_green))
            _request(fresh_green, 2)
            assert fresh_green.wait(timeout=15) == 3
            assert MARKER.encode() not in fresh_green.stdout.read()
            assert fresh_green.stderr.read() == b'{"event":"protected_session_terminated"}\n'

            audit = _act(REVIEWER, fixture, socket, "synthetic", "audit")
            _ok(audit)
            supervised_events = [
                row["event"]
                for row in json.loads(audit.stdout)["receipts"]
                if row["event"]["action"] == "supervised-incident"
            ]
            assert len(supervised_events) == 2
            incidents = {event["uid"]: event for event in supervised_events}
            assert set(incidents) == {BLUE_RECORDER, GREEN_RECORDER}
            exports_by_deployment = {}
            for deployment, recorder, _, _ in (blue, guards[-1]):
                event = incidents[recorder]
                destination = exports / f"{deployment}.json"
                _ok(_act(REVIEWER, fixture, socket, "synthetic", "export", "--object-id", event["object_id"], "--output", destination))
                exported = json.loads(destination.read_text())
                exports_by_deployment[deployment] = exported
                binding = exported["deployment_binding"]
                assert binding["tenant"] == "synthetic"
                assert binding["deployment_id"] == f"{deployment}-fixture"
                assert binding["artifact_digest"] == digest
                assert binding["profile"] == "linux-supervised-zipapp-v1"
                assert len(binding["launch_id"]) == 32
                report = _act(REVIEWER, fixture, socket, "synthetic", "incident-summary", "--object-id", event["object_id"], purpose="approved-report")
                _ok(report)
                assert set(json.loads(report.stdout)["summary"]) == {"schema_version", "disposition", "report_id"}
                assert digest.encode() not in report.stdout and binding["launch_id"].encode() not in report.stdout
            assert exports_by_deployment["blue"]["deployment_binding"]["launch_id"] != exports_by_deployment["green"]["deployment_binding"]["launch_id"]
            with zipfile.ZipFile(archive, "a") as changed:
                changed.writestr("changed.txt", "drift")
            stale = launch(BLUE_RECORDER, BLUE_TOOL)
            _, stale_error = stale.communicate(timeout=15)
            assert stale.returncode == 2 and b"ZIPAPP-DRIFT" in stale_error
        finally:
            for _, _, _, guard in guards:
                _stop(guard)
            _stop(service)
