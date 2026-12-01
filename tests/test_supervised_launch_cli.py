"""Ordinary-CI profile validation for supervised Linux zipapp launches."""

from __future__ import annotations

import os

import pytest
from typer.testing import CliRunner

from mcp_warden.cli import app
from mcp_warden.guard import _ordinary_posix_identity
from mcp_warden.guard_evidence import LocalEvidenceCapture


def _guard(*args: str):
    return CliRunner().invoke(app, ["guard", *args])


def test_supervised_launch_requires_the_complete_stdio_containment_profile():
    cases = (
        ("--supervised-launch", "--", "/tmp/tool.pyz"),
        ("--supervised-launch", "--stdio-zipapp-sha256", "sha256:" + "0" * 64, "--", "/tmp/tool.pyz"),
        (
            "--supervised-launch", "--contain-incidents", "--stdio-zipapp-sha256", "sha256:" + "0" * 64,
            "--url", "https://upstream.invalid",
        ),
    )
    for case in cases:
        result = _guard(*case)
        assert result.exit_code == 2
        assert "PROFILE" in result.output


def test_supervised_launch_requires_complete_evidence_credentials():
    result = _guard(
        "--supervised-launch", "--contain-incidents", "--stdio-zipapp-sha256", "sha256:" + "0" * 64,
        "--", "/tmp/tool.pyz",
    )
    assert result.exit_code == 2
    assert "EVD-OPTIONS" in result.output


@pytest.mark.skipif(not hasattr(os, "getresuid"), reason="saved Unix credentials required")
def test_ordinary_linux_guard_rejects_retained_uid_or_gid(monkeypatch):
    monkeypatch.setattr("mcp_warden.guard.os.getresuid", lambda: (1001, 1001, 1002))
    monkeypatch.setattr("mcp_warden.guard.os.getresgid", lambda: (2001, 2001, 2001))
    assert not _ordinary_posix_identity()
    monkeypatch.setattr("mcp_warden.guard.os.getresuid", lambda: (1001, 1001, 1001))
    monkeypatch.setattr("mcp_warden.guard.os.getresgid", lambda: (2001, 2002, 2002))
    assert not _ordinary_posix_identity()


@pytest.mark.skipif(os.name != "posix", reason="Unix credentials required")
def test_ordinary_guard_checks_effective_credentials_without_saved_id_api(monkeypatch):
    monkeypatch.delattr(os, "getresuid", raising=False)
    monkeypatch.setattr(os, "getuid", lambda: 1001)
    monkeypatch.setattr(os, "geteuid", lambda: 1002)
    assert not _ordinary_posix_identity()


def test_supervised_preflight_skips_legacy_incident_probe():
    class Client:
        def __init__(self):
            self.requests = []

        def request(self, request):
            self.requests.append(request)
            return {"ready": True}

    capture = object.__new__(LocalEvidenceCapture)
    capture.client = Client()
    capture.tenant = "unit"
    capture.containment = True
    capture.preflight(supervised=True)
    assert {request["action"] for request in capture.client.requests} == {"ready"}


def test_active_handoff_rechecks_original_enrollment_and_daemon_ticket():
    from unittest.mock import Mock

    from mcp_warden.guard_evidence import authorize_supervised_handoff
    from mcp_warden.guard_loop import GuardConfig, GuardState, StrictInspectionAbort

    capture = Mock(spec=LocalEvidenceCapture)
    state = GuardState(config=GuardConfig(supervised_launch=True), local_evidence=capture)
    with pytest.raises(StrictInspectionAbort):
        authorize_supervised_handoff(state)
    capture.supervised_preflight.assert_not_called()

    state.supervised_ticket = "1" * 64
    state.supervised_tool_uid = 1234
    state.supervised_launch_id = "a" * 32
    state.measured_zipapp_digest = "sha256:" + "b" * 64
    capture.supervised_preflight.return_value = state.supervised_ticket
    authorize_supervised_handoff(state)
    capture.supervised_preflight.assert_called_once_with(
        tool_uid=1234, launch_id=state.supervised_launch_id, artifact_digest=state.measured_zipapp_digest,
    )
    capture.supervised_preflight.return_value = "2" * 64
    with pytest.raises(StrictInspectionAbort):
        authorize_supervised_handoff(state)
    assert state.supervised_ticket == "1" * 64

    capture.supervised_preflight.side_effect = OSError("custodian unavailable")
    with pytest.raises(StrictInspectionAbort):
        authorize_supervised_handoff(state)
