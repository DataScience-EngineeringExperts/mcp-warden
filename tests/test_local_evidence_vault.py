"""Synthetic local custody tests, including the two sides of the commit boundary."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux local evidence vault")

if sys.platform == "linux":
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from mcp_warden import evidence_vault
    from mcp_warden.evidence_key_service import (
        EvidenceKeyServiceError,
        LocalKeyAccess,
        _Deployment,
        _Grant,
        _Keyring,
        decode_payload,
        encode_payload,
    )
    from mcp_warden.evidence_vault import LocalEvidenceVault, initialize_vault


class _Access:
    def __init__(self):
        self.peer_uid = 41234
        grants = {
            _Grant(self.peer_uid, tenant, category, action, role, purpose)
            for tenant in ("fixture", "different")
            for category in ("tool-arguments", "tool-result")
            for action, role, purpose in (
                ("capture", "recorder", "evidence-capture"), ("read", "reviewer", "test-review"),
                ("incident", "recorder", "evidence-capture"),
                ("incident-summary", "reviewer", "test-review"),
                ("audit", "reviewer", "test-review"), ("export", "reviewer", "test-review"),
                ("hold", "custodian", "test-hold"), ("release", "custodian", "test-hold"),
                ("delete", "custodian", "test-delete"),
            )
        }
        # Production receives this clock from the custodian; tests control it
        # independently of the Linux wall clock and keep production auth/AEAD.
        self.clock = 1700000000
        self.access = LocalKeyAccess(
            self.peer_uid, frozenset(grants), _Keyring("key", {"key": AESGCM(AESGCM.generate_key(256))}),
        )

    def authorize(self, **scope):
        self.access.authorize(**scope)
        return datetime.fromtimestamp(self.clock, UTC)

    def encrypt(self, **scope):
        return self.access.encrypt(**scope)

    def decrypt(self, **scope):
        return self.access.decrypt(**scope)


class _SupervisedAccess(_Access):
    def __init__(self):
        super().__init__()
        deployment = _Deployment(
            "fixture", "blue", self.peer_uid, self.peer_uid + 1, "sha256:" + "a" * 64,
        )
        self.access = LocalKeyAccess(
            self.peer_uid, self.access._grants, self.access._keyring,
            {("fixture", self.peer_uid): deployment}, b"x" * 32, 123,
        )

    def supervised_ticket(self, **scope):
        return self.access.supervised_ticket(**scope)

    def supervised_binding(self, **scope):
        return self.access.supervised_binding(**scope)


def _dispatch(vault, access, action, *, category="tool-result", tenant="fixture", **fields):
    return vault.dispatch(dict(action=action, tenant=tenant, category=category, **fields), access)


@pytest.fixture
def store(tmp_path: Path) -> Path:
    directory = tmp_path / "vault"
    directory.mkdir(mode=0o700)
    initialize_vault(directory)
    return directory


def test_scope_retention_hold_and_minimized_audit(store):
    access = _Access()
    content = b'{"text":"SYNTHETIC-PAYLOAD-a18e6283b587"}'
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        first = _dispatch(vault, access, "capture", content=encode_payload(content))["object_id"]
        second = _dispatch(vault, access, "capture", content=encode_payload(content))["object_id"]
        assert first != second
        assert content not in (store / "vault.sqlite").read_bytes()
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", purpose="unapproved", object_id=first)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", tenant="different", purpose="test-review", object_id=first)
        _dispatch(vault, access, "hold", purpose="test-hold", object_id=first)
        access.clock += 11
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", purpose="test-review", object_id=second)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "delete", purpose="test-delete", object_id=first)
        read = _dispatch(vault, access, "read", purpose="test-review", object_id=first)
        assert decode_payload(read["content"]) == content
        _dispatch(vault, access, "release", purpose="test-hold", object_id=first)
        _dispatch(vault, access, "delete", purpose="test-delete", object_id=first)
        output = _dispatch(vault, access, "audit", purpose="test-review", after=0)
        assert [row["event"]["action"] for row in output["receipts"]] == [
            "capture", "capture", "hold", "read", "release", "delete",
        ]
        assert b"SYNTHETIC" not in json.dumps(output).encode()

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", purpose="test-review", object_id=first)
        access.clock -= 30
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "capture", content=encode_payload(content))


def test_supervised_incident_enriches_only_service_enrollment(store):
    access = _SupervisedAccess()
    artifact_digest = "sha256:" + "a" * 64
    launch_id = "1" * 32
    content = {"result": {"content": []}, "finding_codes": ["WRD-RES-FIXTURE"]}
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        ticket = _dispatch(
            vault, access, "supervised-ready", tool_uid=access.peer_uid + 1,
            artifact_digest=artifact_digest, launch_id=launch_id,
        )["ticket"]
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(
                vault, access, "supervised-incident", tool_uid=access.peer_uid + 1,
                artifact_digest=artifact_digest, launch_id="2" * 32, ticket=ticket,
                content=encode_payload(json.dumps(content).encode()),
            )
        object.__setattr__(access.access, "_ticket_key", b"y" * 32)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(
                vault, access, "supervised-incident", tool_uid=access.peer_uid + 1,
                artifact_digest=artifact_digest, launch_id=launch_id, ticket=ticket,
                content=encode_payload(json.dumps(content).encode()),
            )
        ticket = _dispatch(
            vault, access, "supervised-ready", tool_uid=access.peer_uid + 1,
            artifact_digest=artifact_digest, launch_id=launch_id,
        )["ticket"]
        object_id = _dispatch(
            vault, access, "supervised-incident", tool_uid=access.peer_uid + 1,
            artifact_digest=artifact_digest, launch_id=launch_id, ticket=ticket,
            content=encode_payload(json.dumps(content).encode()),
        )["object_id"]
        assert object_id != ticket[:32]
        audit = _dispatch(vault, access, "audit", purpose="test-review", after=0)
        audit_bytes = json.dumps(audit).encode()
        assert ticket.encode() not in audit_bytes and launch_id.encode() not in audit_bytes
        exported = _dispatch(vault, access, "export", purpose="test-review", object_id=object_id)
        assert json.loads(decode_payload(exported["content"])) == {
            **content,
            "deployment_binding": {
                "tenant": "fixture", "deployment_id": "blue", "artifact_digest": artifact_digest,
                "profile": "linux-supervised-zipapp-v1", "launch_id": launch_id,
            },
        }
        assert _dispatch(vault, access, "incident-summary", purpose="test-review", object_id=object_id)["summary"]["disposition"] == "reported-withheld"
        access.clock += 11
        _dispatch(vault, access, "delete", purpose="test-delete", object_id=object_id)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(
                vault, access, "supervised-incident", tool_uid=access.peer_uid + 1,
                artifact_digest=artifact_digest, launch_id=launch_id, ticket=ticket,
                content=encode_payload(json.dumps(content).encode()),
            )


def test_historical_supervised_incident_keeps_its_original_admission_semantics(store):
    from mcp_warden.cli_evidence import _validate_audit

    access = _SupervisedAccess()
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        # Persist the version 1 record written by the attribution-only release.
        vault._capture(access, "fixture", "tool-result", b"{}", action="supervised-incident",
                       authorization_action="incident")
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        audit = _dispatch(vault, access, "audit", purpose="test-review", after=0)
        _validate_audit(audit, tenant="fixture", category="tool-result")
        assert "quarantine_ref" not in audit["receipts"][0]["event"]
        assert _dispatch(vault, access, "quarantine-ready", tool_uid=access.peer_uid + 1,
                         artifact_digest="sha256:" + "a" * 64, launch_id="a" * 32)["ticket"]


def test_quarantine_survives_disposition_restart_and_digest_rotation(store):
    from dataclasses import replace

    access = _SupervisedAccess()
    original = access.access._deployments[("fixture", access.peer_uid)]
    scope = dict(tool_uid=original.tool_uid, artifact_digest=original.artifact_digest, launch_id="a" * 32)
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        ticket = _dispatch(vault, access, "quarantine-ready", **scope)["ticket"]
        incident = _dispatch(vault, access, "supervised-incident", **scope, ticket=ticket,
                             content=encode_payload(b'{"result":{},"finding_codes":[]}'))
        for action in ("supervised-ready", "quarantine-ready"):
            with pytest.raises(EvidenceKeyServiceError):
                _dispatch(vault, access, action, **{**scope, "launch_id": "b" * 32})
        access.clock += 11
        _dispatch(vault, access, "delete", purpose="test-delete", object_id=incident["object_id"])

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        digest = "sha256:" + "c" * 64
        replacement = replace(original, artifact_digest=digest)
        access.access._deployments[("fixture", access.peer_uid)] = replacement
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "quarantine-ready", **{**scope, "artifact_digest": digest})
        access.access._deployments[("different", access.peer_uid)] = replace(original, tenant="different")
        assert _dispatch(vault, access, "quarantine-ready", tenant="different", **scope)["ticket"]


@pytest.mark.parametrize("committed", [False, True])
def test_supervised_quarantine_recovers_with_its_incident(store, monkeypatch, committed):
    access = _SupervisedAccess()
    scope = dict(tool_uid=access.peer_uid + 1, artifact_digest="sha256:" + "a" * 64, launch_id="1" * 32)
    write_floor = evidence_vault.write_floor

    def interrupted_floor(path, head, pending=None):
        if pending is None and committed:
            raise OSError("interrupted after SQLite commit")
        write_floor(path, head, pending)
        if pending is not None and not committed:
            raise OSError("interrupted before SQLite commit")

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        ticket = _dispatch(vault, access, "quarantine-ready", **scope)["ticket"]
        with monkeypatch.context() as patch:
            patch.setattr(evidence_vault, "write_floor", interrupted_floor)
            with pytest.raises(EvidenceKeyServiceError):
                _dispatch(vault, access, "supervised-incident", **scope, ticket=ticket,
                          content=encode_payload(b'{"result":{},"finding_codes":[]}'))
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "quarantine-ready", **scope)

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        rows = _dispatch(vault, access, "audit", after=0, purpose="test-review")["receipts"]
        assert len(rows) == int(committed)
        if committed:
            with pytest.raises(EvidenceKeyServiceError):
                _dispatch(vault, access, "quarantine-ready", **scope)
        else:
            assert _dispatch(vault, access, "quarantine-ready", **scope)["ticket"]


@pytest.mark.parametrize("after_db_commit", [False, True])
@pytest.mark.parametrize("action", ["capture", "incident"])
def test_floor_recovers_interrupted_commit_without_acknowledgement(store, monkeypatch, after_db_commit, action):
    access = _Access()
    original = evidence_vault.write_floor

    def interrupt(path, head, pending=None):
        if (pending is None) == after_db_commit:
            raise OSError("synthetic fault at durable boundary")
        original(path, head, pending)

    # Before-commit failure is injected after the prepared floor was written.
    def fail_after_prepare(path, head, pending=None):
        original(path, head, pending)
        if pending is not None:
            raise OSError("synthetic interruption before DB commit")

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        monkeypatch.setattr(evidence_vault, "write_floor", interrupt if after_db_commit else fail_after_prepare)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, action, content=encode_payload(b'{"text":"synthetic"}'))
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "ready")
    monkeypatch.setattr(evidence_vault, "write_floor", original)
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        output = _dispatch(vault, access, "audit", purpose="test-review", after=0)
        assert [receipt["event"]["action"] for receipt in output["receipts"]] == [action] * after_db_commit
        assert vault._db.execute("SELECT count(*) FROM evidence").fetchone() == (int(after_db_commit),)


def test_floor_refuses_rollback_and_unsafe_database_modes(store):
    access = _Access()
    database = store / "vault.sqlite"
    snapshot = database.read_bytes()
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        _dispatch(vault, access, "capture", content=encode_payload(b'{"text":"synthetic"}'))
    database.chmod(0o644)
    with pytest.raises(evidence_vault.EvidenceVaultError):
        with LocalEvidenceVault(store, retention_seconds=10):
            pytest.fail("insecure vault opened")
    database.chmod(0o600)
    database.write_bytes(snapshot)
    with pytest.raises(evidence_vault.EvidenceVaultError, match="EVD-FLOOR"):
        with LocalEvidenceVault(store, retention_seconds=10):
            pytest.fail("rolled-back vault opened")


def test_swap_and_read_commit_failure_never_return_raw(store, monkeypatch):
    access = _Access()
    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        first = _dispatch(vault, access, "capture", content=encode_payload(b'{"text":"first"}'))["object_id"]
        second = _dispatch(vault, access, "capture", content=encode_payload(b'{"text":"second"}'))["object_id"]
    with sqlite3.connect(store / "vault.sqlite") as db:
        ciphertext, = db.execute("SELECT ciphertext FROM evidence WHERE object_id=?", (first,)).fetchone()
        db.execute("UPDATE evidence SET ciphertext=? WHERE object_id=?", (ciphertext, second))

    with LocalEvidenceVault(store, retention_seconds=10) as vault:
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", purpose="test-review", object_id=second)
        def fail_audit_write(*_):
            raise OSError("synthetic audit write failure")

        monkeypatch.setattr(evidence_vault, "write_floor", fail_audit_write)
        with pytest.raises(EvidenceKeyServiceError):
            _dispatch(vault, access, "read", purpose="test-review", object_id=first)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wire",
    [
        b'{"jsonrpc":"2.0","method":"other","method":"tools/call"}\n',
        b'{"jsonrpc":"2.0","params":{"arg":1,"arg":2}}\n',
        b'{"jsonrpc":"2.0","params":{"arg":1e999}}\n',
        b'{"jsonrpc":"2.0","params":{"arg":1}}',
        b'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
        b'Content-Length: 2\r\n Content-Length: 2\r\n\r\n{}',
    ],
)
async def test_protected_framing_rejects_ambiguous_or_partial_bytes(wire):
    from mcp_warden.framing import FrameReader

    parts = iter((wire, b""))

    async def receive():
        return next(parts)

    frame = await FrameReader(receive, 4096, strict_evidence=True).read_frame()
    assert frame.json is None
    assert frame.raw == b""


def test_summary_verifier_rejects_replacement_key_and_duplicate_fields():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from mcp_warden.evidence_summary import parse_summary, signed_summary, verify_summary

    signer = Ed25519PrivateKey.generate()
    artifact = signed_summary(signer, captures=5, reviews=0, deletions=100)
    enrolled = signer.public_key().public_bytes_raw().hex()
    verify_summary(artifact, enrolled)
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(evidence_vault.EvidenceVaultError):
        verify_summary(artifact, other)
    duplicate = json.dumps(artifact).replace('"schema_version": 1', '"schema_version": 2, "schema_version": 1')
    with pytest.raises(evidence_vault.EvidenceVaultError):
        parse_summary(duplicate.encode())
    artifact["summary"]["capture_count_band"] = "10-99"
    with pytest.raises(evidence_vault.EvidenceVaultError):
        verify_summary(artifact, enrolled)


@pytest.mark.asyncio
async def test_containment_pipe_writes_are_cancellable_without_client_drain():
    import errno
    import os

    import anyio

    from mcp_warden.guard_io import wrap_send

    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(write_fd, "wb", buffering=0) as stream:
            os.set_blocking(write_fd, False)
            while True:
                try:
                    stream.write(b"x" * 4096)
                    os.write(write_fd, b"x" * 4096)
                except BlockingIOError as error:
                    assert error.errno == errno.EAGAIN
                    break
            os.set_blocking(write_fd, True)
            output = wrap_send(stream, cancellable_fd=True)
            with anyio.move_on_after(0.05) as deadline:
                await output.send(b"generic diagnostic")
            assert deadline.cancel_called
            assert os.get_blocking(write_fd)
    finally:
        os.close(read_fd)


@pytest.mark.parametrize("measured", [True, False])
def test_incident_uses_session_measurement_and_preserves_legacy_shape(measured):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from mcp_warden.guard_evidence import preserve_contained_result
    from mcp_warden.guard_loop import GuardConfig, GuardState, StrictInspectionAbort

    recorder = Mock()
    state = GuardState(GuardConfig(stdio_zipapp_sha256="sha256:" + "0" * 64), local_evidence=recorder)
    digest = "sha256:" + "1" * 64
    if measured:
        state.measured_zipapp_digest = digest
    result = {"content": [{"type": "text", "text": "fixture"}]}
    expected = {"result": result, "finding_codes": ["fixture-rule"]}
    if measured:
        expected["archive_measurement"] = {"profile": "linux-stdio-zipapp-v1", "artifact_digest": digest}
    with pytest.raises(StrictInspectionAbort):
        preserve_contained_result(state, result, [SimpleNamespace(rule_id="fixture-rule")], 3)
    recorder.capture.assert_called_once_with("tool-result", expected, action="incident")
    recorder.reset_mock()
    preserve_contained_result(state, result, [], 4)
    recorder.capture.assert_called_once_with("tool-result", result, action="capture")
