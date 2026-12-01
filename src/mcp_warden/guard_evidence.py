"""Minimized capture at the Linux stdio handoff."""

from __future__ import annotations

import hmac
import json
import re
from pathlib import Path

from .evidence_vault_files import CATEGORIES, EvidenceVaultError


class LocalEvidenceCapture:
    def __init__(self, socket: Path, *, service_uid: int, tenant: str, containment: bool = False) -> None:
        import anyio

        from .evidence_key_service import LocalServiceClient

        if not hasattr(anyio, "wait_readable"):
            raise EvidenceVaultError("EVD-PLATFORM")
        self.client = LocalServiceClient(socket, service_uid=service_uid)
        self.tenant = tenant
        self.containment = containment

    def preflight(self, *, supervised: bool = False) -> None:
        for category in CATEGORIES:
            if self.client.request({"action": "ready", "tenant": self.tenant, "category": category}) != {"ready": True}:
                raise EvidenceVaultError("EVD-STORAGE")
        if self.containment and not supervised and self.client.request({
            "action": "incident-ready", "tenant": self.tenant, "category": "tool-result",
        }) != {"ready": True}:
            raise EvidenceVaultError("EVD-STORAGE")

    def capture(self, category: str, value: object, *, action: str = "capture") -> None:
        self._capture({"action": action, "tenant": self.tenant, "category": category}, value)

    def supervised_preflight(self, *, tool_uid: int, artifact_digest: str, launch_id: str) -> str:
        """Obtain the current ticket for this exact launch from the custodian."""
        outcome = self.client.request({
            "action": "quarantine-ready",
            "tenant": self.tenant,
            "category": "tool-result",
            "tool_uid": tool_uid,
            "artifact_digest": artifact_digest,
            "launch_id": launch_id,
        })
        if set(outcome) != {"ticket"} or type(outcome["ticket"]) is not str or not re.fullmatch(
            r"[0-9a-f]{64}", outcome["ticket"]
        ):
            raise EvidenceVaultError("EVD-STORAGE")
        return outcome["ticket"]

    def capture_supervised_incident(
        self,
        value: object,
        *,
        tool_uid: int,
        artifact_digest: str,
        launch_id: str,
        ticket: str,
    ) -> None:
        self._capture({
            "action": "supervised-incident",
            "tenant": self.tenant,
            "category": "tool-result",
            "tool_uid": tool_uid,
            "artifact_digest": artifact_digest,
            "launch_id": launch_id,
            "ticket": ticket,
        }, value)

    def _capture(self, request: dict[str, object], value: object) -> None:
        from .evidence_key_service import encode_payload

        data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")
        outcome = self.client.request({**request, "content": encode_payload(data)})
        if set(outcome) != {"object_id"} or type(outcome["object_id"]) is not str or not re.fullmatch(
            r"[0-9a-f]{32}", outcome["object_id"]
        ):
            raise EvidenceVaultError("EVD-STORAGE")


def evidence_abort(rpc_id=None):
    from .guard_loop import StrictInspectionAbort

    return StrictInspectionAbort(site="local-evidence", tool="?", exc_type="EvidenceUnavailable", rpc_id=rpc_id)


def authorize_supervised_handoff(state) -> None:
    """Recheck the original launch ticket before releasing a frame to either peer."""
    if not state.config.supervised_launch:
        return
    from .evidence_key_service import EvidenceKeyServiceError

    if (state.local_evidence is None or state.supervised_ticket is None
            or state.supervised_tool_uid is None or state.supervised_launch_id is None
            or state.measured_zipapp_digest is None):
        raise evidence_abort()
    try:
        current = state.local_evidence.supervised_preflight(
            tool_uid=state.supervised_tool_uid, artifact_digest=state.measured_zipapp_digest,
            launch_id=state.supervised_launch_id,
        )
    except (EvidenceKeyServiceError, ValueError, OSError):
        raise evidence_abort() from None
    if not hmac.compare_digest(current, state.supervised_ticket):
        raise evidence_abort()


def capture_request(state, frame) -> None:
    obj = _envelope(frame)
    method, rpc_id = obj.get("method"), obj.get("id")
    if method is not None and rpc_id is not None and (
        not _valid_id(rpc_id) or rpc_id in state.inflight or len(state.inflight) >= state.config.max_inflight
    ):
        raise evidence_abort()
    if method == "tools/call":
        params = obj.get("params", {})
        if not _valid_id(rpc_id) or type(params) is not dict or type(params.get("arguments", {})) is not dict:
            raise evidence_abort()
        _capture(state, "tool-arguments", params.get("arguments", {}), rpc_id)


def capture_result(state, frame) -> None:
    obj = _envelope(frame)
    if "method" in obj:
        if state.local_evidence.containment:
            raise evidence_abort()
        return
    rpc_id = obj.get("id")
    if not _valid_id(rpc_id) or rpc_id not in state.inflight:
        raise evidence_abort()
    is_tool_result = state.inflight[rpc_id] == "tools/call"
    if "error" in obj:
        if state.local_evidence.containment:
            raise evidence_abort(rpc_id)
        state.method_for(rpc_id)
        state.tool_for(rpc_id)
    elif is_tool_result:
        if state.local_evidence.containment:
            if set(obj) != {"jsonrpc", "id", "result"} or not _text_result(obj["result"]):
                raise evidence_abort(rpc_id)
        else:
            _capture(state, "tool-result", obj["result"], rpc_id)


def _text_result(value: object) -> bool:
    if type(value) is not dict or set(value) - {"content", "isError"}:
        return False
    content = value.get("content")
    return (
        type(value.get("isError", False)) is bool
        and type(content) is list
        and all(
            type(block) is dict and set(block) == {"type", "text"}
            and block["type"] == "text" and type(block["text"]) is str
            for block in content
        )
    )


def preserve_contained_result(state, result, block_findings, rpc_id) -> None:
    """Store clean results normally and atomically record exact blocked result evidence."""
    from .evidence_key_service import EvidenceKeyServiceError

    codes = sorted({finding.rule_id for finding in block_findings})
    if codes:
        incident = {"result": result, "finding_codes": codes}
        if state.config.supervised_launch:
            if None in (
                state.measured_zipapp_digest,
                state.supervised_launch_id,
                state.supervised_ticket,
                state.supervised_tool_uid,
            ):
                raise evidence_abort(rpc_id)
            try:
                state.local_evidence.capture_supervised_incident(
                    incident,
                    tool_uid=state.supervised_tool_uid,
                    artifact_digest=state.measured_zipapp_digest,
                    launch_id=state.supervised_launch_id,
                    ticket=state.supervised_ticket,
                )
            except (OSError, ValueError, EvidenceKeyServiceError, RecursionError):
                raise evidence_abort(rpc_id) from None
            raise evidence_abort(rpc_id)
        if state.measured_zipapp_digest is not None:
            incident["archive_measurement"] = {
                "profile": "linux-stdio-zipapp-v1", "artifact_digest": state.measured_zipapp_digest,
            }
        _capture(state, "tool-result", incident, rpc_id, action="incident")
        raise evidence_abort(rpc_id)
    _capture(state, "tool-result", result, rpc_id)


def _envelope(frame) -> dict:
    obj = frame.json
    if obj is None or obj.get("jsonrpc") != "2.0":
        raise evidence_abort()
    if "id" in obj and not _valid_id(obj["id"]):
        raise evidence_abort()
    if "method" in obj:
        if type(obj["method"]) is not str or not obj["method"] or "error" in obj or "result" in obj:
            raise evidence_abort()
    elif ("error" in obj) == ("result" in obj) or not _valid_id(obj.get("id")):
        raise evidence_abort()
    return obj


def _valid_id(value: object) -> bool:
    if type(value) is int:
        return abs(value) <= 2**53 - 1
    if type(value) is not str or not 1 <= len(value) <= 128:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

def _capture(state, category, value, rpc_id, *, action="capture") -> None:
    from .evidence_key_service import EvidenceKeyServiceError

    try:
        state.local_evidence.capture(category, value, action=action)
    except (OSError, ValueError, EvidenceKeyServiceError, RecursionError):
        raise evidence_abort(rpc_id) from None
