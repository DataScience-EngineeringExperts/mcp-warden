"""Offline, scope-bound capability approval through the public trust CLI."""

import json
import time

import pytest
from typer.testing import CliRunner

from mcp_warden.artifact_payload import ArtifactTrustError, canonical_artifact_payload
from mcp_warden.artifact_trust import canonical_roots_bytes, roots_digest
from mcp_warden.capability_review import check_baseline_context, project_human_review
from mcp_warden.cli import app
from mcp_warden.decision_models import ArtifactKindV1
from tests.test_artifact_trust import trust_fixture
from tests.test_capability_review import digest, evidence, parse, payload

KIND = ArtifactKindV1.CAPABILITY_BASELINE


def draft():
    declared, observed = [evidence("1")], [evidence("2")]
    return {
        "schema_version": 1,
        "review_id": project_human_review(parse(declared, observed))["rows"][0]["review_id"],
        "evidence": payload(declared, observed),
        "context": {
            "user_digest": digest("3"), "agent_digest": digest("4"), "device_digest": digest("5"),
            "bundle_identity_digest": digest("a"), "policy_digest": digest("6"),
        },
        "not_before": 100, "expires_at": 200,
    }


def encoded(value):
    return json.dumps(value).encode()


def test_external_signature_and_current_context(tmp_path):
    private, root, _ = trust_fixture((KIND,))
    obj = draft()
    now = int(time.time())
    obj.update(not_before=now - 60, expires_at=now + 3600)
    source, canonical, frame, roots, sig, ev, ctx = [
        tmp_path / name for name in ("draft", "canonical", "frame", "roots", "signature", "evidence", "context")
    ]
    source.write_bytes(encoded(obj))
    roots.write_bytes(canonical_roots_bytes((root,)))
    ev.write_bytes(encoded(obj["evidence"]))
    ctx.write_bytes(encoded(obj["context"]))
    runner = CliRunner()
    prepare = runner.invoke(app, [
        "trust", "prepare", KIND.value, str(source), "--signer", root.signer_identity,
        "--canonical-out", str(canonical), "--signing-out", str(frame),
    ])
    assert prepare.exit_code == 0, prepare.output
    sig.write_bytes(private.sign(frame.read_bytes()))
    check = ["trust", "verify", KIND.value, str(canonical), "--roots", str(roots),
             "--roots-digest", roots_digest((root,)), "--signer", root.signer_identity,
             "--signature", str(sig)]
    assert json.loads(runner.invoke(app, check).output)["status"] == "signature-verified"
    check += ["--current-context", str(ctx), "--current-evidence", str(ev)]
    verified = runner.invoke(app, check)
    assert verified.exit_code == 0, verified.output
    assert json.loads(verified.output)["status"] == "baseline-matches-current-context"
    # An additional conflicting observation for that operation invalidates the review.
    ev.write_bytes(encoded(payload([evidence("1")], [evidence("2"), evidence("7", identity="c")])))
    refused = runner.invoke(app, check)
    assert refused.exit_code == 2 and "CAP-BASELINE-CONTEXT" in refused.output
    ev.write_bytes(encoded(obj["evidence"]))

    # The updated independent roots pin removes this key's baseline role.
    from mcp_warden.artifact_trust import TrustedArtifactKeyV1

    revoked = TrustedArtifactKeyV1(root.public_key, (ArtifactKindV1.POLICY,))
    roots.write_bytes(canonical_roots_bytes((revoked,)))
    check[check.index("--roots-digest") + 1] = roots_digest((revoked,))
    refused = runner.invoke(app, check)
    assert refused.exit_code == 2 and "TRUST-SIGNATURE-INVALID" in refused.output


@pytest.mark.parametrize("change", ["device_digest", "agent_digest", "user_digest", "policy_digest", "bundle_identity_digest"])
def test_current_context_drift_and_validity_bounds(change):
    obj = draft()
    artifact = canonical_artifact_payload(KIND, encoded(obj))
    args = dict(evidence=encoded(obj["evidence"]), context=encoded(obj["context"]))
    check_baseline_context(artifact, **args, now=100)
    for now in (99, 200):
        with pytest.raises(ArtifactTrustError):
            check_baseline_context(artifact, **args, now=now)
    args["context"] = encoded({**obj["context"], change: digest("f")})
    with pytest.raises(ArtifactTrustError):
        check_baseline_context(artifact, **args, now=100)


@pytest.mark.parametrize("change", ["missing-observation", "extra-operation", "review-id", "bundle", "empty-interval"])
def test_prepare_refuses_ineligible_or_unselected_approval(change):
    obj = draft()
    if change == "missing-observation":
        obj["evidence"]["observations"].clear()
    elif change == "extra-operation":
        obj["evidence"]["observations"].append(evidence("8", operation="different"))
    elif change == "review-id":
        obj["review_id"] = digest("f")
    elif change == "bundle":
        obj["context"]["bundle_identity_digest"] = digest("f")
    else:
        obj["expires_at"] = obj["not_before"]
    with pytest.raises(ArtifactTrustError):
        canonical_artifact_payload(KIND, encoded(obj))
