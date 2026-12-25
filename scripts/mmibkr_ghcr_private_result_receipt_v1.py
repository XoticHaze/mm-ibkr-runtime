"""Private, image-only result mapper for the incumbent opaque GHCR publisher.

No publishing, credential reads, filesystem writes, or source/role admission.
A caller must first obtain the independently admitted per-run recipient and
role binding from Fleet, and the actual direct immutable registry readback.
The canonical capsule/guard come from the existing reviewed CC implementation;
this module deliberately does not implement cryptography or a new transport.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import re

SCHEMA = "mmibkr.pi_opaque_image_private_result.v1"
GRANT_SCHEMA = "mmibkr.pi_opaque_image_result_recipient.v1"
WF = "XoticHaze/mm-ibkr-runtime/.github/workflows/mmibkr-ghcr-opaque-publish-r1.yml@refs/heads/main"
REPO = "XoticHaze/mm-ibkr-runtime"
BOT = "ghcr.io/xotichaze/mmibkr-pi-canonical-private-20261030"
HEX40 = re.compile(r"^[a-f0-9]{40}$")
HEX64 = re.compile(r"^[a-f0-9]{64}$")
RUN = re.compile(r"^[0-9]{8,20}$")
ATTEMPT = re.compile(r"^[1-9][0-9]{0,3}$")
CAMPAIGN = re.compile(r"^[A-Za-z0-9_.:-]{8,100}$")
REGISTRY = re.compile(r"^ghcr\.io/xotichaze/[a-z0-9][a-z0-9._-]{0,90}$")
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
BINDING = {
    "publisher_repository", "publisher_workflow_ref", "publisher_workflow_sha",
    "run_id", "run_attempt", "campaign_id", "candidate_blob", "role",
    "package_id", "target_registry", "source_sha", "source_archive_sha256",
    "gateway_context_sha256",
}
GRANT_FIELDS = BINDING | {
    "schema", "recipient_public_b64", "recipient_key_id", "result_not_after",
}
OBSERVED_FIELDS = BINDING | {
    "immutable_digest", "platform", "package_visibility",
    "direct_registry_readback_verified", "exact_source_attestation_verified",
    "publication_only", "broker_mutation", "runtime_authority",
}


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _binding_valid(doc):
    role = doc.get("role")
    registry = doc.get("target_registry")
    return (
        doc.get("publisher_repository") == REPO
        and doc.get("publisher_workflow_ref") == WF
        and _matches(HEX40, doc.get("publisher_workflow_sha"))
        and _matches(RUN, doc.get("run_id"))
        and _matches(ATTEMPT, doc.get("run_attempt"))
        and _matches(CAMPAIGN, doc.get("campaign_id"))
        and _matches(HEX40, doc.get("candidate_blob"))
        and type(doc.get("package_id")) is int and doc["package_id"] > 0
        and _matches(REGISTRY, registry)
        and _matches(HEX40, doc.get("source_sha"))
        and _matches(HEX64, doc.get("source_archive_sha256"))
        and (
            (role == "BOT" and registry == BOT and doc.get("gateway_context_sha256") is None)
            or (role == "GATEWAY" and registry != BOT
                and _matches(HEX64, doc.get("gateway_context_sha256")))
        )
    )


def build_private_result(grant, observed, *, now=None):
    """Map exact verified runner readback; do not treat this as admission."""
    _require(type(grant) is dict and set(grant) == GRANT_FIELDS
             and grant["schema"] == GRANT_SCHEMA and _binding_valid(grant),
             "result_recipient_grant_shape")
    _require(type(observed) is dict and set(observed) == OBSERVED_FIELDS
             and _binding_valid(observed), "result_observed_shape")
    _require(all(grant[k] == observed[k] for k in BINDING), "result_binding_mismatch")
    _require(observed["platform"] == "linux/arm64"
             and observed["package_visibility"] == "private"
             and _matches(DIGEST, observed["immutable_digest"])
             and observed["direct_registry_readback_verified"] is True
             and observed["exact_source_attestation_verified"] is True
             and observed["publication_only"] is True
             and observed["broker_mutation"] is False
             and observed["runtime_authority"] is False, "result_verification_required")
    try:
        expiry = datetime.fromisoformat(grant["result_not_after"].replace("Z", "+00:00"))
        current = now or datetime.now(timezone.utc)
        # Result return is a separate, bounded window, not build authority.
        age = (expiry - current).total_seconds()
        _require(expiry.utcoffset().total_seconds() == 0 and 0 < age <= 7200,
                 "result_recipient_window")
        public = base64.b64decode(grant["recipient_public_b64"], validate=True)
        _require(len(public) == 33 and public[0] in (2, 3)
                 and grant["recipient_key_id"] == "sha256:" + hashlib.sha256(public).hexdigest(),
                 "result_recipient_identity")
    except (AttributeError, ValueError, TypeError, OverflowError):
        raise ValueError("result_recipient_rejected") from None
    return {
        "schema": SCHEMA, **observed,
        "recipient_key_id": grant["recipient_key_id"],
        "result_not_after": grant["result_not_after"],
        "private_result_only": True,
    }


def seal_private_result(grant, observed, *, canonical_seal, canonical_audit, now=None):
    """Use the pinned existing CC P256 capsule + publication guard, no egress.

    The actual publisher must import the admitted canonical source, not a
    caller-provided routine; injection here allows exact cross-repo fixture tests.
    The resulting ciphertext is not itself a private-custody acknowledgement.
    """
    payload = build_private_result(grant, observed, now=now)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope = canonical_seal(
        raw, recipient_public_b64=grant["recipient_public_b64"],
        run_id=grant["run_id"], direction="result",
    )
    encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _require(envelope.get("recipient_key_id") == grant["recipient_key_id"]
             and canonical_audit(encoded, expected_direction="result") is True,
             "result_publication_guard")
    return encoded


def accept_private_result(grant, plaintext, independent_readback, *, accepted_at):
    """Private consumer only: require exact decrypted contract + independent registry evidence.

    The independent observation must come from the admitted private reader,
    not the publisher response. This validator performs no registry request
    and cannot confer reader or sink authority.
    """
    _require(type(plaintext) is dict and set(plaintext) == OBSERVED_FIELDS | {
        "schema", "recipient_key_id", "result_not_after", "private_result_only"
    }, "private_result_shape")
    _require(isinstance(accepted_at, datetime) and accepted_at.tzinfo is not None,
             "private_result_sink_timestamp_required")
    observed = {k: plaintext[k] for k in OBSERVED_FIELDS}
    # Use the independently observed sink acceptance time, not consumer clock.
    # Byte-equivalent frozen typed content, including exact recipient expiry.
    _require(plaintext == build_private_result(grant, observed, now=accepted_at),
             "private_result_content_mismatch")
    fields = {"role", "package_id", "target_registry", "immutable_digest",
              "platform", "package_visibility", "direct_manifest_readback_verified"}
    _require(type(independent_readback) is dict and set(independent_readback) == fields
             and independent_readback["direct_manifest_readback_verified"] is True
             and all(independent_readback[k] == observed[k] for k in fields
                     if k != "direct_manifest_readback_verified"),
             "private_result_independent_readback_required")
    _require(type(independent_readback["package_id"]) is int,
             "private_result_independent_package_identity")
    return {"private_result_verified": True, "registry_digest_verified": True,
            "runtime_authority": False, "broker_mutation": False}
