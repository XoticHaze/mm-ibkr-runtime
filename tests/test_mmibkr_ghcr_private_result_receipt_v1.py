"""Brokerless, synthetic exact receipt fixtures. No transport or credentials."""
import copy
import json
import unittest
from datetime import datetime, timezone

from scripts import mmibkr_ghcr_private_result_receipt_v1 as app
# Exact existing CC canonical codec and guard must be available on the test
# path; missing shared source fails rather than silently bypassing crypto.
from scripts.opaque_bidirectional_capsule_p256_aesgcm_v1 import (
    generate_keypair, open_capsule, seal,
)
from scripts.opaque_capsule_publication_guard_v1 import audit_bytes

NOW = datetime(2026, 12, 25, 2, 0, tzinfo=timezone.utc)


class PrivateReceiptTests(unittest.TestCase):
    def fixture(self, role="BOT"):
        private, public, key_id = generate_keypair()
        binding = dict(
            publisher_repository=app.REPO, publisher_workflow_ref=app.WF,
            publisher_workflow_sha="a"*40, run_id="123456789",
            run_attempt="1", campaign_id="fixture-campaign",
            candidate_blob="b"*40, role=role, package_id=77,
            target_registry=app.BOT if role=="BOT" else "ghcr.io/xotichaze/fixture-gateway",
            source_sha="c"*40, source_archive_sha256="d"*64,
            gateway_context_sha256=None if role=="BOT" else "e"*64,
        )
        grant=dict(binding, schema=app.GRANT_SCHEMA,
                   recipient_public_b64=public, recipient_key_id=key_id,
                   result_not_after="2026-12-25T03:00:00Z")
        observed=dict(binding, immutable_digest="sha256:"+"f"*64,
                      platform="linux/arm64", package_visibility="private",
                      direct_registry_readback_verified=True,
                      exact_source_attestation_verified=True,
                      publication_only=True, broker_mutation=False, runtime_authority=False)
        return private,grant,observed

    def test_both_roles_real_shared_codec_roundtrip_and_no_private_fields(self):
        for role in ("BOT","GATEWAY"):
            with self.subTest(role=role):
                private,g,o=self.fixture(role)
                raw=app.seal_private_result(g,o,canonical_seal=seal,canonical_audit=audit_bytes,now=NOW)
                self.assertTrue(audit_bytes(raw,expected_direction="result"))
                for field in ("private_result_only","source_sha","candidate_blob",
                              "immutable_digest","target_registry","campaign_id","package_id"):
                    self.assertNotIn(field.encode(),raw)
                payload=json.loads(open_capsule(json.loads(raw),recipient_private_b64=private,
                                               expected_run_id=g["run_id"],expected_direction="result"))
                self.assertEqual(payload["role"],role)
                self.assertEqual(payload["immutable_digest"],o["immutable_digest"])
                self.assertFalse(payload["runtime_authority"])
                self.assertTrue(payload["direct_registry_readback_verified"])
                other,_,_=self.fixture(role)
                with self.assertRaises(RuntimeError):
                    open_capsule(json.loads(raw),recipient_private_b64=other,
                                 expected_run_id=g["run_id"],expected_direction="result")
                with self.assertRaises(RuntimeError):
                    open_capsule(json.loads(raw),recipient_private_b64=private,
                                 expected_run_id="987654321",expected_direction="result")

    def test_exact_binding_and_private_package_rejected(self):
        _,g,o=self.fixture()
        for k,v in (("package_id",78),("role","GATEWAY"),("run_id","987654321"),
                    ("run_attempt","2"),("source_sha","d"*40),("campaign_id","other-campaign"),
                    ("candidate_blob","f"*40),("publisher_workflow_sha","e"*40),
                    ("source_archive_sha256","a"*64),("target_registry","ghcr.io/xotichaze/wrong"),
                    ("package_visibility","public"),("platform","linux/amd64"),
                    ("immutable_digest","latest"),("direct_registry_readback_verified",False),
                    ("exact_source_attestation_verified",False),("broker_mutation",True),
                    ("runtime_authority",True),("publication_only",False)):
            with self.subTest(k=k),self.assertRaises(ValueError):
                app.build_private_result(g,dict(o,**{k:v}),now=NOW)
        with self.assertRaises(ValueError):
            app.build_private_result(g,dict(o,price=123),now=NOW)

    def test_gateway_context_and_recipient_scope_rejected(self):
        _,g,o=self.fixture("GATEWAY")
        with self.assertRaises(ValueError):
            app.build_private_result(g,dict(o,gateway_context_sha256="f"*64),now=NOW)
        for k,v in (("recipient_key_id","sha256:"+"a"*64),
                    ("result_not_after","2026-12-25T01:00:00Z"),
                    ("result_not_after","2026-12-26T00:00:00Z")):
            with self.subTest(k=k),self.assertRaises(ValueError):
                app.build_private_result(dict(g,**{k:v}),o,now=NOW)

    def test_bad_public_envelope_rejected(self):
        _,g,o=self.fixture()
        def wrong(*args,**kwargs):
            envelope=seal(*args,**kwargs)
            envelope["private_source_sha"]=o["source_sha"]
            return envelope
        with self.assertRaisesRegex(ValueError,"result_publication_guard"):
            app.seal_private_result(g,o,canonical_seal=wrong,canonical_audit=audit_bytes,now=NOW)


    def test_private_consumer_requires_independent_exact_manifest_readback(self):
        _,g,o=self.fixture("GATEWAY")
        payload=app.build_private_result(g,o,now=NOW)
        own={k:o[k] for k in ("role","package_id","target_registry","immutable_digest",
                                       "platform","package_visibility")}
        own["direct_manifest_readback_verified"]=True
        self.assertTrue(app.accept_private_result(g,payload,own,accepted_at=NOW)["registry_digest_verified"])
        with self.assertRaises(ValueError):
            app.accept_private_result(g,payload,dict(own,immutable_digest="sha256:"+"0"*64),accepted_at=NOW)
        with self.assertRaises(ValueError):
            app.accept_private_result(g,payload,dict(own,direct_manifest_readback_verified=False),accepted_at=NOW)
        with self.assertRaises(ValueError):
            app.accept_private_result(g,dict(payload,recipient_key_id="sha256:"+"0"*64),own,accepted_at=NOW)
