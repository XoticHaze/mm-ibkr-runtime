"""Public contract for existing GHCR publisher opaque Pi extension.

Only synthetic source IDs; no private source, token or registry mutation.
"""
import ast
from contextlib import redirect_stdout
import io
import re
import json
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch
from scripts import mmibkr_ghcr_opaque_publish_v1 as app


class _Response:
    def __init__(self, body):
        self.body = io.BytesIO(json.dumps(body).encode())
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self, size=-1):
        return self.body.read(size)


class OpaquePublisherSourceTests(unittest.TestCase):
    def test_exact_brokerless_six_suite_contract(self):
        self.assertEqual(len(app.NATIVE), 6)
        self.assertEqual(len(set(app.NATIVE)), 6)
        self.assertIn("test_selected_runtime_live_execution_ledger_v1", app.NATIVE)
        self.assertIn("test_pi_root_external_baseline_owner_epoch_20261106", app.NATIVE)
        self.assertIn("count<1:sys.exit(81)", app.NATIVE_RUNNER)
        self.assertIn("result.testsRun!=count", app.NATIVE_RUNNER)

    def test_exact_workflow_script_entrypoint_imports_cleanly(self):
        # Real launch form used on ubuntu ARM64. It must reject the event,
        # rather than fail importing scripts before reaching the safety guard.
        import subprocess
        import sys
        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch")
        proc = subprocess.run(
            [sys.executable, "scripts/mmibkr_ghcr_opaque_publish_v1.py"],
            cwd=root, env=env, text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("PI_GHCR_HELD_STAGE=TRIGGER_NOT_PUSH", proc.stdout)
        self.assertNotIn("ModuleNotFoundError", proc.stderr)

    def test_wrong_github_event_does_not_touch_secrets_or_docker(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch"}, clear=True):
            with self.assertRaises(app.Held) as cm:
                app.publish()
        self.assertEqual(cm.exception.stage, "TRIGGER_NOT_PUSH")

    def test_nonfirst_attempt_cannot_reach_source_or_registry(self):
        for attempt in (None, "", "0", "2", "01", " 1"):
            with self.subTest(attempt=attempt):
                env = {"GITHUB_EVENT_NAME": "push", "GITHUB_RUN_ID": "1234567890",
                       "RUNNER_ARCH":"ARM64", "MMIBKR_GHCR_PRIVATE_PUSH_PAT":"synthetic-only"}
                if attempt is not None:
                    env["GITHUB_RUN_ATTEMPT"] = attempt
                with patch.dict(os.environ, env, clear=True), patch.object(app, "private_candidate") as source, \
                     patch.object(app, "fixed_run") as engine, patch.object(app, "existing_private_package") as registry:
                    with self.assertRaises(app.Held) as cm:
                        app.publish()
                    self.assertEqual(cm.exception.stage, "RUN_ATTEMPT_REQUIRES_NEW_ISSUANCE")
                    source.assert_not_called()
                    engine.assert_not_called()
                    registry.assert_not_called()

    def test_first_attempt_preserves_independent_source_gate(self):
        env = {"GITHUB_EVENT_NAME":"push", "GITHUB_RUN_ID":"1234567890",
               "GITHUB_RUN_ATTEMPT":"1", "RUNNER_ARCH":"ARM64",
               "MMIBKR_GHCR_PRIVATE_PUSH_PAT":"synthetic-only"}
        with patch.dict(os.environ, env, clear=True), patch.object(app, "private_candidate",
             side_effect=app.Held("STILL_REQUIRES_INDEPENDENT_SOURCE")) as source:
            with self.assertRaises(app.Held) as cm:
                app.publish()
            self.assertEqual(cm.exception.stage, "STILL_REQUIRES_INDEPENDENT_SOURCE")
            source.assert_called_once_with("1234567890")

    def test_private_candidate_only_via_authenticated_fleet(self):
        synthetic = {
            "schema": "mmibkr.pi_ghcr_opaque_candidate.v1",
            "source_sha": "a" * 40,
            "publication_only": True,
            "broker_authorized": False,
            "native_brokerless_suites": list(app.NATIVE),
        }
        with patch.object(app, "_oidc_token", return_value="synthetic"):
            with patch.object(app, "urlopen", return_value=_Response(synthetic)) as opened:
                self.assertEqual(app.private_candidate("12345678"), "a" * 40)
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url,
                         app.FLEET + "/v1/source-vault/pi-image-candidate")
        self.assertEqual(request.get_method(), "POST")
        self.assertNotIn("a" * 40, request.full_url)
        self.assertIn("Bearer synthetic", dict(request.header_items()).values())

    def test_candidate_http_failure_exposes_only_fixed_status(self):
        from urllib.error import HTTPError
        with patch.object(app, "_oidc_token", return_value="synthetic"):
            with patch.object(app, "urlopen",
                              side_effect=HTTPError("https://internal.invalid", 404,
                                                    "not found", None, None)):
                with self.assertRaises(app.Held) as cm:
                    app.private_candidate("12345678")
        self.assertEqual(cm.exception.stage, "PRIVATE_CANDIDATE_HTTP_404_OTHER_CONTENT_TYPE")

    def test_bad_candidate_denied(self):
        invalid = {
            "schema": "mmibkr.pi_ghcr_opaque_candidate.v1",
            "source_sha": "a" * 40,
            "publication_only": False,
            "broker_authorized": False,
            "native_brokerless_suites": list(app.NATIVE),
        }
        with patch.object(app, "_oidc_token", return_value="synthetic"):
            with patch.object(app, "urlopen", return_value=_Response(invalid)):
                with self.assertRaises(app.Held) as cm:
                    app.private_candidate("12345678")
        self.assertEqual(cm.exception.stage, "CANDIDATE_POLICY")

    def test_package_must_preexist_as_private(self):
        with patch.object(app, "urlopen", return_value=_Response({
            "name": "mmibkr-pi-canonical-private-20261030", "visibility": "private"
        })):
            app.existing_private_package("synthetic")
        with patch.object(app, "urlopen", return_value=_Response({
            "name": "mmibkr-pi-canonical-private-20261030", "visibility": "public"
        })):
            with self.assertRaises(app.Held) as cm:
                app.existing_private_package("synthetic")
            self.assertEqual(cm.exception.stage, "PRIVATE_PACKAGE_VISIBILITY")

    def test_no_private_sha_in_public_fire_or_publisher_source(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "scripts/mmibkr_ghcr_opaque_publish_v1.py").read_text()
        workflow = (root / ".github/workflows/mmibkr-ghcr-opaque-publish-r1.yml").read_text()
        self.assertIn("secrets.MMIBKR_GHCR_PRIVATE_PUSH_PAT", workflow)
        self.assertIn("github.event_name == 'push'", workflow)
        self.assertNotIn("source_sha:", workflow)
        self.assertNotIn("docker push", workflow)
        self.assertIn("private_candidate(run_id)", source)
        self.assertIn("MMIBKR_GHCR_PRIVATE_PUSH_PAT", source)
        self.assertIn("GHCR_DIGEST_IDENTITY", source)
        self.assertIn("PI_GHCR_PUBLIC_PRIVATE_SHA_OR_DIGEST=NONE", source)
        self.assertIn("private_source_id_emitted", workflow)
        self.assertIn("private_image_digest_emitted", workflow)
        self.assertIsNone(re.search(
            r"(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])",
            source + Path(__file__).read_text(encoding="utf-8"),
        ))


class OpaquePublisherTerminalTests(unittest.TestCase):
    def run_at_process_boundary(self, publish):
        path = Path(app.__file__)
        source = ast.parse(path.read_bytes())
        guard = source.body[-1]
        self.assertIsInstance(guard, ast.If)
        scope = dict(vars(app), __name__="__main__", publish=publish)
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as stopped:
            exec(compile(ast.Module(body=[guard], type_ignores=[]), str(path), "exec"), scope)
        return stopped.exception.code, output.getvalue().splitlines()

    def test_verified_inner_completion_remains_zero_without_contradictory_hold(self):
        def verified_pull_complete():
            print("PI_GHCR_PRIVATE_DIGEST_READBACK=PASS")
            return 0
        self.assertEqual(self.run_at_process_boundary(verified_pull_complete),
                         (0, ["PI_GHCR_PRIVATE_DIGEST_READBACK=PASS"]))

    def test_expected_hold_preserves_exact_existing_status_fields(self):
        def admission_held():
            raise app.Held("CANDIDATE_POLICY")
        self.assertEqual(self.run_at_process_boundary(admission_held),
                         (1, ["PI_GHCR_PUBLISH_STATUS=HELD",
                              "PI_GHCR_HELD_STAGE=CANDIDATE_POLICY"]))

    def run_real_archive_hold(self, exc):
        env = {"GITHUB_EVENT_NAME":"push","GITHUB_RUN_ID":"1234567890",
               "GITHUB_RUN_ATTEMPT":"1","RUNNER_ARCH":"ARM64",
               "MMIBKR_GHCR_PRIVATE_PUSH_PAT":"opaque-synthetic-token-only"}
        with patch.dict(os.environ,env,clear=True), \
             patch.object(app,"private_candidate",return_value="a"*40), \
             patch.object(app,"materialize",side_effect=exc) as materialize, \
             patch.object(app,"existing_private_package") as registry, \
             patch.object(app,"fixed_run") as native:
            result=self.run_at_process_boundary(app.publish)
        materialize.assert_called_once()
        native.assert_not_called()
        registry.assert_not_called()
        return result

    def test_actual_inprocess_vault_partial_holds_keep_only_allowed_phase(self):
        old=["PI_GHCR_PUBLISH_STATUS=HELD","PI_GHCR_HELD_STAGE=SOURCE_VAULT_MATERIALIZATION"]
        cases=[
            ("fleet_private_source_stream_http_403","ARCHIVE_READ","403"),
            ("fleet_private_source_attest_http_503","ARCHIVE_ATTESTATION","503"),
            ("fleet_private_source_archive_size_mismatch","ARCHIVE_VALIDATION",None),
            ("source_archive_runtime_root_incomplete","ARCHIVE_EXTRACTION",None),
            ("github_oidc_environment_missing","OIDC_BOOTSTRAP",None),
        ]
        for reason,phase,status in cases:
            with self.subTest(phase=phase,reason=reason):
                want=old+["PI_GHCR_SOURCE_VAULT_PHASE="+phase]
                if status:want.append("PI_GHCR_SOURCE_VAULT_HTTP="+status)
                self.assertEqual(self.run_real_archive_hold(RuntimeError(reason)),(1,want))

    def test_vault_provider_bodies_and_novel_exceptions_remain_generic(self):
        old=["PI_GHCR_PUBLISH_STATUS=HELD","PI_GHCR_HELD_STAGE=SOURCE_VAULT_MATERIALIZATION"]
        words = "arbitrary synthetic private descriptor or URL must never be echoed"
        cases=[RuntimeError(words), RuntimeError("fleet_private_source_stream_http_403 "+words),
               RuntimeError("fleet_private_source_attest_http_4012"), ValueError("github_oidc_environment_missing"),
               RuntimeError({"private":"synthetic-only"})]
        for err in cases:
            with self.subTest(kind=type(err).__name__):
                self.assertEqual(self.run_real_archive_hold(err),(1,old))

    def test_actual_archive_malformed_delivery_reaches_existing_public_boundary_only_as_validation(self):
        from scripts import mmibkr_fleet_private_source_consumer_v1 as consumer

        class HeaderOnly:
            headers = {
                "x-mmibkr-source-sha": "b" * 40,
                "x-mmibkr-source-stream-id": "12345678-1234-1234-1234-123456789abc",
                "x-mmibkr-source-transport": consumer.TRANSPORT,
                "x-mmibkr-private-source-token-exposed": "false",
            }

            def read(self, _count):
                raise AssertionError("invalid source header reached the body")

            def close(self):
                pass

        def actual(**kwargs):
            return consumer.materialize(**kwargs, token_factory=lambda:"local-fixture",
                                         open_stream=lambda *a:HeaderOnly(),
                                         attest_api=lambda *a: self.fail("wrong header reached attestation"))

        env = {"GITHUB_EVENT_NAME":"push","GITHUB_RUN_ID":"1234567890",
               "GITHUB_RUN_ATTEMPT":"1","RUNNER_ARCH":"ARM64",
               "MMIBKR_GHCR_PRIVATE_PUSH_PAT":"opaque-synthetic-token-only"}
        with patch.dict(os.environ, env, clear=True), \
             patch.object(app,"private_candidate",return_value="a"*40), \
             patch.object(app,"materialize",side_effect=actual), \
             patch.object(app,"fixed_run") as native:
            result=self.run_at_process_boundary(app.publish)
        native.assert_not_called()
        self.assertEqual(result,(1,["PI_GHCR_PUBLISH_STATUS=HELD",
                                   "PI_GHCR_HELD_STAGE=SOURCE_VAULT_MATERIALIZATION",
                                   "PI_GHCR_SOURCE_VAULT_PHASE=ARCHIVE_VALIDATION"]))
        self.assertNotIn("b"*40,repr(result))

    def test_unexpected_error_keeps_exception_text_out_of_public_terminal(self):
        def failed():
            raise RuntimeError("synthetic-transport-body-must-not-be-reprinted")
        self.assertEqual(self.run_at_process_boundary(failed),
                         (1, ["PI_GHCR_PUBLISH_STATUS=HELD", "PI_GHCR_HELD_STAGE=INTERNAL"]))


if __name__ == "__main__":
    unittest.main()
