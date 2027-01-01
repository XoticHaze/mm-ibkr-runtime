"""Public contract for existing GHCR publisher opaque Pi extension.

Only synthetic source IDs; no private source, token or registry mutation.
"""
import io
import re
import json
import os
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

    def test_fixed_stage_failure_categories_never_emit_private_output(self):
        import subprocess
        from types import SimpleNamespace
        private_payload="secret-fixture source identity and token"
        cases=(
            ("IMAGE_BUILD","no matching distribution found",1,"IMAGE_BUILD_WHEEL_UNAVAILABLE"),
            ("IMAGE_BUILD","no space left on device",1,"IMAGE_BUILD_STORAGE"),
            ("IMAGE_BUILD","temporary failure in name resolution",1,"IMAGE_BUILD_NETWORK"),
            ("IMAGE_BUILD","unclassified output",1,"IMAGE_BUILD_OTHER"),
            ("NATIVE_SUITE_02","some private test output",82,"NATIVE_SUITE_02_TEST_FAILURE"),
            ("NATIVE_SUITE_04","private import output",80,"NATIVE_SUITE_04_FILE_MISSING"),
            ("NATIVE_SUITE_01","invalid mount config",125,"NATIVE_SUITE_01_CONTAINER_MOUNT_HELD"),
            ("NATIVE_SUITE_01","ImportError",1,"NATIVE_SUITE_01_PYTHON_IMPORT_HELD"),
            ("NATIVE_SUITE_01","generic",7,"NATIVE_SUITE_01_COMMAND_EXIT_7"),
            ("NATIVE_RUNTIME_CANARY","cgroup memory limit",125,"NATIVE_RUNTIME_CANARY_CONTAINER_RESOURCE_HELD"),
            ("NATIVE_RUNTIME_CANARY","no required test package",80,"NATIVE_RUNTIME_CANARY_FILE_MISSING"),
            ("IMAGE_INSPECT_LOCAL","private inspect output",1,"IMAGE_INSPECT_LOCAL_HELD"),
            ("REGISTRY_DIGEST_INSPECT","private digest output",1,"REGISTRY_DIGEST_INSPECT_HELD"),
        )
        for stage,marker,rc,expected in cases:
            with self.subTest(stage=stage),patch.object(app.subprocess,"run",
                return_value=SimpleNamespace(returncode=rc,stdout=marker+private_payload,stderr=private_payload)):
                with self.assertRaises(app.Held) as e:app.fixed_run(["fixture"],stage=stage)
                self.assertEqual(e.exception.stage,expected)
                self.assertNotIn(private_payload,str(e.exception))
        with patch.object(app.subprocess,"run",side_effect=subprocess.TimeoutExpired(["fixture"],1)):
            with self.assertRaises(app.Held) as e:app.fixed_run(["fixture"],stage="NATIVE_SUITE_03")
            self.assertEqual(e.exception.stage,"NATIVE_SUITE_03_TIMEOUT")

    def test_native_private_source_owner_matches_unprivileged_container_identity(self):
        import stat
        from types import SimpleNamespace
        root=unittest.mock.Mock(spec=Path)
        root.is_symlink.return_value=False
        root.stat.return_value=SimpleNamespace(st_uid=1001,st_gid=1001,st_mode=stat.S_IFDIR|0o700)
        with patch.object(app.os,"getuid",return_value=1001),patch.object(app.os,"getgid",return_value=1001):
            self.assertEqual(app.native_runner_identity(root),"1001:1001")
        for uid,gid in ((0,0),(1002,1001),(1001,1002)):
            with self.subTest(uid=uid,gid=gid),patch.object(app.os,"getuid",return_value=uid),patch.object(app.os,"getgid",return_value=gid):
                with self.assertRaises(app.Held) as e:app.native_runner_identity(root)
                self.assertEqual(e.exception.stage,"NATIVE_SOURCE_ACCESS_IDENTITY")
        root.stat.return_value.st_mode=stat.S_IFDIR|0o777
        with patch.object(app.os,"getuid",return_value=1001),patch.object(app.os,"getgid",return_value=1001):
            with self.assertRaises(app.Held):app.native_runner_identity(root)
        source=(Path(__file__).resolve().parents[1]/"scripts/mmibkr_ghcr_opaque_publish_v1.py").read_text()
        self.assertIn('"--user", native_runner_identity(root), "--env", "HOME=/tmp"',source)
        self.assertIn('"--cap-drop", "ALL"',source)
        self.assertIn('",dst=/app,readonly"',source)

    def test_exact_mnq_recovery_subset_without_mixed_cohorts(self):
        # Any nonempty subset of the existing MNQ recovery cohort may be
        # the exact inherited-file correction; keep review identity mandatory.
        def descriptor(paths):
            rows=[{"path":path,"before":"b"*40,"after":"c"*40} for path in paths]
            review={"schema":"mmibkr.pi_bot_thin_delta_review.v1",
                    "parent_source_sha":"d"*40,"reviewed_runtime_source_sha":"e"*40,
                    "parent_tree_sha":"f"*40,"reviewed_tree_sha":"1"*40,"files":rows}
            raw=json.dumps(review).encode()
            node={"schema":"mmibkr.pi_bot_thin_delta.v2",
                  "parent_source_sha":"d"*40,"reviewed_runtime_source_sha":"e"*40,"files":rows,
                  "parent_image":app.REGISTRY+"@sha256:"+"2"*64,
                  "parent_dockerfile":"3"*40,"smoke_git_blob":"4"*40,
                  "review_git_blob":app.delta_gitblob(raw)}
            return node,raw
        for paths in (["futures_manager.py"],["futures_contract_registry.py","futures_manager.py"],
                      ["futures_contract_registry.py","futures_manager.py","timeframe_adapters.py"],
                      sorted(app.DELTA_V2_MNQ_MINUTE_RECOVERY_FILES)):
            node,raw=descriptor(paths)
            with patch.object(app,"delta_bytes",return_value=raw):
                self.assertEqual(app.delta_descriptor(node,Path("."),"5"*40),tuple(paths))
        with patch.object(app,"delta_bytes",return_value=b"{}"):
            with self.assertRaises(app.Held) as cm:
                app.delta_descriptor(node,Path("."),"5"*40)
            self.assertEqual(cm.exception.stage,"DELTA_REVIEW_IDENTITY")
        for paths in (["futures_manager.py","runtime_selected_universe_14tu.py"],["unapproved.py"],
                      [],["futures_manager.py","futures_contract_registry.py"],["futures_manager.py","futures_manager.py"]):
            node,raw=descriptor(paths)
            with patch.object(app,"delta_bytes",return_value=raw):
                with self.assertRaises(app.Held) as cm:
                    app.delta_descriptor(node,Path("."),"5"*40)
                self.assertEqual(cm.exception.stage,"DELTA_FILE_POLICY")


if __name__ == "__main__":
    unittest.main()
