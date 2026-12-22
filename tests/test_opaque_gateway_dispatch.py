import contextlib, io, json, os, pathlib, tempfile, unittest
from unittest.mock import patch
from scripts import mmibkr_ghcr_opaque_publish_v1 as app
from scripts import gateway_opaque_producer as gw
from tests.test_mmibkr_ghcr_opaque_publisher_v1 import _Response
C={"schema":"mmibkr.pi_ghcr_opaque_candidate.v2","role":"GATEWAY","profile":gw.PROFILE,
    "source_sha":"a"*40,"target_registry":"ghcr.io/xotichaze/fixture-gateway-private","package_id":77,
    "parent_image":gw.UPSTREAM_REPO+"@sha256:"+"b"*64,"controller_git_blob":"c"*40,
    "controller_sha256":"d"*64,"context_sha256":"e"*64,"campaign_id":"fixture-opaque-campaign",
    "publication_only":True,"broker_authorized":False}
ENV={"GITHUB_EVENT_NAME":"push","GITHUB_RUN_ID":"123456789","RUNNER_ARCH":"ARM64","MMIBKR_GHCR_PRIVATE_PUSH_PAT":"fixture-pat"}
class Dispatch(unittest.TestCase):
    def test_success_terminal_does_not_catch_own_exit(self):
        out=io.StringIO()
        with patch.object(app,"publish",return_value=0),contextlib.redirect_stdout(out):
            self.assertEqual(app.main(),0)
        self.assertNotIn("HELD",out.getvalue())
        with patch.object(app,"publish",side_effect=app.Held("FIXED_STAGE")),contextlib.redirect_stdout(out):
            self.assertEqual(app.main(),1)
        self.assertIn("PI_GHCR_HELD_STAGE=FIXED_STAGE",out.getvalue())
        out=io.StringIO()
        with patch.object(app,"publish",side_effect=RuntimeError("SECRET")),contextlib.redirect_stdout(out):
            self.assertEqual(app.main(),1)
        self.assertIn("PI_GHCR_HELD_STAGE=INTERNAL",out.getvalue())
        self.assertNotIn("SECRET",out.getvalue())
    def test_gateway_response_and_legacy_fence(self):
        with patch.object(app,"_oidc_token",return_value="fixture"),patch.object(app,"urlopen",return_value=_Response(C)):
            self.assertEqual(app.private_candidate("123456789"),C)
        with patch.object(app,"_oidc_token",return_value="fixture"),patch.object(app,"urlopen",return_value=_Response(dict(C,package_id=0))):
            with self.assertRaises(app.Held):app.private_candidate("123456789")
    def test_dispatch_uses_existing_attestation_then_gateway_only(self):
        with tempfile.TemporaryDirectory() as d:
            source=pathlib.Path(d)/"root";source.mkdir()
            att={"ok":True,"private_source_attestation_verified":True,"source_sha":C["source_sha"],
                 "runtime_private_repository_token_used":False,"fleet_private_source_credential_exposed":False,"source_root":str(source)}
            ret={"status":"PRIVATE_GATEWAY_EXACT_MANIFEST_VERIFIED","immutable_image":C["target_registry"]+"@sha256:"+"f"*64,
                 "runtime_authority":False,"broker_mutation":False}
            output=io.StringIO()
            with patch.dict(os.environ,ENV,clear=True),patch.object(app,"private_candidate",return_value=C),patch.object(app,"materialize",return_value=att) as source_call,patch.object(gw,"publish_gateway_overlay",return_value=ret) as gateway_call,patch.object(app,"fixed_run",side_effect=AssertionError("legacy BOT build forbidden")),contextlib.redirect_stdout(output):
                self.assertEqual(app.publish(),0)
            source_call.assert_called_once();gateway_call.assert_called_once()
            text=output.getvalue()
            self.assertIn("PI_GHCR_PRIVATE_DIGEST_READBACK=PASS",text)
            self.assertNotIn(C["source_sha"],text);self.assertNotIn(C["target_registry"],text);self.assertNotIn("fixture-pat",text)
    def test_failed_attestation_never_publishes(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(app,"private_candidate",return_value=C),patch.object(app,"materialize",return_value={"ok":True}),patch.object(gw,"publish_gateway_overlay") as gateway_call:
            with self.assertRaisesRegex(app.Held,"SOURCE_ATTESTATION"):app.publish()
            gateway_call.assert_not_called()
    def test_diagnostic_repaired_without_raw_secret(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(app,"private_candidate",return_value=C),patch.object(app,"materialize",side_effect=RuntimeError("fleet_private_source_attest_http_403:SECRET")):
            with self.assertRaises(app.Held) as error:app.publish()
            self.assertEqual(error.exception.stage,"SOURCE_VAULT_ATTEST_HTTP_403")
        for stage in ("stream","attest"):
            for code in (400,409,410,422):
                self.assertEqual(app.classify_materialization_error(RuntimeError(f"fleet_private_source_{stage}_http_{code}:SECRET")),f"SOURCE_VAULT_{stage.upper()}_HTTP_{code}")
if __name__=="__main__":unittest.main()
