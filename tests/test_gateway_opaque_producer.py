import copy, pathlib, tempfile, unittest
from unittest.mock import patch
from scripts import gateway_opaque_producer as p
C={"schema":"mmibkr.pi_ghcr_opaque_candidate.v2","role":"GATEWAY","profile":p.PROFILE,
    "source_sha":"a"*40,"target_registry":"ghcr.io/xotichaze/fixture-gateway-private","package_id":77,
    "parent_image":p.UPSTREAM_REPO+"@sha256:"+"b"*64,"controller_git_blob":"c"*40,
    "controller_sha256":"d"*64,"context_sha256":"e"*64,"campaign_id":"fixture-opaque-campaign",
    "publication_only":True,"broker_authorized":False}
class Producer(unittest.TestCase):
    def test_no_bot_or_foreign_package(self):
        self.assertEqual(p.validate_candidate(C)["package_id"],77)
        for target in (p.BOT_PACKAGE,"ghcr.io/foreign/foo","ghcr.io/xotichaze/foo:latest"):
            with self.assertRaises(p.GatewayHeld):p.validate_candidate(dict(C,target_registry=target))
    def test_no_runtime_authority(self):
        for field,value in (("broker_authorized",True),("publication_only",False),("role","BOT"),("parent_image","evil.invalid/x@sha256:"+"a"*64)):
            with self.assertRaises(p.GatewayHeld):p.validate_candidate(dict(C,**{field:value}))
    def test_package_exact_id_and_visibility(self):
        p.checked_metadata({"name":"fixture-gateway-private","id":77,"visibility":"private"},C)
        for k,v in (("visibility","public"),("id",78),("name","other")):
            with self.assertRaises(p.GatewayHeld):p.checked_metadata(dict({"name":"fixture-gateway-private","id":77,"visibility":"private"},**{k:v}),C)
    def test_fresh_publisher_scope_required(self):
        p.verify_credential_scope({"X-OAuth-Scopes":"read:packages, write:packages"})
        for h in ({},{"X-OAuth-Scopes":"read:packages"},{"X-OAuth-Scopes":"repo"}):
            with self.assertRaises(p.GatewayHeld):p.verify_credential_scope(h)
    def test_metadata_request_matches_existing_audit_and_sanitizes_errors(self):
        q=p.private_metadata_request("https://api.github.com/user","fixture")
        self.assertEqual(q.get_header("X-github-api-version"),"2022-11-28")
        for code in (401,403,404,429):
            err=p.HTTPError(q.full_url,code,"SECRET",{},None)
            with patch.object(p,"urlopen",side_effect=err):
                with self.assertRaisesRegex(p.GatewayHeld,f"GATEWAY_PUBLISHER_IDENTITY_HTTP_{code}$"):p.verify_publisher_identity("fixture")
                with self.assertRaisesRegex(p.GatewayHeld,f"GATEWAY_PACKAGE_METADATA_HTTP_{code}$"):p.verify_package("fixture",C)
    def test_exact_assembly_reason_is_closed_allowlist(self):
        import subprocess,json
        for value,expected in (("OCI_IMAGE_RUNTIME_CONFIG_CHANGED","GATEWAY_EXACT_OCI_ASSEMBLY_OCI_IMAGE_RUNTIME_CONFIG_CHANGED"),("OCI_LOCAL_FILE_EXISTS","GATEWAY_EXACT_OCI_ASSEMBLY_OCI_LOCAL_FILE_EXISTS"),("SECRET_SOURCE_012345","GATEWAY_EXACT_OCI_ASSEMBLY")):
            result=subprocess.CompletedProcess([],2,json.dumps({"status":"HELD","reason":value}).encode(),b"private-secret")
            with patch.object(p.subprocess,"run",return_value=result):
                with self.assertRaisesRegex(p.GatewayHeld,expected+"$"):
                    p.run(["fixture"],pathlib.Path("/tmp"),"GATEWAY_EXACT_OCI_ASSEMBLY")
    def test_exact_raw_digest(self):
        b=b'{"sample":"fixed"}';d=p.hashed(b)
        self.assertEqual(p.exact_raw(b,d),b)
        self.assertEqual(p.exact_raw(b+b"\n",d),b)
        with self.assertRaises(p.GatewayHeld):p.exact_raw(b+b" ",d)
    def test_nonunique_arm64_held(self):
        d={"digest":"sha256:"+"1"*64,"size":10,"platform":{"os":"linux","architecture":"arm64"}}
        self.assertEqual(p.arm_descriptor({"manifests":[d]}),d)
        with self.assertRaises(p.GatewayHeld):p.arm_descriptor({"manifests":[d,d]})
    def test_parent_preserves_blob_identity_without_copy(self):
        raw=b"fixture-layer";dg=p.hashed(raw)
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            x=root/"dir";x.mkdir();b=root/"blobs";b.mkdir()
            (x/(dg[7:]+".tar")).write_bytes(raw)
            p.link_verified_blob(x,b,{"digest":dg,"size":len(raw)})
            self.assertEqual((x/(dg[7:]+".tar")).stat().st_ino,(b/dg[7:]).stat().st_ino)
            with self.assertRaises(p.GatewayHeld):p.link_verified_blob(x,b,{"digest":dg,"size":999})
    def test_package_gate_before_build(self):
        with patch.object(p,"verify_publisher_identity"),patch.object(p,"verify_package",side_effect=p.GatewayHeld("scope")),patch.object(p,"build_verified") as build:
            with self.assertRaises(p.GatewayHeld):p.publish_gateway_overlay(pathlib.Path("/unused"),pathlib.Path("/unused"),C,"secret-fixture")
            build.assert_not_called()
    def test_push_after_exact_build_and_private_readback(self):
        manifest=b'{"fixture":"manifest"}';digest=p.hashed(manifest);events=[]
        def verify(*args):events.append("visibility")
        def build(*args):events.append("exact-build");return pathlib.Path("/not-an-image"),digest
        def run(argv,scratch,stage,**kwargs):
            events.append(stage)
            if stage=="GATEWAY_DIRECT_MANIFEST_READBACK":return manifest
            if stage=="GATEWAY_REGISTRY_AUTH":assert kwargs["stdin"]==b"fixture-pat\n"
            if stage=="GATEWAY_REGISTRY_PUSH_HELD":assert "--preserve-digests" in argv
            return b""
        with tempfile.TemporaryDirectory() as td, patch.object(p,"verify_publisher_identity"),patch.object(p,"verify_package",side_effect=verify),patch.object(p,"build_verified",side_effect=build),patch.object(p,"run",side_effect=run):
            r=p.publish_gateway_overlay(pathlib.Path("/unused"),pathlib.Path(td),C,"fixture-pat")
        self.assertEqual(events,["visibility","exact-build","visibility","GATEWAY_REGISTRY_AUTH",
                         "GATEWAY_REGISTRY_PUSH_HELD","GATEWAY_DIRECT_MANIFEST_READBACK","visibility"])
        self.assertEqual(r["immutable_image"],C["target_registry"]+"@"+digest)
        self.assertFalse(r["runtime_authority"]);self.assertFalse(r["broker_mutation"])
    def test_registry_readback_mismatch_not_success(self):
        with tempfile.TemporaryDirectory() as td, patch.object(p,"verify_publisher_identity"),patch.object(p,"verify_package"),patch.object(p,"build_verified",return_value=(pathlib.Path("/not-an-image"),"sha256:"+"f"*64)),patch.object(p,"run",return_value=b"other"):
            with self.assertRaises(p.GatewayHeld):p.publish_gateway_overlay(pathlib.Path("/unused"),pathlib.Path(td),C,"fixture-pat")

    def test_agent_profile_exact_same_private_parent(self):
        a={k:v for k,v in C.items() if k not in ("controller_git_blob","controller_sha256")}
        a.update(profile=p.AGENT_PROFILE,parent_image=C["target_registry"]+"@sha256:"+"f"*64,jar_git_blob="1"*40,jar_sha256="2"*64)
        self.assertEqual(p.validate_candidate(a),a)
        for bad in (dict(a,parent_image=C["parent_image"]),dict(a,parent_image="ghcr.io/xotichaze/other@sha256:"+"f"*64),dict(a,jar_sha256="bad"),dict(a,controller_git_blob="3"*40),dict(a,broker_authorized=True)):
            with self.assertRaises(p.GatewayHeld):p.validate_candidate(bad)
    def test_agent_same_private_credential_and_direct_readback(self):
        a={k:v for k,v in C.items() if k not in ("controller_git_blob","controller_sha256")}
        a.update(profile=p.AGENT_PROFILE,parent_image=C["target_registry"]+"@sha256:"+"f"*64,jar_git_blob="1"*40,jar_sha256="2"*64)
        manifest=b'{"fixture":"manifest"}';digest=p.hashed(manifest);events=[]
        def verify(*args):events.append("visibility")
        def build(root,scratch,candidate,auth):
            events.append("exact-agent-build");self.assertEqual(candidate,a)
            self.assertEqual(auth.name,"gateway-auth.json")
            return pathlib.Path("/fixture-not-image"),digest
        def run(argv,scratch,stage,**kwargs):
            events.append(stage)
            if stage=="GATEWAY_DIRECT_MANIFEST_READBACK":return manifest
            if stage=="GATEWAY_REGISTRY_AUTH":self.assertEqual(kwargs["stdin"],b"fixture-pat\n")
            return b""
        with patch.object(p,"verify_publisher_identity"),patch.object(p,"verify_package",side_effect=verify),patch.object(p,"build_agent_verified",side_effect=build),patch.object(p,"build_verified") as old,patch.object(p,"run",side_effect=run):
            r=p.publish_gateway_overlay(pathlib.Path("/unused"),pathlib.Path("/unused"),a,"fixture-pat")
            old.assert_not_called()
        self.assertEqual(events,["visibility","GATEWAY_REGISTRY_AUTH","exact-agent-build","visibility","GATEWAY_REGISTRY_PUSH_HELD","GATEWAY_DIRECT_MANIFEST_READBACK","visibility"])
        self.assertEqual(r["immutable_image"],a["target_registry"]+"@"+digest)
        self.assertFalse(r["runtime_authority"])
if __name__=="__main__":unittest.main()
