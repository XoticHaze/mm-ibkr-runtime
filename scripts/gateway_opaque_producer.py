"""Gateway branch of existing opaque publisher; no standalone entry point.

Only the caller's independently admitted private candidate may reach this helper.
All output/credentials remain private. The exact MM source provides assembler,
tests and verifier. Build uses content-addressed OCI layers, never starts a JVM.
"""
from __future__ import annotations
import hashlib, json, os, pathlib, re, stat, subprocess, sys
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
from pathlib import Path

UPSTREAM_REPO="ghcr.io/code-hustler-ft3d/ibg-controller"
UPSTREAM_SOURCE="https://raw.githubusercontent.com/code-hustler-ft3d/ibg-controller/v0.16.2/gateway_controller.py"
BOT_PACKAGE="ghcr.io/xotichaze/mmibkr-pi-canonical-private-20261030"
PACKAGE=re.compile(r"ghcr\.io/xotichaze/[a-z0-9][a-z0-9._-]{0,90}\Z")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}\Z")
HEX40=re.compile(r"[a-f0-9]{40}\Z")
HEX64=re.compile(r"[a-f0-9]{64}\Z")
PROFILE="gateway_controller_overlay"
AGENT_PROFILE="gateway_agent_jar_overlay"
AGENT_TOOLS="deploy/split-gateway/review/role-census-jar-overlay"
TOOLS="deploy/split-gateway/review/passive-timeout-window"
KEYS={"schema","role","profile","source_sha","target_registry","package_id","parent_image",
      "controller_git_blob","controller_sha256","context_sha256","campaign_id","publication_only","broker_authorized"}

AGENT_KEYS=(KEYS-{"controller_git_blob","controller_sha256"})|{"jar_git_blob","jar_sha256"}

class GatewayHeld(Exception):pass

def need(ok,reason):
    if not ok:raise GatewayHeld(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def hashed(b):return "sha256:"+sha(b)
def gitblob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b,usedforsecurity=False).hexdigest()
def match(rx,x):return type(x) is str and rx.fullmatch(x) is not None
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def validate_candidate(obj):
    profile=obj.get("profile") if type(obj) is dict else None
    agent=profile==AGENT_PROFILE
    need(type(obj) is dict and set(obj)==(AGENT_KEYS if agent else KEYS) and
         obj["schema"]=="mmibkr.pi_ghcr_opaque_candidate.v2" and
         obj["role"]=="GATEWAY" and profile in (PROFILE,AGENT_PROFILE) and
         obj["publication_only"] is True and obj["broker_authorized"] is False,
         "GATEWAY_CANDIDATE_SHAPE")
    repo=obj["target_registry"];parent=obj["parent_image"]
    need(match(PACKAGE,repo) and repo!=BOT_PACKAGE and type(obj["package_id"]) is int and obj["package_id"]>0,
         "GATEWAY_PACKAGE_ROLE")
    prefix=repo if agent else UPSTREAM_REPO
    blob_key="jar_git_blob" if agent else "controller_git_blob"
    sha_key="jar_sha256" if agent else "controller_sha256"
    need(type(parent) is str and parent.startswith(prefix+"@") and
         match(DIGEST,parent.split("@",1)[1]) and match(HEX40,obj["source_sha"]) and
         match(HEX40,obj[blob_key]) and match(HEX64,obj[sha_key]) and
         match(HEX64,obj["context_sha256"]) and
         type(obj["campaign_id"]) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{8,100}",obj["campaign_id"]),
         "GATEWAY_CANDIDATE_IDENTITY")
    return obj

def checked_metadata(obj,candidate):
    name=candidate["target_registry"].split("/")[-1]
    need(type(obj) is dict and obj.get("name")==name and obj.get("id")==candidate["package_id"]
         and obj.get("visibility")=="private","GATEWAY_PRIVATE_PACKAGE_IDENTITY")
def verify_credential_scope(headers):
    scopes={part.strip().lower() for part in str(headers.get("X-OAuth-Scopes") or "").split(",")}
    need("write:packages" in scopes,"GATEWAY_EXISTING_PUBLISHER_WRITE_SCOPE_UNVERIFIED")
def private_metadata_request(url,pat):
    return Request(url,headers={"Authorization":"Bearer "+pat,
        "Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28",
        "User-Agent":"mmibkr-opaque-gateway-publisher"})
def metadata_http_stage(prefix,exc):
    return prefix+"_HTTP_"+str(exc.code if exc.code in {400,401,403,404,409,422,429,500,502,503,504} else "OTHER")
def verify_publisher_identity(pat):
    req=private_metadata_request("https://api.github.com/user",pat)
    try:
        with urlopen(req,timeout=25) as r:
            verify_credential_scope(r.headers)
            raw=r.read(65537);need(len(raw)<=65536,"GATEWAY_PUBLISHER_IDENTITY_LIMIT")
            obj=json.loads(raw)
            need(type(obj) is dict and str(obj.get("login") or "").lower()=="xotichaze","GATEWAY_PUBLISHER_IDENTITY")
    except GatewayHeld:raise
    except HTTPError as exc:raise GatewayHeld(metadata_http_stage("GATEWAY_PUBLISHER_IDENTITY",exc)) from None
    except (URLError,TimeoutError):raise GatewayHeld("GATEWAY_PUBLISHER_IDENTITY_TRANSPORT") from None
    except (ValueError,TypeError):raise GatewayHeld("GATEWAY_PUBLISHER_IDENTITY_RESPONSE") from None
    except Exception:raise GatewayHeld("GATEWAY_PUBLISHER_IDENTITY_UNVERIFIED") from None
def verify_package(pat,candidate):
    name=candidate["target_registry"].split("/")[-1]
    req=private_metadata_request("https://api.github.com/users/XoticHaze/packages/container/"+name,pat)
    try:
        with urlopen(req,timeout=25) as r:
            raw=r.read(65537);need(len(raw)<=65536,"GATEWAY_PACKAGE_METADATA_LIMIT")
            obj=json.loads(raw)
    except GatewayHeld:raise
    except HTTPError as exc:raise GatewayHeld(metadata_http_stage("GATEWAY_PACKAGE_METADATA",exc)) from None
    except (URLError,TimeoutError):raise GatewayHeld("GATEWAY_PACKAGE_METADATA_TRANSPORT") from None
    except (ValueError,TypeError):raise GatewayHeld("GATEWAY_PACKAGE_METADATA_RESPONSE") from None
    except Exception:raise GatewayHeld("GATEWAY_PACKAGE_METADATA_UNAVAILABLE") from None
    checked_metadata(obj,candidate)
SAFE_OCI_ASSEMBLY_HELD_REASONS=frozenset(["BASE_HISTORY_INVALID","BASE_PINNED_INDEX_REQUIRED","CONTROLLER_SOURCE_NOT_EXACT","EXACT_OFFLINE_REVIEW_FAILED","INHERITED_BLOB_DRIFT","LOCAL_IO_UNVERIFIED_RECONCILE","OCI_ARM64_DESCRIPTOR_NOT_UNIQUE","OCI_ARM64_MEDIA_TYPE_MISMATCH","OCI_BLOB_IDENTITY_MISMATCH","OCI_BLOB_SIZE_OUT_OF_BOUND","OCI_CANDIDATE_ATTACHED_EVIDENCE_NOT_RETAINED","OCI_CANDIDATE_ATTACHED_EVIDENCE_SIZE_HELD","OCI_CANDIDATE_ATTACHED_EVIDENCE_UNVERIFIED","OCI_CANDIDATE_ENTRYPOINT_NOT_UNIQUE","OCI_CANDIDATE_OTHER_RUNTIME_PLATFORM","OCI_CONTROLLER_LAYER_DIFF_ID_INVALID","OCI_CONTROLLER_LAYER_SCOPE_HELD","OCI_CONTROLLER_LAYER_TRAILING_DATA","OCI_CONTROLLER_SOURCE_MISMATCH","OCI_DESCRIPTOR_INVALID","OCI_DESCRIPTOR_SIZE_OUT_OF_BOUND","OCI_DIGEST_INVALID","OCI_DOCUMENT_DUPLICATE_KEY","OCI_DOCUMENT_INVALID","OCI_DOCUMENT_NONFINITE_VALUE","OCI_IMAGE_CONFIG_INVALID","OCI_IMAGE_MANIFEST_INVALID","OCI_IMAGE_RUNTIME_CONFIG_CHANGED","OCI_INDEX_INVALID","OCI_INHERITED_BLOB_IDENTITY_MISMATCH","OCI_INHERITED_BLOB_NOT_REGULAR","OCI_INHERITED_BLOB_NOT_RETAINED","OCI_INHERITED_LAYER_SEQUENCE_CHANGED","OCI_LAYOUT_BLOB_DIRECTORY_UNVERIFIED","OCI_LAYOUT_CHANGED_DURING_VERIFY","OCI_LAYOUT_ENTRYPOINT_NOT_PINNED","OCI_LAYOUT_ENTRYPOINT_UNVERIFIED","OCI_MEDIA_TYPE_INVALID","OCI_READ_OR_FORMAT_UNVERIFIED","OUTPUT_ALREADY_EXISTS_RECONCILE","OUTPUT_DIRECTORY_NOT_PRIVATE","OVERLAY_READBACK_MISMATCH","PRIVATE_EMPTY_OUTPUT_REQUIRED","SAME_FILESYSTEM_PRIVATE_LAYOUT_REQUIRED","OCI_INHERITED_DUPLICATE_LINK_IDENTITY","OCI_LOCAL_FILE_EXISTS","OCI_LOCAL_FILE_NOT_FOUND","OCI_LOCAL_PERMISSION","OCI_LOCAL_NO_SPACE","OCI_LOCAL_CROSS_DEVICE","OCI_LOCAL_LINK_UNSUPPORTED","OCI_LOCAL_OTHER_IO","OCI_LOCAL_VALUE_ERROR","OCI_LOCAL_TYPE_ERROR","OCI_LOCAL_RUNTIME_ERROR"])
def run(argv,scratch,stage,timeout=120,stdin=None,extra=None):
    env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(scratch),"LANG":"C.UTF-8","XDG_RUNTIME_DIR":str(scratch)}
    if extra:env.update(extra)
    try:
        p=subprocess.run(argv,env=env,input=stdin,capture_output=True,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired):raise GatewayHeld(stage) from None
    if p.returncode!=0 and stage=="GATEWAY_EXACT_OCI_ASSEMBLY" and 0<len(p.stdout)<=4096:
        try:
            report=json.loads(p.stdout)
            reason=report.get("reason") if type(report) is dict and report.get("status")=="HELD" else None
        except (ValueError,TypeError):
            reason=None
        if type(reason) is str and reason in SAFE_OCI_ASSEMBLY_HELD_REASONS:
            raise GatewayHeld(stage+"_"+reason)
    need(p.returncode==0 and len(p.stdout)<=1024*1024 and len(p.stderr)<=1024*1024,stage)
    return p.stdout
def strict_bytes(path,lim):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=lim,"GATEWAY_SOURCE_FILE_BOUND")
        raw=f.read(lim+1);need(len(raw)==st.st_size,"GATEWAY_SOURCE_FILE_DRIFT")
        return raw
def fixed_private_tool(root,name):
    p=root/TOOLS/name
    need(p.resolve().is_relative_to(root.resolve()) and p.is_file() and not p.is_symlink(),"GATEWAY_PRIVATE_TOOL_MISSING")
    return str(p)
def fetch_upstream_controller():
    try:
        with urlopen(Request(UPSTREAM_SOURCE,headers={"User-Agent":"mmibkr-opaque-gateway-publisher"}),timeout=25) as r:
            b=r.read(1048577)
    except Exception:raise GatewayHeld("GATEWAY_PUBLIC_UPSTREAM_SOURCE") from None
    need(0<len(b)<=1048576,"GATEWAY_PUBLIC_UPSTREAM_SOURCE")
    return b
def prepare_context(root,scratch,candidate):
    source=scratch/"public-upstream-controller.py"
    source.write_bytes(fetch_upstream_controller())
    controller_dir=scratch/"controller";controller_dir.mkdir(mode=0o700)
    context_dir=scratch/"context";context_dir.mkdir(mode=0o700)
    run([sys.executable,"-I","-B",fixed_private_tool(root,"apply_incident_fix.py"),
         "--exact-upstream",str(source),"--review-directory",str(controller_dir)],scratch,"GATEWAY_CONTROLLER_ASSEMBLY")
    controller=controller_dir/"gateway_controller.py";b=strict_bytes(controller,1048576)
    need(sha(b)==candidate["controller_sha256"] and gitblob(b)==candidate["controller_git_blob"],"GATEWAY_CONTROLLER_IDENTITY")
    run([sys.executable,"-I","-B",fixed_private_tool(root,"test_ib_api_login_guard.py"),str(controller)],
         scratch,"GATEWAY_LOGIN_GUARD_TEST")
    run([sys.executable,"-I","-B",fixed_private_tool(root,"make_controller_overlay_context.py"),
         "--reviewed-controller",str(controller),"--private-output-directory",str(context_dir)],scratch,"GATEWAY_CONTEXT_ASSEMBLY")
    raw=strict_bytes(context_dir/"controller-overlay-review.tar",1048576)
    need(sha(raw)==candidate["context_sha256"],"GATEWAY_CONTEXT_IDENTITY")
    run([sys.executable,"-I","-B",fixed_private_tool(root,"test_controller_overlay_context.py")],
         scratch,"GATEWAY_CONTEXT_TEST",extra={"MMIBKR_EXACT_CONTROLLER":str(controller)})
    return controller

def fixed_agent_tool(root,name):
    p=root/AGENT_TOOLS/name
    need(p.resolve().is_relative_to(root.resolve()) and p.is_file() and not p.is_symlink(),"GATEWAY_PRIVATE_TOOL_MISSING")
    return p
def prepare_agent_context(root,scratch,candidate):
    manifest=strict_bytes(fixed_agent_tool(root,"context.json"),65536)
    need(sha(manifest)==candidate["context_sha256"],"GATEWAY_CONTEXT_IDENTITY")
    try:doc=json.loads(manifest)
    except (TypeError,ValueError):raise GatewayHeld("GATEWAY_CONTEXT_IDENTITY") from None
    names={"gateway-input-agent.jar","gateway-input-agent-layer.tar.gz","release-smoke.log",
           "assemble_gateway_agent_jar_oci_overlay.py","test_gateway_agent_jar_oci_overlay.py","REVIEW.json"}
    need(type(doc) is dict and set(doc)=={"schema","files"} and doc["schema"]=="mmibkr.gateway_agent_jar_overlay_context.v1"
         and type(doc["files"]) is list and len(doc["files"])==len(names),"GATEWAY_CONTEXT_IDENTITY")
    seen=set()
    for row in doc["files"]:
        need(type(row) is dict and set(row)=={"name","git_blob"} and row["name"] in names and row["name"] not in seen and match(HEX40,row["git_blob"]),"GATEWAY_CONTEXT_IDENTITY")
        b=strict_bytes(fixed_agent_tool(root,row["name"]),1048576)
        need(gitblob(b)==row["git_blob"],"GATEWAY_CONTEXT_IDENTITY");seen.add(row["name"])
    jar=fixed_agent_tool(root,"gateway-input-agent.jar")
    b=strict_bytes(jar,1048576)
    need(sha(b)==candidate["jar_sha256"] and gitblob(b)==candidate["jar_git_blob"],"GATEWAY_AGENT_JAR_IDENTITY")
    # Actual release JAR/runtime smoke is owner-pinned through the exact
    # private context and reverified by the private layer tests.
    run([sys.executable,"-B",str(fixed_agent_tool(root,"test_gateway_agent_jar_oci_overlay.py"))],
        scratch,"GATEWAY_AGENT_JAR_TEST")
    return jar,fixed_agent_tool(root,"gateway-input-agent-layer.tar.gz")

def exact_raw(raw,expected):
    if hashed(raw)==expected:return raw
    # Some CLI transports append a single record terminator; permit only
    # exact originally pinned wire bytes with that one terminator removed.
    if raw.endswith(b"\n") and hashed(raw[:-1])==expected:return raw[:-1]
    raise GatewayHeld("GATEWAY_MANIFEST_BYTE_IDENTITY")
def arm_descriptor(index):
    need(type(index) is dict and type(index.get("manifests")) is list,"GATEWAY_BASE_INDEX")
    require=[x for x in index["manifests"] if isinstance(x,dict)
             and x.get("platform",{}).get("os")=="linux"
             and x.get("platform",{}).get("architecture")=="arm64"
             and x.get("platform",{}).get("variant") in (None,"v8")]
    need(len(require)==1 and match(DIGEST,require[0].get("digest")) and type(require[0].get("size")) is int,"GATEWAY_BASE_ARM64")
    return require[0]
def link_verified_blob(directory,bucket,desc):
    d=desc.get("digest");size=desc.get("size")
    need(match(DIGEST,d) and type(size) is int and size>0,"GATEWAY_PARENT_DESCRIPTOR")
    choices=[p for p in (directory/d[7:],directory/(d[7:]+".tar")) if p.exists()]
    need(len(choices)==1,"GATEWAY_PARENT_LAYER_NOT_RETAINED")
    st=choices[0].lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size==size,"GATEWAY_PARENT_LAYER_IDENTITY")
    target=bucket/d[7:]
    if not target.exists():os.link(choices[0],target,follow_symlinks=False)
def materialize_parent(scratch,candidate):
    parent=candidate["parent_image"];pin=parent.split("@",1)[1]
    run(["skopeo","--version"],scratch,"GATEWAY_SKOPEO_UNAVAILABLE")
    raw=exact_raw(run(["skopeo","inspect","--raw","docker://"+parent],scratch,"GATEWAY_BASE_INDEX_READ"),pin)
    try:index=json.loads(raw)
    except Exception:raise GatewayHeld("GATEWAY_BASE_INDEX") from None
    arm=arm_descriptor(index);directory=scratch/"parent-dir";directory.mkdir(mode=0o700)
    run(["skopeo","copy","--preserve-digests","docker://"+UPSTREAM_REPO+"@"+arm["digest"],"dir:"+str(directory)],
        scratch,"GATEWAY_BASE_LAYER_COPY",timeout=900)
    am=exact_raw(strict_bytes(directory/"manifest.json",262144),arm["digest"])
    need(len(am)==arm["size"],"GATEWAY_BASE_MANIFEST_SIZE")
    manifest=json.loads(am);base=scratch/"base-oci";bucket=base/"blobs"/"sha256";bucket.mkdir(parents=True,mode=0o700)
    (bucket/pin[7:]).write_bytes(raw);(bucket/arm["digest"][7:]).write_bytes(am)
    for descriptor in [manifest["config"],*manifest["layers"]]:link_verified_blob(directory,bucket,descriptor)
    (base/"oci-layout").write_bytes(canonical({"imageLayoutVersion":"1.0.0"}))
    (base/"index.json").write_bytes(canonical({"schemaVersion":2,"manifests":[
        {"mediaType":index["mediaType"],"digest":pin,"size":len(raw)}]}))
    return base
def materialize_agent_parent(scratch,candidate,auth):
    parent=candidate["parent_image"];pin=parent.split("@",1)[1]
    run(["skopeo","--version"],scratch,"GATEWAY_SKOPEO_UNAVAILABLE")
    raw=exact_raw(run(["skopeo","inspect","--raw","--authfile",str(auth),"docker://"+parent],scratch,"GATEWAY_PRIVATE_BASE_MANIFEST_READ"),pin)
    try:manifest=json.loads(raw)
    except Exception:raise GatewayHeld("GATEWAY_PRIVATE_BASE_MANIFEST") from None
    need(type(manifest) is dict and manifest.get("schemaVersion")==2 and manifest.get("mediaType") in ("application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.v2+json") and type(manifest.get("layers")) is list,"GATEWAY_PRIVATE_BASE_MANIFEST")
    directory=scratch/"parent-dir";directory.mkdir(mode=0o700)
    run(["skopeo","copy","--preserve-digests","--src-authfile",str(auth),"docker://"+parent,"dir:"+str(directory)],scratch,"GATEWAY_PRIVATE_BASE_LAYER_COPY",timeout=900)
    retained=exact_raw(strict_bytes(directory/"manifest.json",262144),pin)
    need(retained==raw,"GATEWAY_MANIFEST_BYTE_IDENTITY")
    base=scratch/"base-oci";bucket=base/"blobs"/"sha256";bucket.mkdir(parents=True,mode=0o700)
    (bucket/pin[7:]).write_bytes(raw)
    for descriptor in [manifest["config"],*manifest["layers"]]:link_verified_blob(directory,bucket,descriptor)
    (base/"oci-layout").write_bytes(canonical({"imageLayoutVersion":"1.0.0"}))
    (base/"index.json").write_bytes(canonical({"schemaVersion":2,"manifests":[
        {"mediaType":manifest["mediaType"],"digest":pin,"size":len(raw),"platform":{"os":"linux","architecture":"arm64"}}]}))
    return base
def build_agent_verified(root,scratch,candidate,auth):
    jar,layer=prepare_agent_context(root,scratch,candidate)
    base=materialize_agent_parent(scratch,candidate,auth)
    out=scratch/"candidate-oci";out.mkdir(mode=0o700)
    answer=run([sys.executable,"-I","-B",str(fixed_agent_tool(root,"assemble_gateway_agent_jar_oci_overlay.py")),
        "--base-oci",str(base),"--exact-jar",str(jar),"--exact-layer",str(layer),"--private-output",str(out)],
        scratch,"GATEWAY_AGENT_EXACT_OCI_ASSEMBLY",timeout=900)
    try:proof=json.loads(answer)
    except Exception:raise GatewayHeld("GATEWAY_AGENT_OCI_RECEIPT") from None
    need(proof.get("status")=="EXACT_GATEWAY_AGENT_JAR_OVERLAY_BUILT_OFFLINE_NOT_ADMITTED"
         and match(DIGEST,proof.get("image_manifest_digest"))
         and proof.get("jar_git_blob")==candidate["jar_git_blob"] and proof.get("jar_sha256")==candidate["jar_sha256"]
         and proof.get("parent_image_manifest")==candidate["parent_image"].split("@",1)[1]
         and proof.get("unchanged_image_runtime_configuration") is True
         and proof.get("runtime_authority") is False and proof.get("registry_write") is False,
         "GATEWAY_AGENT_OCI_RECEIPT")
    return out,proof["image_manifest_digest"]

def build_verified(root,scratch,candidate):
    controller=prepare_context(root,scratch,candidate)
    base=materialize_parent(scratch,candidate)
    out=scratch/"candidate-oci";out.mkdir(mode=0o700)
    answer=run([sys.executable,"-I","-B",fixed_private_tool(root,"assemble_gateway_oci_overlay.py"),
        "--base-oci",str(base),"--exact-controller",str(controller),"--private-output",str(out)],
        scratch,"GATEWAY_EXACT_OCI_ASSEMBLY",timeout=900)
    try:proof=json.loads(answer)
    except Exception:raise GatewayHeld("GATEWAY_OCI_RECEIPT") from None
    verify=proof.get("offline_verifier") or {}
    need(proof.get("status")=="EXACT_GATEWAY_OVERLAY_BUILT_OFFLINE_NOT_ADMITTED"
         and match(DIGEST,proof.get("image_manifest_digest"))
         and proof["image_manifest_digest"]==verify.get("candidate_arm64_manifest")
         and verify.get("controller_git_blob")==candidate["controller_git_blob"]
         and verify.get("controller_sha256")==candidate["controller_sha256"]
         and verify.get("incumbent_index_digest")==candidate["parent_image"].split("@",1)[1]
         and verify.get("unchanged_image_runtime_configuration") is True
         and verify.get("runtime_authority") is False,"GATEWAY_EXACT_OCI_RECEIPT")
    return out,proof["image_manifest_digest"]
def publish_gateway_overlay(root,scratch,candidate,pat):
    validate_candidate(candidate)
    verify_publisher_identity(pat)
    verify_package(pat,candidate) # Check fixed owner-enrolled private package before build.
    agent=candidate["profile"]==AGENT_PROFILE
    short=sha(candidate["campaign_id"].encode())[:16]
    target=candidate["target_registry"]+":gateway-"+short
    auth=scratch/"gateway-auth.json"
    def login():
        run(["skopeo","login","--authfile",str(auth),"--username","XoticHaze","--password-stdin","ghcr.io"],
            scratch,"GATEWAY_REGISTRY_AUTH",stdin=(pat+"\n").encode())
    try:
        if agent:
            # Same existing private package credential: read pinned private
            # incumbent, then publish one independently verified child.
            login();layout,manifest=build_agent_verified(root,scratch,candidate,auth)
        else:
            layout,manifest=build_verified(root,scratch,candidate)
        verify_package(pat,candidate) # Recheck immediately before the only mutation.
        if not agent:login()
        run(["skopeo","copy","--preserve-digests","--dest-authfile",str(auth),
             "oci:"+str(layout),"docker://"+target],scratch,"GATEWAY_REGISTRY_PUSH_HELD",timeout=1200)
        remote=run(["skopeo","inspect","--raw","--authfile",str(auth),
                    "docker://"+candidate["target_registry"]+"@"+manifest],scratch,"GATEWAY_DIRECT_MANIFEST_READBACK")
        exact_raw(remote,manifest)
        verify_package(pat,candidate)
    finally:
        if auth.exists():auth.unlink()
    return {"status":"PRIVATE_GATEWAY_EXACT_MANIFEST_VERIFIED","immutable_image":candidate["target_registry"]+"@"+manifest,
            "private_campaign_tag":target,"broker_mutation":False,"runtime_authority":False}
