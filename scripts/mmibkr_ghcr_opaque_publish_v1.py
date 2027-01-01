#!/usr/bin/env python3
"""Image-only GHCR extension to the EXISTING public-runtime publisher.

The public fire/request/log/receipt never contains a private source ref.
Fleet OIDC fetches a PRIVATE owner-approved candidate and exact private archive.
The existing GHCR PAT pushes only to the already-private canonical package.
No orders, Gateway access, root approval, or running Pi mutation.
"""
from __future__ import annotations

import contextlib
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.parse import urlencode
from urllib.error import HTTPError

# Script invocation sets sys.path[0] to /repo/scripts, not /repo.
# Restore the reviewed public runtime package root before importing scripts.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.mmibkr_fleet_private_source_consumer_v1 import (
    _oidc_token, materialize,
)

FLEET = "https://fleet-authority.slenderiq.workers.dev"
REGISTRY = "ghcr.io/xotichaze/mmibkr-pi-canonical-private-20261030"
PACKAGE_API = "https://api.github.com/users/XoticHaze/packages/container/mmibkr-pi-canonical-private-20261030"
SHA = re.compile(r"^[a-f0-9]{40}$")
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")
NATIVE = (
    "test_pi_root_external_baseline_owner_epoch_20261106",
    "test_pi_canonical_live_fill_commit_bridge_20261106",
    "test_pi_canonical_pending_live_fill_recovery_20261106",
    "test_pi_canonical_account_margin_cap_bridge_20261106",
    "test_pi_canonical_margin_call_binding_20261106",
    "test_selected_runtime_live_execution_ledger_v1",
)
# Execute the *actual* native unittest suite and reject 0 collected tests,
# import-failure pseudo-tests, failed cases or a partial run. Output is local.
NATIVE_RUNNER = r"""
import pathlib,sys,unittest
name=sys.argv[1]
allowed=set(__import__('json').loads(sys.argv[2]))
if name not in allowed: sys.exit(79)
root=pathlib.Path('/app')
test=root/'tests'/(name+'.py')
if not test.is_file() or test.stat().st_size<1:sys.exit(80)
sys.path.insert(0,str(root))
suite=unittest.TestLoader().discover(start_dir=str(root/'tests'),
                                    pattern=name+'.py',top_level_dir=str(root))
count=suite.countTestCases()
if count<1:sys.exit(81)
result=unittest.TextTestRunner(verbosity=0).run(suite)
if not result.wasSuccessful() or result.testsRun!=count:sys.exit(82)
print('CCPI_COUNT='+str(count))
"""


class Held(Exception):
    def __init__(self, stage: str):
        self.stage = stage
        super().__init__(stage)


def _fixed_command_failure(stage, stdout, stderr, returncode):
    """Fixed classification only; never return subprocess output or arguments."""
    if stage == "DELTA_OVERLAY_SMOKE":
        if returncode == 73 and "DELTA_OVERLAY_MODULE_NOT_FOUND" in str(stderr or ""):
            return "DELTA_OVERLAY_SMOKE_MODULE_NOT_FOUND"
        if returncode == 74 and "DELTA_OVERLAY_IMPORT_ERROR" in str(stderr or ""):
            return "DELTA_OVERLAY_SMOKE_IMPORT_ERROR"
        if returncode == 75 and "DELTA_OVERLAY_MARKER_COUNT_HELD" in str(stderr or ""):
            return "DELTA_OVERLAY_SMOKE_MARKER_COUNT_HELD"
        return "DELTA_OVERLAY_SMOKE_COMMAND_HELD"
    if stage == "IMAGE_BUILD":
        detail = (str(stdout or "") + "\n" + str(stderr or "")).lower()
        if "no matching distribution found" in detail or "could not find a version that satisfies" in detail:
            return "IMAGE_BUILD_WHEEL_UNAVAILABLE"
        if "no space left on device" in detail or "disk quota exceeded" in detail:
            return "IMAGE_BUILD_STORAGE"
        if any(x in detail for x in ("temporary failure in name resolution", "could not resolve host", "network is unreachable", "connection timed out", "tls handshake timeout")):
            return "IMAGE_BUILD_NETWORK"
        if "pull access denied" in detail or "failed to authorize" in detail:
            return "IMAGE_BUILD_PARENT_ACCESS"
        return "IMAGE_BUILD_OTHER"
    if re.fullmatch(r"NATIVE_SUITE_0[1-6]",stage) or stage == "NATIVE_RUNTIME_CANARY":
        detail=(str(stdout or "")+"\n"+str(stderr or "")).lower()
        if returncode == 125:
            if any(x in detail for x in ("invalid mount config","bind source path does not exist","mount source path","error mounting")):
                return stage+"_CONTAINER_MOUNT_HELD"
            if any(x in detail for x in ("cgroup","memory limit","cpu quota","cpus","resource limit")):
                return stage+"_CONTAINER_RESOURCE_HELD"
            if "permission denied" in detail or "operation not permitted" in detail:
                return stage+"_CONTAINER_PERMISSION_HELD"
            return stage+"_DOCKER_RUN_REFUSED_125"
        if returncode in (126,127):
            return stage+"_ENTRYPOINT_HELD_"+str(returncode)
        if returncode == 137:
            return stage+"_PROCESS_KILLED_137"
        if returncode == 1:
            if "start directory is not importable" in detail:
                return stage+"_TEST_DISCOVERY_DIRECTORY_HELD"
            if "modulenotfounderror" in detail or "importerror" in detail:
                return stage+"_PYTHON_IMPORT_HELD"
            if "permissionerror" in detail:
                return stage+"_PYTHON_PERMISSION_HELD"
            return stage+"_PYTHON_EXIT_1"
        if returncode == 79:
            return stage+"_SUITE_NOT_ADMITTED"
        if returncode == 80:
            return stage+"_FILE_MISSING"
        if returncode == 81:
            return stage+"_ZERO_TESTS"
        if returncode == 82:
            return stage+"_TEST_FAILURE"
        return stage+"_COMMAND_EXIT_"+str(returncode) if type(returncode) is int and 0<returncode<=255 else stage+"_COMMAND_HELD"
    if stage in {"IMAGE_INSPECT_LOCAL","IMAGE_TAG","REGISTRY_DIGEST_INSPECT"}:
        return stage+"_HELD"
    return "NATIVE_OR_REGISTRY_COMMAND"


def fixed_run(argv: list[str], *, stdin: str | None = None, timeout: int = 120,
              stage: str = "NATIVE_OR_REGISTRY_COMMAND", env=None):
    try:
        p = subprocess.run(argv, text=True, input=stdin,
                           capture_output=True, timeout=timeout, check=False, env=env)
    except subprocess.TimeoutExpired:
        label=stage if stage in {"IMAGE_BUILD","IMAGE_INSPECT_LOCAL","IMAGE_TAG","REGISTRY_DIGEST_INSPECT","DELTA_OVERLAY_SMOKE"} or re.fullmatch(r"NATIVE_SUITE_0[1-6]",stage) or stage=="NATIVE_RUNTIME_CANARY" else "HOST_EXECUTION"
        raise Held(label+"_TIMEOUT") from None
    except OSError:
        raise Held("HOST_EXECUTION") from None
    if p.returncode:
        raise Held(_fixed_command_failure(stage,p.stdout,p.stderr,p.returncode))
    return p.stdout


def existing_private_package(pat: str) -> None:
    req = Request(PACKAGE_API, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + pat,
        "User-Agent": "mmibkr-opaque-ghcr-private-package-v1",
    })
    try:
        with urlopen(req, timeout=25) as response:
            obj = json.load(response)
    except Exception:
        raise Held("PRIVATE_PACKAGE_READ")
    if obj.get("name") != REGISTRY.rsplit("/", 1)[1] or obj.get("visibility") != "private":
        raise Held("PRIVATE_PACKAGE_VISIBILITY")


def private_candidate(run_id: str):
    req = Request(FLEET + "/v1/source-vault/pi-image-candidate",
                  method="POST", data=b"{}", headers={
                      "Authorization": "Bearer " + _oidc_token(),
                      "x-mmibkr-caller-run-id": run_id,
                      "content-type": "application/json",
                      "cache-control": "no-store",
                      "User-Agent": "mmibkr-fleet-private-source-consumer-v1",
                      "Accept": "application/json",
                  })
    try:
        with urlopen(req, timeout=45) as response:
            obj = json.load(response)
    except HTTPError as exc:
        # Return only status + bounded category; never HTTP body, host, token,
        # identity, private SHA or arbitrary upstream error text.
        status = str(exc.code) if exc.code in {401, 403, 404, 429, 500, 502, 503} else "OTHER"
        headers = exc.headers or {}
        kind = str(headers.get("Content-Type") or "").lower().split(";", 1)[0]
        if kind == "text/html":
            classification = "EDGE_HTML"
        elif kind == "application/json":
            classification = "JSON"
        else:
            classification = "OTHER_CONTENT_TYPE"
        raise Held("PRIVATE_CANDIDATE_HTTP_" + status + "_" + classification)
    except Exception:
        raise Held("PRIVATE_CANDIDATE_TRANSPORT")
    if type(obj) is dict and obj.get("schema")=="mmibkr.pi_ghcr_opaque_candidate.v2":
        # Same authenticated private candidate endpoint, separately scoped role.
        from scripts.gateway_opaque_producer import GatewayHeld, validate_candidate
        try:
            return validate_candidate(obj)
        except GatewayHeld as exc:
            raise Held(str(exc)) from None
    if (type(obj) is not dict
            or obj.get("schema") != "mmibkr.pi_ghcr_opaque_candidate.v1"
            or obj.get("broker_authorized") is not False
            or obj.get("publication_only") is not True
            or not SHA.fullmatch(str(obj.get("source_sha") or ""))
            or tuple(obj.get("native_brokerless_suites") or ()) != NATIVE):
        raise Held("CANDIDATE_POLICY")
    return str(obj["source_sha"])



def classify_materialization_error(exc: Exception) -> str:
    """Map only exact local error prefixes to public-safe categorical markers."""
    if isinstance(exc, TimeoutError):
        return "SOURCE_VAULT_TIMEOUT"
    if isinstance(exc, OSError):
        return "SOURCE_VAULT_IO"
    if type(exc) is not RuntimeError:
        return "SOURCE_VAULT_MATERIALIZATION_UNCLASSIFIED"
    message = str(exc)
    match = re.fullmatch(r"fleet_private_source_(stream|attest)_http_(400|401|403|404|409|410|413|422|429|500|502|503|504):[\s\S]*", message)
    if match:
        return "SOURCE_VAULT_" + match.group(1).upper() + "_HTTP_" + match.group(2)
    classified = {
        "github_oidc_environment_missing": "SOURCE_VAULT_OIDC_ENV",
        "github_oidc_token_invalid": "SOURCE_VAULT_OIDC_TOKEN",
        "fleet_private_source_sha_header_rejected": "SOURCE_VAULT_IDENTITY",
        "fleet_private_source_stream_id_rejected": "SOURCE_VAULT_STREAM_ID",
        "fleet_private_source_transport_rejected": "SOURCE_VAULT_TRANSPORT",
        "fleet_private_source_token_boundary_rejected": "SOURCE_VAULT_CREDENTIAL_BOUNDARY",
        "fleet_private_source_expected_size_rejected": "SOURCE_VAULT_SIZE",
        "fleet_private_source_archive_size_rejected": "SOURCE_VAULT_SIZE",
        "fleet_private_source_archive_empty": "SOURCE_VAULT_EMPTY",
        "fleet_private_source_archive_size_mismatch": "SOURCE_VAULT_SIZE",
        "fleet_private_source_attestation_rejected": "SOURCE_VAULT_ATTESTATION",
        "source_archive_runtime_root_incomplete": "SOURCE_VAULT_RUNTIME_ROOT",
        "source_archive_expansion_rejected": "SOURCE_VAULT_EXPANSION_BOUND",
        "source_archive_path_rejected": "SOURCE_VAULT_ARCHIVE_PATH",
        "source_archive_special_member_rejected": "SOURCE_VAULT_ARCHIVE_TYPE",
        "source_archive_single_root_required": "SOURCE_VAULT_ARCHIVE_ROOT",
        "source_archive_escape_rejected": "SOURCE_VAULT_ARCHIVE_PATH",
        "source_archive_member_type_rejected": "SOURCE_VAULT_ARCHIVE_TYPE",
        "source_archive_member_unreadable": "SOURCE_VAULT_ARCHIVE_READ",
    }
    return classified.get(message, "SOURCE_VAULT_MATERIALIZATION_UNCLASSIFIED")

def native_runner_identity(root: Path):
    """The private archive is runner-owned under umask 077.
    
    Running UID 0 with ALL capabilities dropped cannot traverse the runner's
    private 0700 directories. Use the same non-root UID/GID that owns the
    already verified source, without widening filesystem permissions.
    """
    uid,gid=os.getuid(),os.getgid()
    try:
        st=root.stat()
    except OSError:
        raise Held("NATIVE_SOURCE_ACCESS_IDENTITY") from None
    if (uid<=0 or gid<=0 or root.is_symlink() or not stat.S_ISDIR(st.st_mode)
            or st.st_uid!=uid or st.st_gid!=gid
            or st.st_mode & 0o500 != 0o500 or st.st_mode & 0o022):
        raise Held("NATIVE_SOURCE_ACCESS_IDENTITY")
    return f"{uid}:{gid}"


# The optional descriptor exists only in owner-approved private source.
# No private refs or file hashes are emitted in public logs.
DELTA_FILES = ("main.py", "strategies/features/crw_pine.py",
               "strategies/python/crw_score_multi_mode.py", "strategy.py")
DELTA_MANIFEST = "deploy/pi-bot/delta-manifest.json"
DELTA_V2_BASE_FILES = frozenset((*DELTA_FILES, "runtime_selected_universe_14tu.py",
                                "selected_runtime_builder_binding_14th31eb_impl.py"))
# The reviewed convergence source has precisely these six changed inherited
# Python files. Keep the earlier v2 subsets valid; additional paths are
# admitted only together as this finite cohort, never arbitrary path input.
DELTA_V2_CONVERGENCE_FILES = frozenset((
    "autotuner_campaign_planner.py",
    "autotuner_campaign_runner.py",
    "autotuner_parameter_consumption.py",
    "main.py",
    "scripts/research/mnq_dca_path_outcomes.py",
    "timeframe_adapters.py",
))
DELTA_V2_COLLECTOR_FILES = DELTA_V2_CONVERGENCE_FILES | {"futures_manager.py"}
# Exact finite cohort for selected futures data acquisition and calendar/W96
# continuity. No additional paths or file-count/layer bounds are relaxed.
DELTA_V2_MNQ_MINUTE_RECOVERY_FILES = frozenset((
    "futures_contract_registry.py",
    "futures_manager.py",
    "main.py",
    "timeframe_adapters.py",
))
# Exact selected data-only persistent subscription cohort. Existing limits,
# parent checks and all earlier accepted sets remain unchanged.
DELTA_V2_SELECTED_BAR_STREAM_FILES = frozenset((
    "data_manager.py", "futures_manager.py", "main.py", "market_data_request_contract.py",
))
DELTA_V2_FILES = DELTA_V2_BASE_FILES | DELTA_V2_COLLECTOR_FILES | DELTA_V2_MNQ_MINUTE_RECOVERY_FILES | DELTA_V2_SELECTED_BAR_STREAM_FILES
# An exact shared subscription-owner correction need not change its consumers.
DELTA_V2_BAR_PROGRESS_FILES = frozenset(("market_data_request_contract.py",))
DELTA_V2_MAX_FILES = 7
DELTA_REVIEW = "deploy/pi-bot/delta-review.json"
DELTA_V2_TOTAL = 2 * 1024 * 1024

def delta_descriptor(d, root, src):
    """Private approved descriptor: independently verified complete diff remains a review prerequisite."""
    if type(d) is not dict:
        raise Held("DELTA_DESCRIPTOR")
    schema = d.get("schema")
    common = {"schema", "parent_source_sha", "parent_image", "files",
              "parent_dockerfile", "smoke_git_blob"}
    if schema == "mmibkr.pi_bot_thin_delta.v1":
        fields, reviewed = common | {"w96_source_sha"}, "w96_source_sha"
    elif schema == "mmibkr.pi_bot_thin_delta.v2":
        fields, reviewed = common | {"reviewed_runtime_source_sha", "review_git_blob"}, "reviewed_runtime_source_sha"
    else:
        raise Held("DELTA_DESCRIPTOR")
    if (set(d) != fields
            or not all(SHA.fullmatch(str(d[k])) for k in
                       ("parent_source_sha", reviewed, "parent_dockerfile", "smoke_git_blob"))
            or len({src, d["parent_source_sha"], d[reviewed]}) != 3
            or not isinstance(d["parent_image"], str)
            or not d["parent_image"].startswith(REGISTRY + "@")
            or not DIGEST.fullmatch(d["parent_image"].split("@", 1)[1])
            or type(d["files"]) is not list):
        raise Held("DELTA_DESCRIPTOR")
    if schema == "mmibkr.pi_bot_thin_delta.v1":
        if len(d["files"]) != len(DELTA_FILES):
            raise Held("DELTA_DESCRIPTOR")
        return DELTA_FILES
    if not 1 <= len(d["files"]) <= DELTA_V2_MAX_FILES:
        raise Held("DELTA_FILE_POLICY")
    paths = [row.get("path") for row in d["files"] if type(row) is dict]
    if (len(paths) != len(d["files"])
            or any(type(path) is not str or path not in DELTA_V2_FILES for path in paths)
            or paths != sorted(set(paths))
            or (not set(paths) <= DELTA_V2_BASE_FILES
                # A single inherited Python file from the previously admitted
                # MNQ recovery cohort may need a standalone correction. The
                # exact private review, parent preimage and overlay smoke still
                # apply. Do not permit arbitrary mixed cohorts or new paths.
                and not (len(paths) == 1 and set(paths) <= DELTA_V2_MNQ_MINUTE_RECOVERY_FILES)
                and set(paths) not in (DELTA_V2_CONVERGENCE_FILES, DELTA_V2_COLLECTOR_FILES,
                                      DELTA_V2_MNQ_MINUTE_RECOVERY_FILES, DELTA_V2_SELECTED_BAR_STREAM_FILES, DELTA_V2_BAR_PROGRESS_FILES))):
        raise Held("DELTA_FILE_POLICY")
    review_raw = delta_bytes(root, DELTA_REVIEW, 16384)
    if not SHA.fullmatch(str(d["review_git_blob"])) or delta_gitblob(review_raw) != d["review_git_blob"]:
        raise Held("DELTA_REVIEW_IDENTITY")
    review = json.loads(review_raw)
    if (type(review) is not dict or set(review) != {"schema", "parent_source_sha",
            "reviewed_runtime_source_sha", "parent_tree_sha", "reviewed_tree_sha", "files"}
            or review["schema"] != "mmibkr.pi_bot_thin_delta_review.v1"
            or review["parent_source_sha"] != d["parent_source_sha"]
            or review["reviewed_runtime_source_sha"] != d[reviewed]
            or review["files"] != d["files"]
            or not all(SHA.fullmatch(str(review[k])) for k in ("parent_tree_sha", "reviewed_tree_sha"))
            or review["parent_tree_sha"] == review["reviewed_tree_sha"]):
        raise Held("DELTA_REVIEW_IDENTITY")
    # This verifies the exact review bytes selected by the approved source, not
    # independently the parent's private tree; that is the release review's job.
    return tuple(paths)

def delta_bytes(root, path, limit):
    p = root / path
    if p.is_symlink() or not p.resolve().is_relative_to(root.resolve()):
        raise Held("DELTA_SOURCE_PATH")
    with p.open("rb") as f:
        st = os.fstat(f.fileno())
        data = f.read(limit + 1)
    if not stat.S_ISREG(st.st_mode) or not 0 < len(data) == st.st_size <= limit:
        raise Held("DELTA_SOURCE_BOUND")
    return data

def delta_gitblob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data,
                        usedforsecurity=False).hexdigest()

def delta_prepare(root, scratch, src):
    p = root / DELTA_MANIFEST
    if not p.exists() and not p.is_symlink():
        return None
    d = json.loads(delta_bytes(root, DELTA_MANIFEST, 16384))
    paths = delta_descriptor(d, root, src)
    context = scratch / "delta-context"
    context.mkdir(mode=0o700)
    template = ("FROM " + d["parent_image"] + "\nCOPY payload/ /app/\n"
                "ARG MMIBKR_SELECTED_SOURCE_SHA\n"
                'LABEL org.opencontainers.image.revision="${MMIBKR_SELECTED_SOURCE_SHA}"\n')
    if delta_bytes(root, "deploy/pi-bot/Dockerfile", 4096) != template.encode():
        raise Held("DELTA_DOCKERFILE")
    (context / "Dockerfile").write_text(template, encoding="utf-8")
    before = {}
    after = {}
    total = 0
    for path, row in zip(paths, d["files"]):
        if (type(row) is not dict or set(row) != {"path", "before", "after"}
                or row["path"] != path or not SHA.fullmatch(str(row["before"]))
                or not SHA.fullmatch(str(row["after"])) or row["before"] == row["after"]):
            raise Held("DELTA_FILE_POLICY")
        data = delta_bytes(root, path, 2 * 1024 * 1024)
        total += len(data)
        if d["schema"] == "mmibkr.pi_bot_thin_delta.v2" and total > DELTA_V2_TOTAL:
            raise Held("DELTA_SOURCE_BOUND")
        if delta_gitblob(data) != row["after"]:
            raise Held("DELTA_POSTIMAGE")
        target = context / "payload" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
        before[path], after[path] = row["before"], row["after"]
    smoke = delta_bytes(root, "deploy/pi-bot/delta-smoke.py", 16384)
    if delta_gitblob(smoke) != d["smoke_git_blob"]:
        raise Held("DELTA_SMOKE_IDENTITY")
    return d, context, before, after, smoke.decode("utf-8")

class NoRegistryRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def delta_registry_manifest(pat, reference, absent_ok=False):
    # Fetch only the fixed private package; no arbitrary host or redirect.
    repo = REGISTRY.split("/", 1)[1]
    opener = build_opener(NoRegistryRedirect())
    try:
        request = Request("https://ghcr.io/token?" + urlencode({
            "service": "ghcr.io", "scope": "repository:" + repo + ":pull"}),
            headers={"Authorization": "Basic " + base64.b64encode(
                ("XoticHaze:" + pat).encode()).decode()})
        with opener.open(request, timeout=30) as response:
            token_obj = json.loads(response.read(65537))
        token = token_obj.get("token")
        if not isinstance(token, str) or not 0 < len(token) <= 16384:
            raise Held("DELTA_REGISTRY_TOKEN")
        request = Request("https://ghcr.io/v2/" + repo + "/manifests/" + reference,
            headers={"Authorization": "Bearer " + token,
                "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"})
        with opener.open(request, timeout=30) as response:
            raw = response.read(262145)
            observed = response.headers.get("Docker-Content-Digest")
    except HTTPError as exc:
        if absent_ok and exc.code == 404 and "request" in locals() and "/manifests/" in request.full_url:
            return None
        raise Held("DELTA_REGISTRY_MANIFEST_HTTP") from None
    except Held:
        raise
    except Exception:
        raise Held("DELTA_REGISTRY_TRANSPORT") from None
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if len(raw) > 262144 or observed != digest or (DIGEST.fullmatch(reference) and digest != reference):
        raise Held("DELTA_REGISTRY_MANIFEST_IDENTITY")
    obj = json.loads(raw)
    layers = obj.get("layers")
    if (obj.get("schemaVersion") != 2 or type(layers) is not list or not layers
            or len(layers) > 64 or any(type(x) is not dict
                or not DIGEST.fullmatch(str(x.get("digest")))
                or type(x.get("size")) is not int or x["size"] <= 0 for x in layers)):
        raise Held("DELTA_REGISTRY_MANIFEST_SHAPE")
    return layers

def delta_inspect(image, env):
    rows = json.loads(fixed_run(["docker", "image", "inspect", image], env=env,
                               stage="IMAGE_INSPECT_LOCAL"))
    if type(rows) is not list or len(rows) != 1 or rows[0].get("Architecture") != "arm64" or rows[0].get("Os") != "linux":
        raise Held("DELTA_IMAGE_PLATFORM")
    return rows[0]

DELTA_FILE_CHECK = r"""
import hashlib,json,pathlib,sys
for path, expected in json.loads(sys.argv[1]).items():
    p=pathlib.Path('/app')/path
    if not p.is_file() or p.is_symlink():sys.exit(1)
    b=p.read_bytes()
    if hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b,usedforsecurity=False).hexdigest()!=expected:sys.exit(1)
print('DELTA_FILES=PASS')
"""

def delta_file_check(image, expected, env):
    out = fixed_run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--memory", "128m", "--pids-limit", "32", "--entrypoint", "python",
        image, "-I", "-B", "-c", DELTA_FILE_CHECK, json.dumps(expected)],
        env=env, timeout=45)
    if out.strip() != "DELTA_FILES=PASS":
        raise Held("DELTA_RUNTIME_FILE_IDENTITY")

def delta_overlay_smoke(parent, context, smoke, env, *, paths=DELTA_FILES, v2=False):
    # Existing isolated native job, but use the OLD immutable image before
    # building anything. Mount only reviewed replacement files, no Pi data.
    # Preserve the verified parent's configured user. Its private application
    # package directories are root-owned 0700; forcing nobody blocks imports.
    args = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
        "--tmpfs", "/app/data:rw,nosuid,nodev,size=32m,mode=1777",
        "--tmpfs", "/app/logs:rw,nosuid,nodev,size=16m,mode=1777",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--memory", "768m", "--pids-limit", "96",
        "--cpus", "0.75", "--env", "HOME=/tmp", "--env", "MMIBKR_PI_BOT_OWNER_MODE=1"]
    for key in ("ENABLE_LIVE_TRADING", "MM_ENABLE_LIVE_TRADING", "BACKTEST_MODE",
                "MM_BACKTEST_MODE", "BOT_SELECTED_RUNTIME_LIVE_STOCK_CANARY_V1_ENABLED",
                "BOT_SELECTED_RUNTIME_LIVE_OPERATOR_INGRESS_VERIFIED",
                "BOT_SELECTED_RUNTIME_LIVE_PRIVATE_NETWORK_ATTESTED"):
        args += ["--env", key + "=0"]
    for path in paths:
        args += ["--mount", "type=bind,src=" + str(context / "payload" / path)
                 + ",dst=/app/" + path + ",readonly"]
    # Only fixed exception classes leave the private process. Never reveal
    # source paths, module names, tracebacks or exception contents.
    wrapped = ("import sys\ntry:\n    exec(compile(" + repr(smoke)
               + ", '<private-overlay-smoke>', 'exec'))\n"
               "except ModuleNotFoundError:\n"
               "    print('DELTA_OVERLAY_MODULE_NOT_FOUND', file=sys.stderr)\n"
               "    raise SystemExit(73)\n"
               "except ImportError:\n"
               "    print('DELTA_OVERLAY_IMPORT_ERROR', file=sys.stderr)\n"
               "    raise SystemExit(74)\n")
    marker = "OLD_PARENT_THIN_DELTA_OVERLAY=PASS" if v2 else "OLD_PARENT_W96_OVERLAY=PASS"
    if v2:
        # Application logging (including the synthetic hanging-root warning)
        # is private and may use stdout. Keep the outer exact marker contract:
        # capture it inside the isolated process and emit only one genuine
        # complete reviewed-smoke marker after successful execution.
        wrapped = ("import contextlib,io,sys\n"
                   "_private_stdout=io.StringIO()\n"
                   "with contextlib.redirect_stdout(_private_stdout):\n"
                   "    exec(compile(" + repr(wrapped) + ", '<private-marker-wrapper>', 'exec'))\n"
                   "if _private_stdout.getvalue().splitlines().count(" + repr(marker) + ") != 1:\n"
                   "    print('DELTA_OVERLAY_MARKER_COUNT_HELD', file=sys.stderr)\n"
                   "    raise SystemExit(75)\n"
                   "print(" + repr(marker) + ")\n")
    output = fixed_run(args + ["--workdir", "/app", "--entrypoint", "python",
                       parent, "-I", "-B", "-c", wrapped], env=env, timeout=90,
                       stage="DELTA_OVERLAY_SMOKE")
    if (output.strip() != marker if v2 else marker not in output.splitlines()):
        raise Held("DELTA_OVERLAY_SMOKE")
    print("PI_GHCR_OLD_PARENT_OVERLAY_SMOKE=PASS", flush=True)

def delta_build(delta, scratch, pat, src, local_tag):
    d, context, before, after, smoke = delta
    existing_private_package(pat)
    parent = d["parent_image"]
    layers = delta_registry_manifest(pat, parent.split("@", 1)[1])
    if delta_registry_manifest(pat, "pi-" + src[:12], absent_ok=True) is not None:
        raise Held("DELTA_TARGET_TAG_ALREADY_EXISTS")
    cfg = scratch / "docker-parent-auth"
    cfg.mkdir(mode=0o700)
    env = {"PATH": os.environ["PATH"], "HOME": str(scratch),
           "DOCKER_CONFIG": str(cfg), "LANG": "C.UTF-8"}
    try:
        fixed_run(["docker", "login", "ghcr.io", "--username", "XoticHaze", "--password-stdin"],
                  stdin=pat + "\n", env=env, timeout=40)
        fixed_run(["docker", "pull", parent], env=env, timeout=600)
        old = delta_inspect(parent, env)
        config = old.get("Config") or {}
        labels = config.get("Labels") or {}
        if (parent not in (old.get("RepoDigests") or [])
                or config.get("User") != ""
                or labels.get("org.opencontainers.image.revision") != d["parent_source_sha"]
                or labels.get("commandcenter.role") != "pi-canonical-mmibkr-bot-only"
                or config.get("Entrypoint") != ["python", "-m", "scripts.operator.ibkr_pi_canonical_bootstrap_v1"]):
            raise Held("DELTA_PARENT_IDENTITY")
        delta_file_check(parent, before, env)
        delta_overlay_smoke(parent, context, smoke, env, paths=tuple(before),
                            v2=d["schema"] == "mmibkr.pi_bot_thin_delta.v2")
        fixed_run(["docker", "build", "--platform", "linux/arm64",
            "--build-arg", "MMIBKR_SELECTED_SOURCE_SHA=" + src,
            "--file", str(context / "Dockerfile"), "--tag", local_tag, str(context)],
            env=env, timeout=300, stage="IMAGE_BUILD")
        new = delta_inspect(local_tag, env)
        inherited = old["RootFS"]["Layers"]
        actual = new["RootFS"]["Layers"]
        expected_config = dict(config)
        expected_config["Labels"] = dict(labels, **{"org.opencontainers.image.revision": src})
        if (actual[:-1] != inherited or len(actual) != len(inherited) + 1
                or new.get("Config") != expected_config):
            raise Held("DELTA_LOCAL_INHERITANCE")
        delta_file_check(local_tag, after, env)
        print("PI_GHCR_THIN_PARENT_AND_RUNTIME_BYTES=PASS", flush=True)
        return layers
    finally:
        subprocess.run(["docker", "logout", "ghcr.io"], env=env,
                       capture_output=True, timeout=25, check=False)


def publish() -> int:
    if os.environ.get("GITHUB_EVENT_NAME") != "push":
        raise Held("TRIGGER_NOT_PUSH")
    run_id = str(os.environ.get("GITHUB_RUN_ID") or "")
    if not run_id.isdecimal() or not 8 <= len(run_id) <= 20:
        raise Held("RUN_ID")
    pat = os.environ.get("MMIBKR_GHCR_PRIVATE_PUSH_PAT") or ""
    if not pat or len(pat) > 512 or any(c.isspace() for c in pat):
        raise Held("EXISTING_PUBLISHER_PAT_MISSING")
    if os.environ.get("RUNNER_ARCH") != "ARM64":
        raise Held("NOT_NATIVE_ARM64")
    with tempfile.TemporaryDirectory(prefix="mm-opaque-ghcr-", dir=os.environ.get("RUNNER_TEMP") or "/tmp") as td:
        scratch = Path(td)
        os.chmod(scratch, 0o700)
        candidate = private_candidate(run_id)
        src = candidate["source_sha"] if type(candidate) is dict else candidate
        # This is the only source identity: fetched inside the protected job,
        # never in public Git history, workflow inputs, stdout or receipts.
        try:
            with open(os.devnull, "w", encoding="utf-8") as sink, contextlib.redirect_stdout(sink):
                attested = materialize(
                    source_sha=src, run_id=run_id,
                    destination=scratch / "source",
                    archive_output=scratch / "private.tar.gz",
                    output=scratch / "source-attestation.json",
                    authority_base=FLEET,
                )
        except Exception as exc:
            raise Held(classify_materialization_error(exc)) from None
        if (attested.get("ok") is not True
                or attested.get("private_source_attestation_verified") is not True
                or attested.get("source_sha") != src
                or attested.get("runtime_private_repository_token_used") is not False
                or attested.get("fleet_private_source_credential_exposed") is not False):
            raise Held("SOURCE_ATTESTATION")

        root = Path(attested["source_root"]).resolve()
        if type(candidate) is dict:
            if not root.is_dir():
                raise Held("GATEWAY_ATTESTED_SOURCE_ROOT")
            from scripts.gateway_opaque_producer import GatewayHeld, publish_gateway_overlay
            try:
                result=publish_gateway_overlay(root,scratch,candidate,pat)
            except GatewayHeld as exc:
                raise Held(str(exc)) from None
            except Exception:
                raise Held("GATEWAY_OPAQUE_PRODUCER_INTERNAL") from None
            if (result.get("status")!="PRIVATE_GATEWAY_EXACT_MANIFEST_VERIFIED" or
                    result.get("runtime_authority") is not False or result.get("broker_mutation") is not False):
                raise Held("GATEWAY_PRIVATE_RESULT_SHAPE")
            print("PI_GHCR_PRIVATE_IMAGE_PUBLISHED=PASS",flush=True)
            print("PI_GHCR_PRIVATE_DIGEST_READBACK=PASS",flush=True)
            print("PI_GHCR_PUBLISHER_CREDENTIAL_REUSED=YES",flush=True)
            print("PI_GHCR_PUBLIC_PRIVATE_SHA_OR_DIGEST=NONE",flush=True)
            print("PI_GHCR_BROKER_OR_PI_MUTATIONS=NONE",flush=True)
            return 0
        if not root.is_dir() or not (root / "deploy/pi-bot/Dockerfile").is_file():
            raise Held("SOURCE_DOCKERFILE")
        if not (root / "deploy/pi-bot/Dockerfile.dockerignore").is_file():
            raise Held("SOURCE_CONTEXT_GUARD")

        print("PI_GHCR_PRIVATE_SOURCE_ATTESTATION=PASS", flush=True)
        local_tag = "mmibkr-private-pi-opaque:" + run_id
        delta = delta_prepare(root, scratch, src)
        parent_layers = None
        if delta is None:
            fixed_run([
                "docker", "build", "--platform", "linux/arm64",
                "--build-arg", "MMIBKR_SELECTED_SOURCE_SHA=" + src,
                "--file", str(root / "deploy/pi-bot/Dockerfile"),
                "--tag", local_tag, str(root),
            ], timeout=1600, stage="IMAGE_BUILD")
        else:
            parent_layers = delta_build(delta, scratch, pat, src, local_tag)
        print("PI_GHCR_LOCAL_ARM64_BUILD=PASS", flush=True)
        observed = fixed_run(["docker", "image", "inspect", local_tag,
            "--format", '{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}'],stage="IMAGE_INSPECT_LOCAL")
        if observed.strip() != "arm64 " + src:
            raise Held("IMAGE_IDENTITY")

        native_prefix = [
            "docker", "run", "--rm", "--pull", "never", "--network", "none",
            "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
            "--cpus", "0.75", "--memory", "768m", "--pids-limit", "96",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", native_runner_identity(root), "--env", "HOME=/tmp",
            "--mount", "type=bind,src=" + str(root) + ",dst=/app,readonly",
            "--workdir", "/app", "--entrypoint", "python", local_tag,
        ]
        # Distinguish the runner's container/entrypoint/mount from a suite
        # failure. No broker module, package secret or network is accessed.
        canary = fixed_run(native_prefix + ["-c",
            "import pathlib,sys,unittest; root=pathlib.Path('/app/tests'); sys.exit(80) if not (root/'__init__.py').is_file() else None; print('NATIVE_RUNTIME_READY=PASS')"
            ],timeout=30,stage="NATIVE_RUNTIME_CANARY")
        if "NATIVE_RUNTIME_READY=PASS" not in canary:
            raise Held("NATIVE_RUNTIME_CANARY_OUTPUT_HELD")
        print("PI_GHCR_NATIVE_RUNTIME_READY=PASS",flush=True)
        tests_run = 0
        for index,suite in enumerate(NATIVE,1):
            out = fixed_run(native_prefix + ["-c",NATIVE_RUNNER,suite,json.dumps(list(NATIVE))],
                timeout=110,stage=f"NATIVE_SUITE_{index:02d}")
            found = re.search(r"CCPI_COUNT=(\d+)", out)
            if not found or int(found.group(1)) < 1:
                raise Held("NATIVE_ZERO_TESTS")
            tests_run += int(found.group(1))
        if tests_run < len(NATIVE):
            raise Held("NATIVE_TEST_COUNT")
        print("PI_GHCR_BROKERLESS_NATIVE_ACCEPTANCE=PASS")
        print("PI_GHCR_BROKERLESS_TESTS_COLLECTED=" + str(tests_run), flush=True)

        existing_private_package(pat)
        docker_config = scratch / "docker-auth"
        docker_config.mkdir(mode=0o700)
        env = dict(os.environ, DOCKER_CONFIG=str(docker_config))
        # Docker login/logout are sanitized; the temporary config is scrubbed.
        try:
            p = subprocess.run(
                ["docker", "login", "ghcr.io", "--username", "XoticHaze", "--password-stdin"],
                input=pat + "\n", capture_output=True, text=True, env=env, timeout=40,
            )
            if p.returncode:
                raise Held("GHCR_AUTHENTICATION")
            target = REGISTRY + ":pi-" + src[:12]
            fixed_run(["docker", "tag", local_tag, target], timeout=20,stage="IMAGE_TAG")
            result = subprocess.run(["docker", "push", target], capture_output=True,
                                    text=True, env=env, timeout=900)
            if result.returncode:
                err = (result.stderr + result.stdout).lower()
                if "denied" in err or "unauthorized" in err or "permission" in err:
                    raise Held("GHCR_PACKAGE_WRITE_DENIED")
                raise Held("GHCR_PUSH")
            digest_matches = re.findall(r"digest: (sha256:[0-9a-f]{64})", result.stdout + result.stderr)
            if not digest_matches or not DIGEST.fullmatch(digest_matches[-1]):
                raise Held("GHCR_DIGEST_MISSING")
            immutable = REGISTRY + "@" + digest_matches[-1]
            if parent_layers is not None:
                child_layers = delta_registry_manifest(pat, digest_matches[-1])
                if (child_layers[:-1] != parent_layers or len(child_layers) != len(parent_layers) + 1
                        or child_layers[-1]["size"] > 2 * 1024 * 1024):
                    raise Held("DELTA_REGISTRY_LAYER_INHERITANCE")
                print("PI_GHCR_THIN_COMPRESSED_LAYER_REUSE=PASS", flush=True)
            subprocess.run(["docker", "pull", immutable], env=env, text=True,
                           capture_output=True, timeout=600, check=True)
            actual = fixed_run(["docker", "image", "inspect", immutable,
                "--format", '{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}}'],stage="REGISTRY_DIGEST_INSPECT")
            if actual.strip() != "arm64 " + src:
                raise Held("GHCR_DIGEST_IDENTITY")
            existing_private_package(pat)
        except Held:
            raise
        except Exception:
            raise Held("GHCR_PULL_BACK")
        finally:
            subprocess.run(["docker", "logout", "ghcr.io"], env=env,
                           capture_output=True, timeout=25, check=False)

        # The immutable source and digest remain within private GHCR and
        # transient runner memory; no values are published to public logs.
        print("PI_GHCR_PRIVATE_IMAGE_PUBLISHED=PASS", flush=True)
        print("PI_GHCR_PRIVATE_DIGEST_READBACK=PASS", flush=True)
        print("PI_GHCR_PUBLISHER_CREDENTIAL_REUSED=YES", flush=True)
        print("PI_GHCR_PUBLIC_PRIVATE_SHA_OR_DIGEST=NONE", flush=True)
        print("PI_GHCR_BROKER_OR_PI_MUTATIONS=NONE", flush=True)
    return 0


def main() -> int:
    try:
        return publish()
    except Held as exc:
        print("PI_GHCR_PUBLISH_STATUS=HELD")
        print("PI_GHCR_HELD_STAGE=" + exc.stage)
        return 1
    except BaseException:
        # Do not allow upstream GitHub/Docker traceback paths to disclose source.
        print("PI_GHCR_PUBLISH_STATUS=HELD")
        print("PI_GHCR_HELD_STAGE=INTERNAL")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())

