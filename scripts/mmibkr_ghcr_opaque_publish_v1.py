#!/usr/bin/env python3
"""Image-only GHCR extension to the EXISTING public-runtime publisher.

The public fire/request/log/receipt never contains a private source ref.
Fleet OIDC fetches a PRIVATE owner-approved candidate and exact private archive.
The existing GHCR PAT pushes only to the already-private canonical package.
No orders, Gateway access, root approval, or running Pi mutation.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen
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
              stage: str = "NATIVE_OR_REGISTRY_COMMAND"):
    try:
        p = subprocess.run(argv, text=True, input=stdin,
                           capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        label=stage if stage in {"IMAGE_BUILD","IMAGE_INSPECT_LOCAL","IMAGE_TAG","REGISTRY_DIGEST_INSPECT"} or re.fullmatch(r"NATIVE_SUITE_0[1-6]",stage) or stage=="NATIVE_RUNTIME_CANARY" else "HOST_EXECUTION"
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
        fixed_run([
            "docker", "build", "--platform", "linux/arm64",
            "--build-arg", "MMIBKR_SELECTED_SOURCE_SHA=" + src,
            "--file", str(root / "deploy/pi-bot/Dockerfile"),
            "--tag", local_tag, str(root),
        ], timeout=1600, stage="IMAGE_BUILD")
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
