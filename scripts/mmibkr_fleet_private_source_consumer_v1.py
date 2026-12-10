from __future__ import annotations

"""Consume one exact private MM-IBKR source archive through Fleet Authority.

The canonical public runtime authenticates to Fleet with GitHub OIDC. Fleet alone
holds the private GitHub read credential and streams the exact code-pinned archive.
The runtime hashes what it actually receives, safe-extracts it, and asks Fleet to
attest that same run/source/archive tuple for later hot-B1 relay.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
from typing import Any, Callable, Mapping
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

AUDIENCE = "mmibkr-fleet-authority"
ATTEST_SCHEMA = "mmibkr-fleet-private-source-attest-v1"
TRANSPORT = "fleet_authority_oidc_private_archive_stream"
DEFAULT_AUTHORITY_BASE = "https://fleet-authority.slenderiq.workers.dev"
MAX_ARCHIVE_BYTES = 150 * 1024 * 1024
MAX_EXTRACTED_BYTES = 500 * 1024 * 1024
MAX_FILES = 20000
MAX_MEMBERS = 2 * MAX_FILES + 512
STREAM_ID_RE = re.compile(r"^[0-9a-f-]{36}$")


def _valid_sha40(value: str) -> str:
    value = str(value or "").strip().lower()
    if len(value) != 40 or any(ch not in "0123456789abcdef" for ch in value):
        raise RuntimeError("exact_source_sha_required")
    return value


def _oidc_url(base: str) -> str:
    parsed = urlparse(base)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query["audience"] = AUDIENCE
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            urlencode(query),
            parsed.fragment,
        )
    )


def _oidc_token() -> str:
    url = str(os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL") or "")
    token = str(os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN") or "")
    if not url or not token:
        raise RuntimeError("github_oidc_environment_missing")
    req = Request(
        _oidc_url(url),
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "User-Agent": "mmibkr-fleet-private-source-consumer-v1",
        },
    )
    with urlopen(req, timeout=20) as response:
        node = json.load(response)
    value = str(node.get("value") or "")
    if value.count(".") != 2:
        raise RuntimeError("github_oidc_token_invalid")
    return value


def _redacted_http_status(exc):
    # Provider bodies can contain customer or authentication context. Do not
    # consume or retain the body just to produce a bounded diagnostic.
    code = exc.code if exc.code in (401, 403, 404, 409, 429, 500, 502, 503, 504) else 'OTHER'
    try:
        exc.close()
    except (OSError, ValueError):
        pass
    return code



# Stable allowlist used at process boundaries. Provider error bodies, paths,
# raw exception text and exact private artifact identity never cross it.
_ARCHIVE_HTTP = re.compile(
    r"fleet_private_source_(stream|attest)_http_(401|403|404|409|429|500|502|503|504|OTHER)"
)
_ARCHIVE_FIXED_PHASES = {
    "github_oidc_environment_missing": "OIDC_BOOTSTRAP",
    "github_oidc_token_invalid": "OIDC_BOOTSTRAP",
    "fleet_private_source_stream_id_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_sha_header_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_transport_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_token_boundary_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_expected_size_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_archive_size_rejected": "ARCHIVE_VALIDATION",
    "fleet_private_source_archive_empty": "ARCHIVE_VALIDATION",
    "fleet_private_source_archive_size_mismatch": "ARCHIVE_VALIDATION",
    "fleet_private_source_attestation_rejected": "ARCHIVE_ATTESTATION",
    "source_archive_member_budget_rejected": "ARCHIVE_EXTRACTION",
    "source_archive_path_rejected": "ARCHIVE_EXTRACTION",
    "source_archive_single_root_required": "ARCHIVE_EXTRACTION",
    "source_archive_duplicate_path_rejected": "ARCHIVE_EXTRACTION",
    "source_archive_runtime_root_incomplete": "ARCHIVE_EXTRACTION",
    "source_archive_empty": "ARCHIVE_EXTRACTION",
    "source_archive_expansion_rejected": "ARCHIVE_EXTRACTION",
    "source_root_already_exists": "LOCAL_SOURCE_SLOT",
    "local_publication_paths_overlap": "LOCAL_SOURCE_SLOT",
    "local_publication_output_path_unverified": "LOCAL_SOURCE_SLOT",
    "local_publication_previous_output_not_regular": "LOCAL_SOURCE_SLOT",
    "local_publication_preimage_changed": "LOCAL_SOURCE_SLOT",
    "local_publication_rollback_unreconciled": "LOCAL_SOURCE_SLOT",
}


def classify_materialization_hold(exc):
    if type(exc) is not RuntimeError or len(exc.args) != 1 or type(exc.args[0]) is not str:
        return None, None
    reason = exc.args[0]
    match = _ARCHIVE_HTTP.fullmatch(reason)
    if match is not None:
        return ("ARCHIVE_READ" if match[1] == "stream" else "ARCHIVE_ATTESTATION"), match[2]
    return _ARCHIVE_FIXED_PHASES.get(reason), None

def _open_archive_stream(
    authority_base: str,
    source_sha: str,
    run_id: str,
    token: str,
):
    req = Request(
        authority_base.rstrip("/") + f"/v1/source-vault/private-archive/{source_sha}",
        method="GET",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/gzip",
            "X-MMIBKR-Caller-Run-Id": str(run_id),
            "User-Agent": "mmibkr-fleet-private-source-consumer-v1",
        },
    )
    try:
        return urlopen(req, timeout=60)
    except HTTPError as exc:
        raise RuntimeError(
            f"fleet_private_source_stream_http_{_redacted_http_status(exc)}"
        ) from None


def _post_attestation(
    authority_base: str,
    run_id: str,
    token: str,
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    raw = json.dumps(
        dict(payload), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    req = Request(
        authority_base.rstrip("/") + "/v1/source-vault/private-archive/attest",
        data=raw,
        method="POST",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-MMIBKR-Caller-Run-Id": str(run_id),
            "User-Agent": "mmibkr-fleet-private-source-consumer-v1",
        },
    )
    try:
        # Fleet private archive attestation may take longer than the original
        # 30-second read timeout during heavy source-vault publication.
        # A single longer bounded attempt avoids replaying an ambiguous POST:
        # never repeat an attestation request after a socket timeout.
        with urlopen(req, timeout=90) as response:
            return json.load(response)
    except HTTPError as exc:
        raise RuntimeError(
            f"fleet_private_source_attest_http_{_redacted_http_status(exc)}"
        ) from None


def _header(headers: Mapping[str, Any], name: str) -> str:
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return ""


def _extract_github_tar_in_new_private_directory(archive_path: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    target_root = (destination / "mm-ibkr").resolve()
    total = 0
    files = 0

    # The entire replay is still private and unpublished. Validate each
    # streamed header before extraction rather than populating the full
    # header list before either of the output budgets is checked.
    seen: set[tuple[str, ...]] = set()
    first_root = None
    target_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, mode="r|gz") as tf:
        for count, member in enumerate(tf,1):
            if count > MAX_MEMBERS:
                raise RuntimeError("source_archive_member_budget_rejected")
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise RuntimeError("source_archive_path_rejected")
            if first_root is None:
                first_root = path.parts[0]
            if first_root != path.parts[0]:
                raise RuntimeError("source_archive_single_root_required")
            if path.parts in seen:
                raise RuntimeError("source_archive_duplicate_path_rejected")
            seen.add(path.parts)
            if member.issym() or member.islnk() or member.isdev():
                raise RuntimeError("source_archive_special_member_rejected")
            if len(path.parts) == 1:
                if not member.isdir():
                    raise RuntimeError("source_archive_single_root_required")
                continue
            relative = Path(*path.parts[1:])
            target = (target_root / relative).resolve()
            if target != target_root and target_root not in target.parents:
                raise RuntimeError("source_archive_escape_rejected")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise RuntimeError("source_archive_member_type_rejected")
            files += 1
            total += int(member.size or 0)
            if files > MAX_FILES or total > MAX_EXTRACTED_BYTES:
                raise RuntimeError("source_archive_expansion_rejected")
            handle = tf.extractfile(member)
            if handle is None:
                raise RuntimeError("source_archive_member_unreadable")
            target.parent.mkdir(parents=True, exist_ok=True)
            with handle, target.open("xb") as out:
                shutil.copyfileobj(handle,out,length=1024*1024)
            try:
                os.chmod(target,int(member.mode)&0o777)
            except OSError:
                pass
    if first_root is None:
        raise RuntimeError("source_archive_empty")

    if files <= 0 or not (target_root / "Dockerfile.bot").is_file():
        raise RuntimeError("source_archive_runtime_root_incomplete")
    return target_root


def _fresh_runtime_root(destination: Path) -> Path:
    root = destination / "mm-ibkr"
    if root.exists() or root.is_symlink():
        raise RuntimeError("source_root_already_exists")
    return root


def _path_identity(path: Path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    return st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode)


def _check_distinct_local_outputs(destination: Path, archive_output: Path, output: Path):
    # The approved opaque caller already uses three disjoint names inside
    # one private run area. Do not let a standalone caller publish a
    # receipt over the archive or over any member of the staged source.
    names = (destination.resolve() / "mm-ibkr",
             archive_output.resolve(), output.resolve())
    for j, name in enumerate(names):
        for other in names[j + 1:]:
            if name == other or name in other.parents or other in name.parents:
                raise RuntimeError("local_publication_paths_overlap")
    # Fail before fetching an OIDC token or consuming an independent
    # attestation on a plainly unusable local file name. Publication still
    # verifies the exact existing inode in case it changes later.
    for output_path in (archive_output,output):
        try:
            previous = _path_identity(output_path)
        except (OSError, ValueError) as exc:
            raise RuntimeError("local_publication_output_path_unverified") from exc
        if previous is not None and previous[2] != stat.S_IFREG:
            raise RuntimeError("local_publication_previous_output_not_regular")


class _LocalSourcePublication:
    """Roll back our exact staged names in a private per-run workspace.

    This is not an OS transaction across multiple names, authorization of a
    receiver, or permission to replace a different writer's object. The
    receipt remains the last success marker.
    """
    def __init__(self):
        self.files = []
        self.backups = []
        self.runtime = None
        self.runtime_armed = False

    def install(self, staging: Path, target: Path):
        old = _path_identity(target)
        new = _path_identity(staging)
        backup = None
        if old is not None:
            if old[2] != stat.S_IFREG:
                raise RuntimeError("local_publication_previous_output_not_regular")
            folder = Path(tempfile.mkdtemp(prefix=".fleet-private-rollback-", dir=target.parent))
            backup = folder / "preimage"
            self.backups.append((folder, backup))
            os.link(target, backup, follow_symlinks=False)
            if _path_identity(backup) != old:
                raise RuntimeError("local_publication_preimage_changed")
        if _path_identity(target) != old:
            raise RuntimeError("local_publication_preimage_changed")
        # Record prior to the local rename: the syscall may have installed
        # the exact new inode before an error was observed. No network replay.
        self.files.append((target, old, new, backup))
        os.replace(staging, target)

    def reserve_runtime(self, target: Path, staging: Path):
        folder = Path(tempfile.mkdtemp(prefix=".fleet-private-rollback-", dir=target.parent))
        retreat = folder / "our-tree"
        try:
            retreat.mkdir(mode=0o700)
        except OSError:
            folder.rmdir()
            raise
        self.runtime = (target, _path_identity(staging), folder, retreat,
                        _path_identity(retreat))

    def _restore_tree(self):
        if self.runtime is None or not self.runtime_armed:
            return
        target, expected, folder, moved, reservation = self.runtime
        current = _path_identity(target)
        if current is None:
            return
        if current != expected:
            raise RuntimeError("local_publication_runtime_changed")
        # Reserve the retreat before publishing; a final ENOSPC may
        # otherwise prevent making any new directory during rollback.
        if _path_identity(moved) != reservation:
            raise RuntimeError("local_publication_retreat_changed")
        target.rename(moved)
        if _path_identity(moved) != expected:
            # Do not recursively clean a tree if it does not match the
            # one created and published by this attempt.
            if _path_identity(target) is None:
                moved.rename(target)
                folder.rmdir()
            raise RuntimeError("local_publication_runtime_changed")
        shutil.rmtree(moved)
        folder.rmdir()

    def rollback(self):
        held = False
        try:
            self._restore_tree()
        except (OSError, RuntimeError):
            held = True
        for path, old, new, backup in reversed(self.files):
            try:
                actual = _path_identity(path)
                if actual == old:
                    continue
                if actual != new:
                    held = True
                    continue
                if old is None:
                    path.unlink()
                elif _path_identity(backup) == old:
                    os.replace(backup, path)
                else:
                    held = True
            except OSError:
                held = True
        if held:
            raise RuntimeError("local_publication_rollback_unreconciled")

    def cleanup_backups(self):
        if self.runtime is not None:
            _, _, folder, moved, reservation = self.runtime
            try:
                if _path_identity(moved) == reservation:
                    moved.rmdir()
                folder.rmdir()
            except OSError:
                pass
        for folder, backup in self.backups:
            try:
                backup.unlink(missing_ok=True)
                folder.rmdir()
            except OSError:
                # A cleanup routine must not touch another member.
                pass


@contextmanager
def _source_publication():
    journal = _LocalSourcePublication()
    try:
        yield journal
    except BaseException:
        try:
            journal.rollback()
        except (OSError, RuntimeError) as cleanup_error:
            raise RuntimeError("local_publication_rollback_unreconciled") from cleanup_error
        raise
    finally:
        journal.cleanup_backups()


def _safe_extract_github_tar(archive_path: Path, destination: Path, *, journal=None) -> Path:
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    runtime = _fresh_runtime_root(destination)
    # The archive is unpacked away from the published root. Missing or
    # malformed content must never leave a partial/old mixed checkout.
    with tempfile.TemporaryDirectory(dir=destination, prefix=".private-tree-") as work:
        staged = _extract_github_tar_in_new_private_directory(archive_path,Path(work))
        if journal is not None:
            journal.reserve_runtime(runtime, staged)
        _fresh_runtime_root(destination)
        # Same-mount rename. Use an exclusive reservation so a preexisting
        # empty directory does not get replaced by POSIX rename semantics.
        try:
            runtime.mkdir(mode=0o700, exist_ok=False)
        except FileExistsError as exc:
            raise RuntimeError("source_root_already_exists") from exc
        reserved = runtime.stat(follow_symlinks=False)
        if journal is not None:
            journal.runtime_armed = True
        try:
            staged.rename(runtime)
        except OSError:
            try:
                seen = runtime.stat(follow_symlinks=False)
                if (seen.st_dev,seen.st_ino)==(reserved.st_dev,reserved.st_ino):
                    runtime.rmdir()
            except OSError:
                pass
            raise
    return runtime


@contextmanager
def _private_output(path: Path, *, journal=None):
    # Restrict the inode before writing any archive/receipt bytes. A bounded
    # stream failure cannot truncate a previous complete file at this path.
    name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w+b", dir=path.parent,
                                         prefix=".fleet-private-", delete=False) as out:
            name = out.name
            os.fchmod(out.fileno(), 0o600)
            yield out
            out.flush()
            os.fsync(out.fileno())
        if journal is None:
            os.replace(name, path)
        else:
            journal.install(Path(name), path)
        name = None
    finally:
        if name is not None:
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass


def materialize(
    *,
    source_sha: str,
    run_id: str,
    destination: Path,
    archive_output: Path,
    output: Path,
    authority_base: str = DEFAULT_AUTHORITY_BASE,
    token_factory: Callable[[], str] = _oidc_token,
    open_stream: Callable[..., Any] = _open_archive_stream,
    attest_api: Callable[..., dict[str, Any]] = _post_attestation,
) -> dict[str, Any]:
    source_sha = _valid_sha40(source_sha)
    run_id = str(run_id or "").strip()
    if not run_id.isdigit():
        raise RuntimeError("run_id_rejected")

    _check_distinct_local_outputs(destination, archive_output, output)
    _fresh_runtime_root(destination)
    with _source_publication() as journal:
        token = token_factory()
        archive_output.parent.mkdir(parents=True, exist_ok=True)

        digest = hashlib.sha256()
        archive_bytes = 0
        stream_id = ""
        expected_bytes = 0

        with _private_output(archive_output, journal=journal) as out:
            response = open_stream(authority_base, source_sha, run_id, token)
            try:
                headers = response.headers
                observed_sha = _header(headers, "x-mmibkr-source-sha").lower()
                stream_id = _header(headers, "x-mmibkr-source-stream-id")
                transport = _header(headers, "x-mmibkr-source-transport")
                token_exposed = _header(
                    headers, "x-mmibkr-private-source-token-exposed"
                ).lower()
                expected_text = _header(headers, "x-mmibkr-source-archive-bytes")

                if observed_sha != source_sha:
                    raise RuntimeError("fleet_private_source_sha_header_rejected")
                if not STREAM_ID_RE.fullmatch(stream_id):
                    raise RuntimeError("fleet_private_source_stream_id_rejected")
                if transport != TRANSPORT:
                    raise RuntimeError("fleet_private_source_transport_rejected")
                if token_exposed != "false":
                    raise RuntimeError("fleet_private_source_token_boundary_rejected")
                if expected_text:
                    expected_bytes = int(expected_text)
                    if expected_bytes <= 0 or expected_bytes > MAX_ARCHIVE_BYTES:
                        raise RuntimeError("fleet_private_source_expected_size_rejected")

                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    archive_bytes += len(chunk)
                    if archive_bytes > MAX_ARCHIVE_BYTES:
                        raise RuntimeError("fleet_private_source_archive_size_rejected")
                    digest.update(chunk)
                    out.write(chunk)
                if archive_bytes <= 0:
                    raise RuntimeError("fleet_private_source_archive_empty")
                if expected_bytes and archive_bytes != expected_bytes:
                    raise RuntimeError("fleet_private_source_archive_size_mismatch")
            finally:
                try:
                    response.close()
                except Exception:
                    pass

            archive_sha = digest.hexdigest()

            attest = attest_api(
                authority_base,
                run_id,
                token_factory(),
                {
                    "schema": ATTEST_SCHEMA,
                    "source_sha": source_sha,
                    "stream_id": stream_id,
                    "archive_sha256": archive_sha,
                    "archive_bytes": archive_bytes,
                },
            )
            if (
                attest.get("ok") is not True
                or attest.get("private_attestation_stored") is not True
                or str(attest.get("source_sha") or "").lower() != source_sha
                or str(attest.get("archive_sha256") or "").lower() != archive_sha
                or int(attest.get("archive_bytes") or 0) != archive_bytes
                or attest.get("source_transport") != TRANSPORT
            ):
                raise RuntimeError("fleet_private_source_attestation_rejected")

            # Retain the previous complete archive until the same-stream attestation
            # and the new runtime tree are complete. Receipt still publishes last.
            out.flush()
            source_root = _safe_extract_github_tar(Path(out.name), destination, journal=journal)
        result = {
            "schema": "mmibkr.attested_source_materialization.v3",
            "ok": True,
            "source_ref": source_sha,
            "source_sha": source_sha,
            "source_archive_sha256": archive_sha,
            "source_archive_bytes": archive_bytes,
            "source_archive_path": str(archive_output),
            "source_root": str(source_root),
            "source_transport": TRANSPORT,
            "fleet_authority_base": authority_base,
            "caller_run_id": run_id,
            "source_stream_id": stream_id,
            "private_source_attestation_verified": True,
            "runtime_private_repository_token_used": False,
            "fleet_private_source_credential_used": True,
            "fleet_private_source_credential_exposed": False,
            "broker_credentials_used": False,
            "public_plaintext_emitted": False,
            "live_execution_allowed": False,
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        with _private_output(output, journal=journal) as out:
            out.write((json.dumps(result, sort_keys=True) + "\n").encode("utf-8"))
        return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--archive-output", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--authority-base", default=DEFAULT_AUTHORITY_BASE)
    args = parser.parse_args()

    try:
        result = materialize(
            source_sha=args.source_sha,
            run_id=str(args.run_id),
            destination=args.destination,
            archive_output=args.archive_output,
            output=args.output,
            authority_base=args.authority_base,
        )
    except Exception as exc:
        # Standalone workflow callers may not wrap stdout/stderr. Restrict
        # this terminal to typed phase/status, never an exception or URL.
        phase, status = classify_materialization_hold(exc)
        receipt = {"ok": False, "phase": "MATERIALIZATION_HELD"}
        if status is not None:
            receipt["phase"] = phase
            receipt["http_status"] = status
        print("MMIBKR_FLEET_PRIVATE_SOURCE_MATERIALIZED=" + json.dumps(receipt, sort_keys=True))
        return 1
    # Exact refs, digest, paths, stream identity and archive size stay in the
    # existing restricted output file / in-process return, not the CLI log.
    print("MMIBKR_FLEET_PRIVATE_SOURCE_MATERIALIZED=" + json.dumps({
        "ok": True,
        "source_transport": TRANSPORT,
        "private_source_attestation_verified": result["private_source_attestation_verified"] is True,
        "runtime_private_repository_token_used": result["runtime_private_repository_token_used"] is True,
        "fleet_private_source_credential_exposed": result["fleet_private_source_credential_exposed"] is True,
        "live_execution_allowed": result["live_execution_allowed"] is True,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
