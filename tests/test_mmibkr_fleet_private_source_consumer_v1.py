from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
import os
import stat
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import mmibkr_fleet_private_source_consumer_v1 as mod


class FakeResponse:
    def __init__(self, raw: bytes, headers: dict[str, str]):
        self._buf = io.BytesIO(raw)
        self.headers = headers
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def close(self) -> None:
        self.closed = True


def make_archive(*, traversal: bool = False) -> bytes:
    root = "XoticHaze-mm-IBKR-ca1d97"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        entries = [
            (f"{root}/Dockerfile.bot", b"FROM python:3.11-slim AS bot\n"),
            (f"{root}/main.py", b"print('ok')\n"),
        ]
        if traversal:
            entries.append((f"{root}/../escape.txt", b"nope"))
        for name, raw in entries:
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


class FleetPrivateSourceConsumerTests(unittest.TestCase):
    def test_stream_roundtrip_hashes_extracts_and_attests_exact_bytes(self):
        source = "a" * 40
        raw = make_archive()
        stream_id = "12345678-1234-1234-1234-123456789abc"
        expected_sha = hashlib.sha256(raw).hexdigest()
        attest_calls = []

        def open_stream(authority, source_sha, run_id, token):
            self.assertEqual(authority, "https://fleet.example")
            self.assertEqual(source_sha, source)
            self.assertEqual(run_id, "12345")
            self.assertEqual(token, "oidc-1")
            return FakeResponse(
                raw,
                {
                    "x-mmibkr-source-sha": source,
                    "x-mmibkr-source-stream-id": stream_id,
                    "x-mmibkr-source-transport": mod.TRANSPORT,
                    "x-mmibkr-private-source-token-exposed": "false",
                    "x-mmibkr-source-archive-bytes": str(len(raw)),
                },
            )

        def attest(authority, run_id, token, payload):
            attest_calls.append((authority, run_id, token, dict(payload)))
            return {
                "ok": True,
                "source_sha": source,
                "archive_sha256": expected_sha,
                "archive_bytes": len(raw),
                "private_attestation_stored": True,
                "source_transport": mod.TRANSPORT,
            }

        tokens = iter(["oidc-1", "oidc-2"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            result = mod.materialize(
                source_sha=source,
                run_id="12345",
                destination=root / "extract",
                archive_output=root / "source.tar.gz",
                output=root / "materialization.json",
                authority_base="https://fleet.example",
                token_factory=lambda: next(tokens),
                open_stream=open_stream,
                attest_api=attest,
            )
            self.assertEqual(result["source_archive_sha256"], expected_sha)
            self.assertEqual(result["source_archive_bytes"], len(raw))
            self.assertEqual(result["source_stream_id"], stream_id)
            self.assertTrue(result["private_source_attestation_verified"])
            self.assertFalse(result["runtime_private_repository_token_used"])
            self.assertFalse(result["fleet_private_source_credential_exposed"])
            self.assertFalse(result["public_plaintext_emitted"])
            self.assertTrue((Path(result["source_root"]) / "Dockerfile.bot").is_file())
            self.assertEqual(
                hashlib.sha256((root / "source.tar.gz").read_bytes()).hexdigest(),
                expected_sha,
            )
            saved = json.loads((root / "materialization.json").read_text())
            self.assertEqual(saved["source_sha"], source)

        self.assertEqual(len(attest_calls), 1)
        _, _, token, payload = attest_calls[0]
        self.assertEqual(token, "oidc-2")
        self.assertEqual(payload["source_sha"], source)
        self.assertEqual(payload["stream_id"], stream_id)
        self.assertEqual(payload["archive_sha256"], expected_sha)
        self.assertEqual(payload["archive_bytes"], len(raw))

    def test_wrong_source_header_fails_before_attestation(self):
        source = "b" * 40
        raw = make_archive()
        calls = []

        def open_stream(*args):
            return FakeResponse(
                raw,
                {
                    "x-mmibkr-source-sha": "c" * 40,
                    "x-mmibkr-source-stream-id": "12345678-1234-1234-1234-123456789abc",
                    "x-mmibkr-source-transport": mod.TRANSPORT,
                    "x-mmibkr-private-source-token-exposed": "false",
                },
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaisesRegex(RuntimeError, "source_sha_header"):
                mod.materialize(
                    source_sha=source,
                    run_id="12345",
                    destination=root / "extract",
                    archive_output=root / "source.tar.gz",
                    output=root / "materialization.json",
                    token_factory=lambda: "oidc",
                    open_stream=open_stream,
                    attest_api=lambda *a, **k: calls.append((a, k)),
                )
        self.assertEqual(calls, [])

    def test_tar_path_traversal_is_rejected(self):
        raw = make_archive(traversal=True)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "source.tar.gz"
            archive.write_bytes(raw)
            with self.assertRaisesRegex(RuntimeError, "path_rejected"):
                mod._safe_extract_github_tar(archive, root / "extract")


    def supplied(self, root, raw, attest):
        source='a'*40
        headers={
            'x-mmibkr-source-sha': source,
            'x-mmibkr-source-stream-id': '12345678-1234-1234-1234-123456789abc',
            'x-mmibkr-source-transport': mod.TRANSPORT,
            'x-mmibkr-private-source-token-exposed': 'false',
            'x-mmibkr-source-archive-bytes': str(len(raw)),
        }
        return mod.materialize(source_sha=source,run_id='12345',
             destination=root/'extract',archive_output=root/'source.tar.gz',
             output=root/'materialization.json', token_factory=lambda:'fixture-oidc',
             open_stream=lambda *a:FakeResponse(raw,headers),attest_api=attest)

    def attested(self,raw):
        return {'ok':True,'source_sha':'a'*40,'archive_sha256':hashlib.sha256(raw).hexdigest(),
                'archive_bytes':len(raw),'private_attestation_stored':True,'source_transport':mod.TRANSPORT}

    def test_attestation_failure_preserves_last_good_archive_and_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'source.tar.gz').write_bytes(b'prior complete private archive')
            (root/'materialization.json').write_bytes(b'prior complete private receipt')
            with self.assertRaisesRegex(RuntimeError,'attestation_rejected'):
                self.supplied(root,make_archive(),lambda *x:{'ok':False})
            self.assertEqual((root/'source.tar.gz').read_bytes(),b'prior complete private archive')
            self.assertEqual((root/'materialization.json').read_bytes(),b'prior complete private receipt')
            self.assertFalse((root/'extract'/'mm-ibkr').exists())
            self.assertFalse(any(root.glob('.fleet-private-*')))

    def test_incomplete_but_attested_fixture_leaves_no_visible_runtime_tree(self):
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode="w:gz") as tf:
            t=tarfile.TarInfo("archive-root/ordinary.txt");t.size=3
            tf.addfile(t,io.BytesIO(b"one"))
        raw=buf.getvalue()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            archive=root/'source.tar.gz'
            archive.write_bytes(b'old exact archive')
            with self.assertRaisesRegex(RuntimeError,'runtime_root_incomplete'):
                self.supplied(root,raw,lambda*a:self.attested(raw))
            self.assertEqual(archive.read_bytes(),b'old exact archive')
            self.assertFalse((root/'extract'/'mm-ibkr').exists())
            self.assertFalse((root/'materialization.json').exists())

    def test_archive_cannot_silently_replace_duplicate_source_file(self):
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w:gz") as tf:
            for path, payload in (("source/Dockerfile.bot",b"regular template"),
                                  ("source/sample.txt",b"first ordinary file"),
                                  ("source/sample.txt",b"second ordinary file")):
                t=tarfile.TarInfo(path);t.size=len(payload)
                tf.addfile(t,io.BytesIO(payload))
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);a=root/'snapshot.tar.gz';a.write_bytes(raw.getvalue())
            with self.assertRaisesRegex(RuntimeError,'source_archive_duplicate_path_rejected'):
                mod._safe_extract_github_tar(a,root/'destination')
            self.assertFalse((root/'destination'/'mm-ibkr').exists())

    def test_directory_headers_count_toward_stream_member_limit(self):
        raw=io.BytesIO()
        with tarfile.open(fileobj=raw,mode="w:gz") as tf:
            for n in ("source", "source/alpha", "source/beta"):
                t=tarfile.TarInfo(n);t.type=tarfile.DIRTYPE;tf.addfile(t)
            payload=b"ordinary template"
            t=tarfile.TarInfo('source/Dockerfile.bot');t.size=len(payload);tf.addfile(t,io.BytesIO(payload))
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);a=root/'snapshot.tar.gz';a.write_bytes(raw.getvalue())
            with patch.object(mod,'MAX_MEMBERS',3,create=True):
                with self.assertRaisesRegex(RuntimeError,'source_archive_member_budget_rejected'):
                    mod._safe_extract_github_tar(a,root/'destination')
            self.assertFalse((root/'destination'/'mm-ibkr').exists())

    def test_real_final_commit_failure_preserves_previous_receipt_archive_and_releases_owned_tree(self):
        from errno import ENOSPC
        for fail_name in ('source.tar.gz','materialization.json'):
            with self.subTest(fail_name=fail_name), tempfile.TemporaryDirectory() as td:
                root=Path(td)
                archive,receipt=root/'source.tar.gz',root/'materialization.json'
                archive.write_bytes(b'prior complete archive')
                receipt.write_bytes(b'prior complete receipt')
                untouched=root/'unrelated';untouched.write_bytes(b'outside this attempt')
                raw=make_archive()
                actual_replace=os.replace
                requests=[]
                attempts=0

                def replace(source,destination):
                    nonlocal attempts
                    if Path(destination).name==fail_name and attempts==0:
                        attempts+=1
                        raise OSError(ENOSPC,'synthetic private staging space pressure')
                    return actual_replace(source,destination)

                def attestation(*a):
                    requests.append(a)
                    return self.attested(raw)

                with patch.object(mod.os,'replace',side_effect=replace):
                    with self.assertRaises(OSError):
                        self.supplied(root,raw,attestation)
                self.assertEqual(len(requests),1)
                self.assertEqual(attempts,1)
                self.assertEqual(archive.read_bytes(),b'prior complete archive')
                self.assertEqual(receipt.read_bytes(),b'prior complete receipt')
                self.assertFalse((root/'extract'/'mm-ibkr').exists())
                self.assertEqual(untouched.read_bytes(),b'outside this attempt')
                self.assertFalse(list(root.rglob('.fleet-private-*')))

    def test_alias_between_archive_and_receipt_holds_before_a_token_or_stream(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            dst=root/'file'
            tokens=[]
            raw=make_archive()
            with self.assertRaisesRegex(RuntimeError,'local_publication_paths_overlap'):
                mod.materialize(source_sha='a'*40,run_id='12345',destination=root/'dest',
                    archive_output=dst,output=root/'parent'/'..'/'file',
                    token_factory=lambda:tokens.append(True))
            self.assertEqual(tokens,[])
            self.assertFalse(dst.exists())
            self.assertFalse((root/'dest').exists())

    def test_recovery_after_local_rename_ack_error_does_not_need_new_filesystem_space(self):
        from errno import ENOSPC
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            archive,receipt=root/'source.tar.gz',root/'materialization.json'
            archive.write_bytes(b'old archive')
            receipt.write_bytes(b'old receipt')
            raw=make_archive()
            original_replace,original_mkdir=os.replace,tempfile.mkdtemp
            fail=[False]
            def replace(src,dest):
                result=original_replace(src,dest)
                if Path(dest)==receipt and not fail[0]:
                    fail[0]=True
                    raise OSError(ENOSPC,'fixture wrote before acknowledgement failed')
                return result
            def new_folder(*a,**kw):
                if fail[0]:
                    raise OSError(ENOSPC,'fixture prohibits allocating new directory after failure')
                return original_mkdir(*a,**kw)
            with patch.object(mod.os,'replace',side_effect=replace), \
                 patch.object(mod.tempfile,'mkdtemp',side_effect=new_folder):
                with self.assertRaises(OSError):
                    self.supplied(root,raw,lambda *a:self.attested(raw))
            self.assertTrue(fail[0])
            self.assertEqual(archive.read_bytes(),b'old archive')
            self.assertEqual(receipt.read_bytes(),b'old receipt')
            self.assertFalse((root/'extract'/'mm-ibkr').exists())
            self.assertFalse(list(root.rglob('.fleet-private-*')))

    def test_unexpected_successor_file_is_not_overwritten_by_local_rollback(self):
        from errno import ENOSPC
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            archive,receipt=root/'source.tar.gz',root/'materialization.json'
            archive.write_bytes(b'old archive')
            receipt.write_bytes(b'old receipt')
            foreign=root/'independent-successor'
            foreign.write_bytes(b'independent actor put this at the archive name')
            raw=make_archive()
            original_replace=os.replace
            def replace(src,dest):
                if Path(dest)==receipt:
                    original_replace(foreign,archive)
                    raise OSError(ENOSPC,'fixture refused replacement')
                return original_replace(src,dest)
            with patch.object(mod.os,'replace',side_effect=replace):
                with self.assertRaisesRegex(RuntimeError,'local_publication_rollback_unreconciled'):
                    self.supplied(root,raw,lambda *a:self.attested(raw))
            self.assertEqual(archive.read_bytes(),b'independent actor put this at the archive name')
            self.assertEqual(receipt.read_bytes(),b'old receipt')
            self.assertFalse((root/'extract'/'mm-ibkr').exists())

    def test_unusable_local_output_does_not_consume_fleet_oidc_or_attestation(self):
        for kind in ('archive_directory','receipt_directory','receipt_symlink','receipt_parent_file'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as td:
                d=Path(td)
                ancestor=d/'file-parent'
                ancestor.write_bytes(b'leave this unrelated content alone')
                archive=d/'archive.tgz'
                receipt=d/'receipt.json'
                if kind=='archive_directory':archive.mkdir()
                if kind=='receipt_directory':receipt.mkdir()
                if kind=='receipt_symlink':receipt.symlink_to(ancestor)
                if kind=='receipt_parent_file':receipt=ancestor/'receipt.json'
                got=[]
                with self.assertRaisesRegex(RuntimeError, "local_publication_"):
                    mod.materialize(source_sha='a'*40,run_id='12345',destination=d/'source',
                        archive_output=archive,output=receipt,
                        token_factory=lambda:got.append("token"),
                        open_stream=lambda *a:got.append("archive"),
                        attest_api=lambda *a:got.append("attest"))
                self.assertEqual(got,[])
                self.assertEqual(ancestor.read_bytes(),b'leave this unrelated content alone')
                self.assertFalse((d/'source').exists())

    def test_existing_materialization_refuses_to_overlay_a_second_source(self):
        raw=make_archive()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            final=root/'extract'/'mm-ibkr'
            final.mkdir(parents=True)
            (final/'keep-only-from-old.txt').write_text('standalone previous checkout')
            calls=[]
            def attest(*a):
                calls.append(a)
                return self.attested(raw)
            with self.assertRaisesRegex(RuntimeError,'source_root_already_exists'):
                self.supplied(root,raw,attest)
            self.assertEqual(calls,[])
            self.assertEqual([x.name for x in final.iterdir()],['keep-only-from-old.txt'])
            self.assertFalse((root/'source.tar.gz').exists())
            self.assertFalse((root/'materialization.json').exists())


class StandalonePrivateSourceTerminalTests(unittest.TestCase):
    def entry(self, fixture, *, raises=None):
        argv = ["consumer", "--source-sha", "a"*40, "--run-id", "1234567890",
                "--destination", "unused", "--archive-output", "unused-archive",
                "--output", "unused-result"]
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.argv", argv), patch.object(mod, "materialize", return_value=fixture,
                side_effect=raises), redirect_stdout(out), redirect_stderr(err):
            rc = mod.main()
        self.assertEqual(err.getvalue(), "")
        return rc, json.loads(out.getvalue().split("=", 1)[1]), out.getvalue()

    def test_success_cli_excludes_private_identity_bytes_and_files_from_stdout(self):
        fixture = {
            "source_sha":"a"*40, "source_archive_sha256":"b"*64,
            "source_archive_bytes":1234567, "source_archive_path":"SYNTHETIC_RESTRICTED_FILE",
            "source_root":"SYNTHETIC_RESTRICTED_TREE", "source_transport":mod.TRANSPORT,
            "private_source_attestation_verified":True,
            "runtime_private_repository_token_used":False,
            "fleet_private_source_credential_exposed":False,
            "live_execution_allowed":False,
        }
        rc, terminal, text = self.entry(fixture)
        self.assertEqual(rc, 0)
        self.assertTrue(terminal["private_source_attestation_verified"])
        for key in ("source_sha","source_archive_sha256","source_archive_bytes","source_archive_path","source_root"):
            self.assertNotIn(key, terminal)
            self.assertNotIn(str(fixture[key]),text)

    def test_failure_stdout_uses_only_fixed_phase_and_status(self):
        for exc, expected in (
            (RuntimeError("fleet_private_source_stream_http_403"),
             {"ok":False,"phase":"ARCHIVE_READ","http_status":"403"}),
            (RuntimeError("fleet_private_source_attest_http_503"),
             {"ok":False,"phase":"ARCHIVE_ATTESTATION","http_status":"503"}),
            (RuntimeError("SYNTHETIC_RESTRICTED_URL"),
             {"ok":False,"phase":"MATERIALIZATION_HELD"}),
            (ValueError("SYNTHETIC_RESTRICTED_MESSAGE"),
             {"ok":False,"phase":"MATERIALIZATION_HELD"}),
        ):
            with self.subTest(kind=type(exc)):
                rc, terminal, text = self.entry({}, raises=exc)
                self.assertEqual((rc,terminal),(1,expected))
                self.assertNotIn("SYNTHETIC_RESTRICTED",text)

    def test_private_output_has_restrictive_inode_before_first_byte(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            output = parent / "receipt.json"
            output.write_bytes(b"prior receipt")
            with mod._private_output(output) as staged:
                self.assertEqual(stat.S_IMODE(os.fstat(staged.fileno()).st_mode), 0o600)
                self.assertEqual(output.read_bytes(), b"prior receipt")
                staged.write(b"new receipt")
            self.assertEqual(output.read_bytes(), b"new receipt")
            self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)
            self.assertEqual([x.name for x in parent.iterdir()],["receipt.json"])

    def test_local_write_failure_does_not_replace_complete_private_output(self):
        with tempfile.TemporaryDirectory() as td:
            parent=Path(td)
            output=parent/"source.tar.gz"
            output.write_bytes(b"prior bytes")
            with self.assertRaisesRegex(OSError,"fixture stream disconnected"):
                with mod._private_output(output) as staged:
                    staged.write(b"partial")
                    raise OSError("fixture stream disconnected")
            self.assertEqual(output.read_bytes(),b"prior bytes")
            self.assertEqual([x.name for x in parent.iterdir()],["source.tar.gz"])

    def test_provider_failure_does_not_read_or_echo_the_response_body(self):
        for call, expected in (
            (lambda: mod._open_archive_stream("https://example.invalid", "a"*40, "1234567890", "fake"),
             "fleet_private_source_stream_http_403"),
            (lambda: mod._post_attestation("https://example.invalid", "1234567890", "fake", {}),
             "fleet_private_source_attest_http_403"),
        ):
            stream = io.BytesIO(b"SYNTHETIC_RESTRICTED_BODY")
            exc = HTTPError("https://example.invalid", 403, "fixture", {}, stream)
            with patch.object(mod, "urlopen", side_effect=exc), patch.object(
                    stream, "read", wraps=stream.read) as pub:
                with self.assertRaisesRegex(RuntimeError, expected) as stopped:
                    call()
                pub.assert_not_called()
                self.assertEqual(str(stopped.exception),expected)
                self.assertTrue(stream.closed)


if __name__ == "__main__":
    unittest.main()
