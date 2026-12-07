"""Offline fixtures for the Azure-only browser dependency lock guard.

All package/lock/archive values below are explicit synthetic test data. These
fixtures neither install packages nor contact a service, and cannot be receipts.
"""
import copy
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "browser_dependency_lock", Path(__file__).resolve().parents[1] / "prepare_browser_dependency_lock.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def record(name, version, deps=None):
    return {"version": version, "resolved": "https://registry.npmjs.org/" + name + "/-/" + name.rsplit("/", 1)[-1] + "-" + version + ".tgz",
            "integrity": "sha512-offline-fixture-only", "dependencies": deps or {}}


def fixture():
    manifest_base = {
        "name": "offline-fixture", "version": "0.0.0",
        "dependencies": {"prosemirror-view": "^1.34.3", "prosemirror-model": "^1.23.0",
                         "xlsx": "^0.18.5", "mammoth": "^1.11.0", "keep": "1.0.0",
                         "mermaid": "^11.15.0", "katex": "^0.16.38"},
        "devDependencies": {"test-tool": "1.0.0"},
    }
    before = {
        "": copy.deepcopy(manifest_base),
        "node_modules/prosemirror-view": record("prosemirror-view", "1.41.6",
            {"prosemirror-model": "^1.20.0", "prosemirror-state": "^1.0.0", "prosemirror-transform": "^1.1.0"}),
        "node_modules/prosemirror-model": record("prosemirror-model", "1.25.4", {"orderedmap": "^2.0.0"}),
        "node_modules/@xmldom/xmldom": record("@xmldom/xmldom", "0.8.13"),
        "node_modules/xlsx": record("xlsx", "0.18.5", {"ssf": "~0.11.2", "codepage": "~1.15.0"}),
        "node_modules/ssf": record("ssf", "0.11.2", {"frac": "~1.1.2"}),
        "node_modules/frac": record("frac", "1.1.2"),
        "node_modules/codepage": record("codepage", "1.15.0"),
        "node_modules/prosemirror-state": record("prosemirror-state", "1.4.4",
            {"prosemirror-model": "^1.0.0", "prosemirror-transform": "^1.0.0"}),
        "node_modules/prosemirror-transform": record("prosemirror-transform", "1.11.0",
            {"prosemirror-model": "^1.21.0"}),
        "node_modules/orderedmap": record("orderedmap", "2.1.1"),
        "node_modules/mammoth": record("mammoth", "1.12.0", {"@xmldom/xmldom": "^0.8.6"}),
        "node_modules/mermaid": record("mermaid", "11.15.0",
            {"@mermaid-js/parser": "^1.1.1", "cytoscape": "^3.33.1", "katex": "^0.16.25"}),
        "node_modules/@mermaid-js/parser": record("@mermaid-js/parser", "1.1.1",
            {"@chevrotain/types": "~11.1.1"}),
        "node_modules/@chevrotain/types": record("@chevrotain/types", "11.1.2"),
        "node_modules/cytoscape": record("cytoscape", "3.33.1"),
        "node_modules/katex": record("katex", "0.16.38", {"commander": "^8.3.0"}),
        "node_modules/commander": record("commander", "8.3.0"),
        "node_modules/keep": record("keep", "1.0.0"),
        "node_modules/test-tool": record("test-tool", "1.0.0"),
    }
    base = {"name": "offline-fixture", "version": "0.0.0", "lockfileVersion": 3,
            "requires": True, "packages": before}
    manifest = guard.expected_manifest(manifest_base)
    candidate = copy.deepcopy(base)
    after = candidate["packages"]
    after[""]["dependencies"] = manifest["dependencies"]
    for name, metadata in guard.TARGETS.items():
        after["node_modules/" + name].update(metadata)
    vendor = {"integrity": guard.sri(b"synthetic offline archive bytes"), "dependencies": {}}
    after["node_modules/xlsx"].update({"version": "0.20.3", "resolved": guard.SHEETJS_URL,
                                      "integrity": vendor["integrity"], "dependencies": {}})
    for name in ("ssf", "frac", "codepage"):
        del after["node_modules/" + name]
    return manifest_base, manifest, base, candidate, vendor


def archive(package=None, extra=None):
    out = io.BytesIO()
    value = package or {"name": "xlsx", "version": "0.20.3"}
    with tarfile.open(fileobj=out, mode="w:gz") as target:
        raw = json.dumps(value).encode()
        item = tarfile.TarInfo("package/package.json")
        item.size = len(raw)
        target.addfile(item, io.BytesIO(raw))
        if extra:
            item, raw = extra
            target.addfile(item, io.BytesIO(raw) if raw is not None else None)
    return out.getvalue()


class Response:
    def __init__(self, body, *, url=guard.SHEETJS_URL, headers=None):
        self.body = io.BytesIO(body)
        self.status = 200
        self.url = url
        self.headers = headers or {}
    def geturl(self):
        return self.url
    def read(self, size):
        return self.body.read(size)
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return None


class Opener:
    def __init__(self, response):
        self.response = response
    def open(self, request, timeout):
        if request.full_url != guard.SHEETJS_URL or timeout != 60:
            raise AssertionError("Unexpected network request in offline fixture")
        return self.response


class BrowserDependencyLockTests(unittest.TestCase):
    def test_manifest_accepts_only_the_reviewed_eight_pins(self):
        old, new, *_ = fixture()
        guard.validate_manifest(old, new)
        changed = copy.deepcopy(new)
        changed["dependencies"]["keep"] = "2.0.0"
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_MANIFEST_CHANGE"):
            guard.validate_manifest(old, changed)

    def test_manifest_rejects_override_and_vendor_origin_drift(self):
        old, new, *_ = fixture()
        for modify in (
            lambda value: value["overrides"].update({"unrelated": "1.0.0"}),
            lambda value: value["dependencies"].update({"xlsx": "https://example.invalid/xlsx.tgz"}),
        ):
            bad = copy.deepcopy(new)
            modify(bad)
            with self.assertRaises(guard.Hold):
                guard.validate_manifest(old, bad)

    def test_lock_accepts_minimal_fix_and_only_exclusive_xlsx_pruning(self):
        _, manifest, base, new, vendor = fixture()
        delta = guard.validate_lock(base, new, manifest, vendor)
        self.assertEqual(delta["added"], [])
        self.assertEqual(delta["removed"], ["node_modules/codepage", "node_modules/frac", "node_modules/ssf"])
        self.assertEqual(len(delta["changed"]), 9)
        self.assertEqual(new["packages"]["node_modules/@chevrotain/types"],
                         base["packages"]["node_modules/@chevrotain/types"])
        self.assertEqual(new["packages"]["node_modules/commander"],
                         base["packages"]["node_modules/commander"])

    def test_lock_rejects_target_integrity_version_and_dependency_drift(self):
        _, manifest, base, new, vendor = fixture()
        for name in guard.TARGETS:
            for field, value in (("integrity", "sha512-not-the-reviewed-value"), ("version", "99.0.0"),
                                 ("dependencies", {"unreviewed": "1.0.0"})):
                with self.subTest(package=name, field=field):
                    bad = copy.deepcopy(new)
                    bad["packages"]["node_modules/" + name][field] = value
                    with self.assertRaises(guard.Hold):
                        guard.validate_lock(base, bad, manifest, vendor)

    def test_lock_rejects_vendor_archive_integrity_substitution(self):
        _, manifest, base, new, vendor = fixture()
        wrong = {"integrity": guard.sri(b"different synthetic bytes"), "dependencies": {}}
        with self.assertRaisesRegex(guard.Hold, "TARGET_IDENTITY_DRIFT"):
            guard.validate_lock(base, new, manifest, wrong)

    def test_lock_rejects_duplicated_prosemirror_model(self):
        _, manifest, base, new, vendor = fixture()
        nested = "node_modules/mammoth/node_modules/prosemirror-model"
        base["packages"][nested] = copy.deepcopy(base["packages"]["node_modules/prosemirror-model"])
        new["packages"][nested] = copy.deepcopy(new["packages"]["node_modules/prosemirror-model"])
        with self.assertRaisesRegex(guard.Hold, "TARGET_NOT_DEDUPLICATED"):
            guard.validate_lock(base, new, manifest, vendor)

    def test_lock_rejects_unrelated_change_addition_or_removal(self):
        _, manifest, base, new, vendor = fixture()
        def add(value):
            value["packages"]["node_modules/unreviewed"] = record("unreviewed", "1.0.0")
        def remove(value):
            del value["packages"]["node_modules/keep"]
        def change(value):
            value["packages"]["node_modules/keep"]["version"] = "2.0.0"
        for modify in (add, remove, change):
            bad = copy.deepcopy(new)
            modify(bad)
            with self.assertRaises(guard.Hold):
                guard.validate_lock(base, bad, manifest, vendor)

    def test_lock_preserves_shared_xlsx_children_including_dev_roots(self):
        old_manifest, manifest, base, new, vendor = fixture()
        base["packages"][""]["devDependencies"]["codepage"] = "1.15.0"
        new["packages"][""]["devDependencies"]["codepage"] = "1.15.0"
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_LOCK_REMOVAL"):
            guard.validate_lock(base, new, manifest, vendor)
        new["packages"]["node_modules/codepage"] = copy.deepcopy(base["packages"]["node_modules/codepage"])
        guard.validate_lock(base, new, manifest, vendor)

    def test_lock_rejects_envelope_root_and_origin_changes(self):
        _, manifest, base, new, vendor = fixture()
        for modify in (
            lambda value: value.update({"lockfileVersion": 2}),
            lambda value: value["packages"][""]["devDependencies"].update({"new-tool": "1.0.0"}),
            lambda value: value["packages"]["node_modules/xlsx"].update({"resolved": guard.SHEETJS_URL + "?token=fixture"}),
        ):
            bad = copy.deepcopy(new)
            modify(bad)
            with self.assertRaises(guard.Hold):
                guard.validate_lock(base, bad, manifest, vendor)

    def test_archive_reads_metadata_without_extracting(self):
        raw = archive()
        with patch.object(tarfile.TarFile, "extract", side_effect=AssertionError("Extraction forbidden")), \
             patch.object(tarfile.TarFile, "extractall", side_effect=AssertionError("Extraction forbidden")):
            metadata = guard.inspect_vendor(raw)
        self.assertEqual(metadata["version"], "0.20.3")
        self.assertEqual(metadata["integrity"], guard.sri(raw))
        self.assertEqual(metadata["sha256"], guard.sha256(raw))

    def test_archive_rejects_wrong_identity_and_runtime_dependencies(self):
        for package in (
            {"name": "xlsx", "version": "0.18.5"},
            {"name": "replacement", "version": "0.20.3"},
            {"name": "xlsx", "version": "0.20.3", "dependencies": {"other": "1"}},
            {"name": "xlsx", "version": "0.20.3", "scripts": {"install": "echo forbidden"}},
        ):
            with self.assertRaises(guard.Hold):
                guard.inspect_vendor(archive(package))

    def test_archive_rejects_duplicate_metadata_traversal_and_links(self):
        for name, type_ in (("package/package.json", tarfile.REGTYPE),
                            ("package/../escape", tarfile.REGTYPE),
                            ("package/link", tarfile.SYMTYPE)):
            item = tarfile.TarInfo(name)
            item.type = type_
            item.linkname = "package/package.json" if type_ == tarfile.SYMTYPE else ""
            item.size = 0
            with self.assertRaises(guard.Hold):
                guard.inspect_vendor(archive(extra=(item, None)))

        # Extension bodies are consumed by tarfile before it yields a member.
        # A compressed oversized PAX/GNU body must hit the total-stream cap
        # before tarfile can allocate/read its archive-controlled declared size.
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            header = tarfile.TarInfo("package/extension")
            header.type = kind
            header.size = 8 * 1024 * 1024
            raw = gzip.compress(header.tobuf(format=tarfile.USTAR_FORMAT) + b"x" * 8192, mtime=0)
            with patch.object(guard, "MAX_ARCHIVE_CONTENT", 4096), \
                 patch.object(guard.tarfile, "open", side_effect=AssertionError("Unbounded parsing")) as parser:
                with self.assertRaisesRegex(guard.Hold, "VENDOR_ARCHIVE_LIMIT"):
                    guard.inspect_vendor(raw)
                parser.assert_not_called()

    def test_download_requires_fixed_url_and_rejects_redirects(self):
        raw = archive()
        self.assertEqual(guard.download_vendor(Opener(Response(raw))), raw)
        with self.assertRaisesRegex(guard.Hold, "VENDOR_RESPONSE_DRIFT"):
            guard.download_vendor(Opener(Response(raw, url="https://example.invalid/other")))
        with self.assertRaisesRegex(guard.Hold, "VENDOR_REDIRECT_REJECTED"):
            guard.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid/other")

    def test_download_enforces_byte_length_and_encoding_limits(self):
        with patch.object(guard, "MAX_DOWNLOAD", 16):
            for body, headers in ((b"x" * 17, {}), (b"x", {"Content-Length": "2"}),
                                  (b"x", {"Content-Length": "17"}),
                                  (b"x", {"Content-Encoding": "gzip"})):
                with self.assertRaises(guard.Hold):
                    guard.download_vendor(Opener(Response(body, headers=headers)))

    def test_json_rejects_duplicates_nonfinite_and_nonobjects(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'["object-required"]'):
            with self.assertRaises(guard.Hold):
                guard.decode(raw)

    def test_environment_requires_manual_exact_nonmain_pipeline_and_agent(self):
        env = {"BUILD_REASON": "Manual", "SYSTEM_DEFINITIONID": "191", "AGENT_ID": "258",
               "BUILD_REPOSITORY_NAME": "ABIT-LLC/abit-ai-platform",
               "BUILD_SOURCEBRANCH": guard.BRANCH, "BUILD_SOURCEVERSION": "a" * 40, "BUILD_BUILDID": "123"}
        guard.validate_environment(env, "a" * 40)
        for key, value in (("BUILD_REASON", "IndividualCI"), ("SYSTEM_DEFINITIONID", "203"),
                           ("AGENT_ID", "1"), ("BUILD_SOURCEBRANCH", "refs/heads/main"),
                           ("BUILD_SOURCEVERSION", "b" * 40), ("BUILD_BUILDID", "0")):
            with self.assertRaises(guard.Hold):
                guard.validate_environment({**env, key: value}, "a" * 40)
        with self.assertRaises(guard.Hold):
            guard.validate_environment(env, "AUTO_SOURCE_VERSION")
        for mode in (0o700, 0o770):
            info = SimpleNamespace(st_uid=123, st_gid=988, st_mode=guard.stat.S_IFDIR | mode)
            guard.validate_directory_custody(info, expected_uid=123, source=True)
        for uid, gid, mode, source in ((124, 988, 0o700, True), (123, 0, 0o770, True),
                                       (123, 988, 0o777, True), (123, 988, 0o770, False)):
            info = SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=guard.stat.S_IFDIR | mode)
            with self.assertRaises(guard.Hold):
                guard.validate_directory_custody(info, expected_uid=123, source=source)
        guard.validate_directory_custody(
            SimpleNamespace(st_uid=123, st_gid=988, st_mode=guard.stat.S_IFDIR | 0o700),
            expected_uid=123, source=False)

    def test_fixture_evidence_rejects_skips_failure_and_count_mismatch(self):
        passed = "\n".join("test_case_%02d (offline.Fixture) ... ok" % number
                           for number in range(guard.FIXTURE_COUNT))
        raw = (passed + "\n\nRan " + str(guard.FIXTURE_COUNT) + " tests in 0.123s\n\nOK\n").encode()
        result = guard.verify_fixtures(raw, 0)
        self.assertEqual(result["passed"], guard.FIXTURE_COUNT)
        for broken, code in ((raw.replace(b"... ok", b"... skipped 'fixture'", 1), 0),
                             (raw, 1), (raw.replace(b"Ran 18 tests", b"Ran 17 tests"), 0)):
            with self.assertRaises(guard.Hold):
                guard.verify_fixtures(broken, code)

        with tempfile.TemporaryDirectory() as directory:
            context = {"root": Path(directory), "temp": Path(directory), "run_id": "123"}
            with patch.object(guard.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as child, \
                 patch.object(guard.resource, "setrlimit") as limits:
                guard.run_logged(["offline-fixture-command"], context, "bounded", timeout=1)
                limits.assert_not_called()
                self.assertEqual(child.call_args.kwargs["timeout"], 1)
                child.call_args.kwargs["preexec_fn"]()
                limits.assert_called_once_with(guard.resource.RLIMIT_FSIZE,
                                               (16 * 1024 * 1024, 16 * 1024 * 1024))

    def test_nonazure_cli_fails_before_commands_network_or_artifacts(self):
        with patch.dict(guard.os.environ, {}, clear=True), \
             patch.object(guard.sys, "argv", ["guard", "--expected-commit", "a" * 40]), \
             patch.object(guard, "command", side_effect=AssertionError("Command forbidden")), \
             patch.object(guard, "download_vendor", side_effect=AssertionError("Network forbidden")), \
             patch.object(guard, "emit", side_effect=AssertionError("Artifact forbidden")), \
             patch("sys.stderr", new_callable=io.StringIO) as error:
            self.assertEqual(guard.main(), 1)
        self.assertIn("AZURE_MAINTENANCE_CONTEXT_REQUIRED", error.getvalue())


if __name__ == "__main__":
    unittest.main()
