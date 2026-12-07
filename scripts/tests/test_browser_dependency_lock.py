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


def bundled_fixture():
    # Independently transcribed from the original 11088 lock and primary metadata.
    parent = "node_modules/@tailwindcss/oxide-wasm32-wasi"
    parent_record = {
        "version": "4.2.1",
        "resolved": "https://registry.npmjs.org/@tailwindcss/oxide-wasm32-wasi/-/oxide-wasm32-wasi-4.2.1.tgz",
        "integrity": "sha512-MGFB5cVPvshR85MTJkEvqDUnuNoysrsRxd6vnk1Lf2tbiqNlXpHYZqkqOQalydienEWOHHFyyuTSYRsLfxFJ2Q==",
        "bundleDependencies": ["@napi-rs/wasm-runtime", "@emnapi/core", "@emnapi/runtime",
                               "@tybys/wasm-util", "@emnapi/wasi-threads", "tslib"],
        "cpu": ["wasm32"], "dev": True, "license": "MIT", "optional": True,
        "dependencies": {"@emnapi/core": "^1.8.1", "@emnapi/runtime": "^1.8.1",
                         "@emnapi/wasi-threads": "^1.1.0", "@napi-rs/wasm-runtime": "^1.1.1",
                         "@tybys/wasm-util": "^0.10.1", "tslib": "^2.8.1"},
        "engines": {"node": ">=14.0.0"},
    }
    children = {}
    for name, version, deps in (
        ("@emnapi/core", "1.8.1", {"@emnapi/wasi-threads": "1.1.0", "tslib": "^2.4.0"}),
        ("@emnapi/runtime", "1.8.1", {"tslib": "^2.4.0"}),
        ("@emnapi/wasi-threads", "1.1.0", {"tslib": "^2.4.0"}),
        ("@napi-rs/wasm-runtime", "1.1.1",
         {"@emnapi/core": "^1.7.1", "@emnapi/runtime": "^1.7.1", "@tybys/wasm-util": "^0.10.1"}),
        ("@tybys/wasm-util", "0.10.1", {"tslib": "^2.4.0"}),
        ("tslib", "2.8.1", {}),
    ):
        value = {"version": version, "dev": True, "inBundle": True,
                 "license": "0BSD" if name == "tslib" else "MIT", "optional": True}
        if deps:
            value["dependencies"] = deps
        if name == "@napi-rs/wasm-runtime":
            value["funding"] = {"type": "github", "url": "https://github.com/sponsors/Brooooooklyn"}
        children[parent + "/node_modules/" + name] = value
    return parent, parent_record, children


def fixture():
    manifest_base = {
        "name": "offline-fixture", "version": "0.0.0",
        "dependencies": {"prosemirror-view": "^1.34.3", "prosemirror-model": "^1.23.0",
                         "xlsx": "^0.18.5", "mammoth": "^1.11.0", "keep": "1.0.0",
                         "mermaid": "^11.15.0", "katex": "^0.16.38"},
        "devDependencies": {"test-tool": "1.0.0", "@tailwindcss/oxide-wasm32-wasi": "4.2.1"},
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
    bundle_parent, parent_record, bundled = bundled_fixture()
    before[bundle_parent] = parent_record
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
    after.update(copy.deepcopy(bundled))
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
        self.assertEqual(delta["added"], sorted(bundled_fixture()[2]))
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

    def test_bundle_predicate_accepts_only_observed_complete_records(self):
        _, manifest, base, new, vendor = fixture()
        parent, parent_record, bundled = bundled_fixture()
        self.assertEqual(base["packages"][parent], parent_record)
        with patch.object(guard, "command", side_effect=AssertionError("Command forbidden")), \
             patch.object(guard, "download_vendor", side_effect=AssertionError("Network forbidden")), \
             patch.object(guard, "emit", side_effect=AssertionError("Artifact forbidden")):
            for node, record_ in bundled.items():
                self.assertTrue(guard.reviewed_bundle_record(node, record_, new["packages"]), node)
        self.assertEqual(guard.validate_lock(base, new, manifest, vendor)["added"], sorted(bundled))
        self.assertEqual(new["packages"][parent], base["packages"][parent])

    def test_bundle_parent_drift_rejected_even_if_base_and_candidate_agree(self):
        _, manifest, base, new, vendor = fixture()
        parent, _, _ = bundled_fixture()
        for field, value in (
            ("version", "4.2.2"), ("resolved", "https://example.invalid/oxide.tgz"),
            ("integrity", "sha512-different-parent"), ("bundleDependencies", ["tslib"]),
            ("dependencies", {"tslib": "^99.0.0"}), ("cpu", ["x64"]),
            ("dev", False), ("optional", False), ("dev", 1),
            ("engines", {"node": ">=99"}), ("unexpected", True),
        ):
            with self.subTest(field=field, value=value):
                before, after = copy.deepcopy(base), copy.deepcopy(new)
                before["packages"][parent][field] = value
                after["packages"][parent][field] = value
                with self.assertRaisesRegex(guard.Hold, "BUNDLE_PARENT_DRIFT"):
                    guard.validate_lock(before, after, manifest, vendor)

    def test_bundle_child_field_drift_and_nonboolean_flags_are_rejected(self):
        _, manifest, base, new, vendor = fixture()
        _, _, bundled = bundled_fixture()
        for node in bundled:
            for field, value in (
                ("version", "99.0.0"), ("dependencies", {"unreviewed": "1"}),
                ("license", "unreviewed"), ("dev", False), ("optional", False),
                ("inBundle", False), ("dev", 1), ("optional", 1), ("inBundle", 1),
                ("resolved", "https://registry.npmjs.org/unreviewed/-/unreviewed-1.tgz"),
                ("integrity", "sha512-separate-origin"), ("hasInstallScript", True),
                ("funding", {"url": "https://example.invalid/unreviewed"}),
            ):
                with self.subTest(node=node, field=field, value=value):
                    after = copy.deepcopy(new)
                    after["packages"][node][field] = value
                    self.assertFalse(guard.reviewed_bundle_record(node, after["packages"][node],
                                                                after["packages"]))
                    with self.assertRaisesRegex(guard.Hold, "BUNDLED_RECORD_DRIFT"):
                        guard.validate_lock(base, after, manifest, vendor)

    def test_bundle_exact_paths_and_complete_set_required(self):
        _, manifest, base, new, vendor = fixture()
        parent, _, bundled = bundled_fixture()
        first = sorted(bundled)[0]
        variants = []
        missing = copy.deepcopy(new)
        del missing["packages"][first]
        variants.append(missing)
        extra = copy.deepcopy(new)
        extra["packages"][parent + "/node_modules/unreviewed"] = copy.deepcopy(bundled[first])
        variants.append(extra)
        relocated = copy.deepcopy(new)
        relocated["packages"]["node_modules/elsewhere/node_modules/@emnapi/core"] = \
            relocated["packages"].pop(first)
        variants.append(relocated)
        for after in variants:
            with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_LOCK_ADDITION"):
                guard.validate_lock(base, after, manifest, vendor)

    def test_bundle_predicate_requires_matching_record_in_packages(self):
        _, _, _, new, _ = fixture()
        parent, _, bundled = bundled_fixture()
        node = sorted(bundled)[0]
        expected = bundled[node]
        for wrong_packages in (None, [], {}, {node: expected},
                               {parent: copy.deepcopy(new["packages"][parent])}):
            self.assertFalse(guard.reviewed_bundle_record(node, expected, wrong_packages))
        wrong = copy.deepcopy(new["packages"])
        wrong[node]["version"] = "99.0.0"
        self.assertFalse(guard.reviewed_bundle_record(node, expected, wrong))
        for wrong_node in (None, [], "node_modules/@emnapi/core",
                           parent + "/node_modules/@emnapi/core/extra"):
            self.assertFalse(guard.reviewed_bundle_record(wrong_node, expected, new["packages"]))
        self.assertFalse(guard.reviewed_bundle_record(node, [], new["packages"]))

    def test_unreviewed_bundle_flags_and_missing_origins_are_rejected(self):
        _, manifest, base, new, vendor = fixture()
        node = "node_modules/keep"
        for flag in (True, False):
            before, after = copy.deepcopy(base), copy.deepcopy(new)
            before["packages"][node]["inBundle"] = flag
            after["packages"][node]["inBundle"] = flag
            with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_BUNDLED_DEPENDENCY"):
                guard.validate_lock(before, after, manifest, vendor)
        before, after = copy.deepcopy(base), copy.deepcopy(new)
        del before["packages"][node]["resolved"]
        del after["packages"][node]["resolved"]
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_DEPENDENCY_ORIGIN"):
            guard.validate_lock(before, after, manifest, vendor)
        after = copy.deepcopy(new)
        after["packages"]["node_modules/prosemirror-view"]["inBundle"] = True
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_BUNDLED_DEPENDENCY"):
            guard.validate_lock(base, after, manifest, vendor)

    def test_verified_public_proof_is_retained_before_later_lock_failure(self):
        old_manifest, manifest, base, new, _ = fixture()
        manifest_base_raw = json.dumps(old_manifest).encode()
        manifest_raw = json.dumps(manifest).encode()
        old_raw, new_raw = json.dumps(base).encode(), json.dumps(new).encode()
        passed = "\n".join("test_case_%02d (offline.Fixture) ... ok" % number
                           for number in range(guard.FIXTURE_COUNT))
        fixture_raw = (passed + "\n\nRan " + str(guard.FIXTURE_COUNT) + " tests in 0.123s\n\nOK\n").encode()
        vendor_raw = archive()
        for failure in ("fixtures", "lock"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                context = {"root": root, "temp": root, "artifact": root / "unused-artifact",
                           "run_id": "123", "source_commit": "a" * 40}
                state = {"npm": False}
                emitted = {}
                fixture_log, npm_log = root / "fixture.log", root / "private-npm.log"

                def read(path, *_):
                    if path == root / "package.json":
                        return manifest_raw
                    if path == root / "package-lock.json":
                        return new_raw if state["npm"] else old_raw
                    if path == fixture_log:
                        return fixture_raw
                    if path == npm_log:
                        return b"private diagnostic must not be exported"
                    if path in [root / name for name in (guard.HELPER, guard.TEST_FILE, "azure-pipelines.yml")]:
                        return b"synthetic source"
                    raise AssertionError("Unexpected read")

                def git(_root, *args):
                    if args[0] == "show":
                        return manifest_base_raw
                    if args[0] == "rev-parse":
                        return b"a" * 40
                    if args[0] == "status":
                        return b" M package-lock.json\n" if state["npm"] else b""
                    raise AssertionError("Unexpected Git operation")

                def run(_args, _context, label, **_kwargs):
                    if label == "offline-fixtures":
                        return (1 if failure == "fixtures" else 0), fixture_log
                    if label == "npm":
                        self.assertEqual(set(emitted), {
                            "offline-fixtures.log", "xlsx-0.20.3.tgz", "sheetjs-package-metadata.json"})
                        state["npm"] = True
                        return 0, npm_log
                    raise AssertionError("Unexpected subprocess")

                def emit(_context, name, raw):
                    self.assertNotIn(name, emitted)
                    emitted[name] = raw

                with patch.object(guard, "BASE_PACKAGE_SHA256", guard.sha256(manifest_base_raw)), \
                     patch.object(guard, "BASE_LOCK_SHA256", guard.sha256(old_raw)), \
                     patch.object(guard, "regular", side_effect=read), \
                     patch.object(guard, "git", side_effect=git), \
                     patch.object(guard, "run_logged", side_effect=run), \
                     patch.object(guard, "download_vendor", return_value=vendor_raw) as download, \
                     patch.object(guard, "validate_lock", side_effect=guard.Hold("UNREVIEWED_LOCK_ADDITION")), \
                     patch.object(guard, "emit", side_effect=emit):
                    code = "OFFLINE_FIXTURES_FAILED" if failure == "fixtures" else "UNREVIEWED_LOCK_ADDITION"
                    with self.assertRaisesRegex(guard.Hold, code):
                        guard.generate(context)
                if failure == "fixtures":
                    self.assertEqual(emitted, {})
                    download.assert_not_called()
                else:
                    self.assertEqual(set(emitted), {
                        "offline-fixtures.log", "xlsx-0.20.3.tgz", "sheetjs-package-metadata.json"})
                    self.assertEqual(emitted["offline-fixtures.log"], fixture_raw)
                    self.assertEqual(emitted["xlsx-0.20.3.tgz"], vendor_raw)
                    self.assertEqual(json.loads(emitted["sheetjs-package-metadata.json"])["sha256"],
                                     guard.sha256(vendor_raw))
                    self.assertNotIn("package-lock.json", emitted)
                    self.assertNotIn(npm_log.name, emitted)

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
                             (raw, 1), (raw.replace(("Ran %d tests" % guard.FIXTURE_COUNT).encode(),
                                                   ("Ran %d tests" % (guard.FIXTURE_COUNT - 1)).encode()), 0)):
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
