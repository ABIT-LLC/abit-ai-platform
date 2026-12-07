#!/usr/bin/env python3
"""Generate one reviewed browser-security lock in Azure; never build or deploy.

The CLI is restricted to the existing manual pipeline, branch and tmpfs agent.
Importing this module performs no filesystem, subprocess, environment or network I/O.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import resource
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_COMMIT = "761dbff360ee3a45821231cc10fce1c9c86fdc97"
BASE_PACKAGE_SHA256 = "4cc4f965a8f65e676a5133b58bff1b751f65cba59044ba6a2e6f995014201dc8"
BASE_LOCK_SHA256 = "377444ce2229a8a2d047414bf9010da8a1c0ab2f0de11991e9ca4992e615aff3"
BRANCH = "refs/heads/fix/orch21-linux-release-activation-20261207"
AGENT_ROOT = Path("/dev/shm/orch21-azure-agent-5.282.0")
USER = "jimran@abitcons.com"
NPM_VERSION = "11.19.1"
NODE_VERSION = "v24.22.2"
SHEETJS_URL = "https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz"
HELPER = "scripts/prepare_browser_dependency_lock.py"
TEST_FILE = "scripts/tests/test_browser_dependency_lock.py"
FIXTURE_COUNT = 25
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_JSON = 1024 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_CONTENT = 128 * 1024 * 1024
OLD_XLSX_DEPENDENCIES = {"adler-32": "~1.3.0", "cfb": "~1.2.1", "codepage": "~1.15.0",
                         "crc-32": "~1.2.1", "ssf": "~0.11.2", "wmf": "~1.0.1", "word": "~0.3.0"}
REGISTRY = "https://registry.npmjs.org"
# npm 11.19.1 materializes these already bundled children during lock-only
# generation. Their bytes belong to this unchanged, integrity-pinned archive;
# they are not separately fetched package origins.
BUNDLE_PARENT = "node_modules/@tailwindcss/oxide-wasm32-wasi"
BUNDLE_PARENT_RECORD = {
    "version": "4.2.1",
    "resolved": REGISTRY + "/@tailwindcss/oxide-wasm32-wasi/-/oxide-wasm32-wasi-4.2.1.tgz",
    "integrity": "sha512-MGFB5cVPvshR85MTJkEvqDUnuNoysrsRxd6vnk1Lf2tbiqNlXpHYZqkqOQalydienEWOHHFyyuTSYRsLfxFJ2Q==",
    "bundleDependencies": ["@napi-rs/wasm-runtime", "@emnapi/core", "@emnapi/runtime",
                           "@tybys/wasm-util", "@emnapi/wasi-threads", "tslib"],
    "cpu": ["wasm32"], "dev": True, "license": "MIT", "optional": True,
    "dependencies": {
        "@emnapi/core": "^1.8.1", "@emnapi/runtime": "^1.8.1",
        "@emnapi/wasi-threads": "^1.1.0", "@napi-rs/wasm-runtime": "^1.1.1",
        "@tybys/wasm-util": "^0.10.1", "tslib": "^2.8.1",
    },
    "engines": {"node": ">=14.0.0"},
}
BUNDLED_LOCK_RECORDS = {
    BUNDLE_PARENT + "/node_modules/" + name: record for name, record in {
        "@emnapi/core": {
            "version": "1.8.1", "dev": True, "inBundle": True, "license": "MIT", "optional": True,
            "dependencies": {"@emnapi/wasi-threads": "1.1.0", "tslib": "^2.4.0"},
        },
        "@emnapi/runtime": {
            "version": "1.8.1", "dev": True, "inBundle": True, "license": "MIT", "optional": True,
            "dependencies": {"tslib": "^2.4.0"},
        },
        "@emnapi/wasi-threads": {
            "version": "1.1.0", "dev": True, "inBundle": True, "license": "MIT", "optional": True,
            "dependencies": {"tslib": "^2.4.0"},
        },
        "@napi-rs/wasm-runtime": {
            "version": "1.1.1", "dev": True, "inBundle": True, "license": "MIT", "optional": True,
            "dependencies": {"@emnapi/core": "^1.7.1", "@emnapi/runtime": "^1.7.1",
                             "@tybys/wasm-util": "^0.10.1"},
            "funding": {"type": "github", "url": "https://github.com/sponsors/Brooooooklyn"},
        },
        "@tybys/wasm-util": {
            "version": "0.10.1", "dev": True, "inBundle": True, "license": "MIT", "optional": True,
            "dependencies": {"tslib": "^2.4.0"},
        },
        "tslib": {
            "version": "2.8.1", "dev": True, "inBundle": True, "license": "0BSD", "optional": True,
        },
    }.items()
}

TARGETS = {
    "prosemirror-view": {
        "version": "1.42.3",
        "resolved": REGISTRY + "/prosemirror-view/-/prosemirror-view-1.42.3.tgz",
        "integrity": "sha512-oTN7EtH+CpwxU9NrwEYWd0UZ4JUx7l048l5A2Xppm4p/60isZYLnth9QVQmC3VRIvdrIWCxwZSd+Uz791G31/w==",
        "dependencies": {"prosemirror-model": "^1.25.8", "prosemirror-state": "^1.0.0", "prosemirror-transform": "^1.1.0"},
    },
    "prosemirror-model": {
        "version": "1.25.8",
        "resolved": REGISTRY + "/prosemirror-model/-/prosemirror-model-1.25.8.tgz",
        "integrity": "sha512-BswA4BLSFEiORV6Vjj/yZBXDbos1zTEnhyeSSgT8psGFhstQS7UJ8/WOLiDos9Byaee27+tml0/DuMNxYR84zg==",
        "dependencies": {"orderedmap": "^2.0.0"},
    },
    "@xmldom/xmldom": {
        "version": "0.8.15",
        "resolved": REGISTRY + "/@xmldom/xmldom/-/xmldom-0.8.15.tgz",
        "integrity": "sha512-/5NV/vDALVFDXgLmfsy9TRCBlKwO2LNBFzpzvb9iIj+jR+eSc6DLYYvVOdivT/jm7MtU6TebYuRmzEOI7w40UA==",
        "dependencies": {},
    },
    "mermaid": {
        "version": "11.16.1",
        "resolved": "https://registry.npmjs.org/mermaid/-/mermaid-11.16.1.tgz",
        "integrity": "sha512-TQsq6u22fAn3rek5VOubrhKPo1g5hwC3FXUN9hiyupTckcYiGuuKGkNQrKYwGJkXUxZdojwRG46gsSCFZMDp4g==",
        "dependencies": {
            "d3": "^7.9.0",
            "uuid": "^11.1.0 || ^12 || ^13 || ^14.0.0",
            "dayjs": "^1.11.20",
            "katex": "^0.16.45",
            "khroma": "^2.1.0",
            "marked": "^16.3.0",
            "stylis": "^4.3.6",
            "roughjs": "^4.6.6",
            "@types/d3": "^7.4.3",
            "cytoscape": "^3.33.3",
            "d3-sankey": "^0.12.3",
            "dompurify": "^3.3.3",
            "ts-dedent": "^2.2.0",
            "es-toolkit": "^1.45.1",
            "dagre-d3-es": "7.0.14",
            "@iconify/utils": "^3.0.2",
            "cytoscape-fcose": "^2.2.0",
            "@upsetjs/venn.js": "^2.0.0",
            "@mermaid-js/parser": "^1.2.0",
            "cytoscape-cose-bilkent": "^4.1.0",
            "@braintree/sanitize-url": "^7.1.2"
        }
    },
    "@mermaid-js/parser": {
        "version": "1.2.0",
        "resolved": "https://registry.npmjs.org/@mermaid-js/parser/-/parser-1.2.0.tgz",
        "integrity": "sha512-oYPyv8A4As1yH5Bx+04iQEQxXuIQDe0GKCNSRgao6z8AM9jixXIfP0vsppRLvGf+nKIOb9/LdpWA4YuJiVvESA==",
        "dependencies": {
            "@chevrotain/types": "~11.1.2"
        }
    },
    "cytoscape": {
        "version": "3.33.3",
        "resolved": "https://registry.npmjs.org/cytoscape/-/cytoscape-3.33.3.tgz",
        "integrity": "sha512-Gej7U+OKR+LZ8kvX7rb2HhCYJ0IhvEFsnkud4SB1PR+BUY/TsSO0dmOW59WEVLu51b1Rm+gQRKoz4bLYxGSZ2g==",
        "dependencies": {}
    },
    "katex": {
        "version": "0.16.45",
        "resolved": "https://registry.npmjs.org/katex/-/katex-0.16.45.tgz",
        "integrity": "sha512-pQpZbdBu7wCTmQUh7ufPmLr0pFoObnGUoL/yhtwJDgmmQpbkg/0HSVti25Fu4rmd1oCR6NGWe9vqTWuWv3GcNA==",
        "dependencies": {
            "commander": "^8.3.0"
        }
    },
}


class Hold(RuntimeError):
    """Fixed public error code; never include network/environment credentials."""


def need(condition, code):
    if not condition:
        raise Hold(code)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def sri(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")


def pairs(items):
    value = {}
    for key, item in items:
        need(key not in value, "DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def decode(raw):
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Hold("NONFINITE_JSON")))
    except (ValueError, UnicodeError):
        raise Hold("INVALID_JSON") from None
    need(type(value) is dict, "JSON_OBJECT_REQUIRED")
    return value


def expected_manifest(base):
    value = json.loads(json.dumps(base))
    need(value.get("overrides") in (None, {}), "BASE_OVERRIDE_DRIFT")
    value["dependencies"]["prosemirror-view"] = "1.42.3"
    value["dependencies"]["prosemirror-model"] = "1.25.8"
    value["dependencies"]["xlsx"] = SHEETJS_URL
    value["dependencies"]["mermaid"] = "11.16.1"
    value["dependencies"]["katex"] = "0.16.45"
    value["overrides"] = {"@xmldom/xmldom": "0.8.15",
                          "@mermaid-js/parser": "1.2.0", "cytoscape": "3.33.3"}
    return value


def validate_manifest(base, current):
    need(current == expected_manifest(base), "UNREVIEWED_MANIFEST_CHANGE")


def resolve(packages, parent, name):
    scope = parent
    while True:
        candidate = (scope + "/" if scope else "") + "node_modules/" + name
        if candidate in packages:
            return candidate
        if not scope:
            return None
        index = scope.rfind("/node_modules/")
        scope = scope[:index] if index >= 0 else ""


def dependencies(record, *, include_dev=False):
    result = {}
    fields = ("dependencies", "optionalDependencies", "peerDependencies")
    if include_dev:
        fields += ("devDependencies",)
    for field in fields:
        item = record.get(field, {})
        need(type(item) is dict, "INVALID_DEPENDENCY_RECORD")
        result.update(item)
    return result


def reachable(packages, seeds):
    seen = set()
    pending = list(seeds)
    while pending:
        node = pending.pop()
        if node is None or node in seen:
            continue
        seen.add(node)
        pending.extend(resolve(packages, node, name) for name in dependencies(packages[node]))
    return seen


def exclusive_xlsx_nodes(packages):
    xlsx = "node_modules/xlsx"
    need(xlsx in packages and "" in packages, "BASE_XLSX_MISSING")
    old = reachable(packages, [xlsx])
    other = reachable(packages, [resolve(packages, "", name)
                                 for name in dependencies(packages[""], include_dev=True) if name != "xlsx"])
    return old - other - {xlsx}


def _same_json(actual, expected):
    """Compare reviewed JSON records without accepting integers as booleans."""
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return actual.keys() == expected.keys() and all(
            _same_json(actual[key], value) for key, value in expected.items())
    if type(expected) is list:
        return len(actual) == len(expected) and all(
            _same_json(left, right) for left, right in zip(actual, expected))
    return actual == expected


def reviewed_bundle_record(node, record, packages):
    """Pure exact-record/parent predicate shared with full advisory capture."""
    if type(node) is not str or type(packages) is not dict or node not in BUNDLED_LOCK_RECORDS:
        return False
    return (_same_json(packages.get(BUNDLE_PARENT), BUNDLE_PARENT_RECORD) and
            _same_json(packages.get(node), record) and
            _same_json(record, BUNDLED_LOCK_RECORDS[node]))


def validate_lock(base, candidate, manifest, vendor):
    need(base.get("lockfileVersion") == candidate.get("lockfileVersion") == 3, "LOCK_VERSION_DRIFT")
    need({k: v for k, v in base.items() if k != "packages"} ==
         {k: v for k, v in candidate.items() if k != "packages"}, "LOCK_ENVELOPE_DRIFT")
    before = base.get("packages")
    after = candidate.get("packages")
    need(type(before) is dict and type(after) is dict and "" in before and "" in after, "INVALID_LOCK")
    expected_root = dict(before[""])
    expected_root["dependencies"] = manifest["dependencies"]
    need(after[""] == expected_root, "LOCK_ROOT_DRIFT")
    added = set(after) - set(before)
    need(added == set(BUNDLED_LOCK_RECORDS), "UNREVIEWED_LOCK_ADDITION")
    need(_same_json(before.get(BUNDLE_PARENT), BUNDLE_PARENT_RECORD) and
         _same_json(after.get(BUNDLE_PARENT), BUNDLE_PARENT_RECORD), "BUNDLE_PARENT_DRIFT")
    need(all(reviewed_bundle_record(node, after[node], after) for node in added),
         "BUNDLED_RECORD_DRIFT")
    removed = set(before) - set(after)
    need(removed <= exclusive_xlsx_nodes(before), "UNREVIEWED_LOCK_REMOVAL")
    required = dict(TARGETS)
    required["xlsx"] = {
        "version": "0.20.3", "resolved": SHEETJS_URL,
        "integrity": vendor["integrity"], "dependencies": vendor["dependencies"],
    }
    targets = {"node_modules/" + name for name in required}
    for name, expected in required.items():
        path = "node_modules/" + name
        need(path in after, "TARGET_MISSING")
        # A nested model/view copy could preserve the vulnerable implementation or
        # break ProseMirror identity comparisons across Tiptap/state/transform.
        need([key for key in after if key == path or key.endswith("/" + path)] == [path],
             "TARGET_NOT_DEDUPLICATED")
        actual = after[path]
        need(all(actual.get(field) == expected[field] for field in ("version", "resolved", "integrity")),
             "TARGET_IDENTITY_DRIFT")
        need(actual.get("dependencies", {}) == expected["dependencies"] and
             not actual.get("optionalDependencies") and not actual.get("peerDependencies") and
             not actual.get("link") and not actual.get("hasInstallScript"), "TARGET_DEPENDENCY_DRIFT")
    changed = {node for node in set(before) & set(after) if before[node] != after[node]}
    need(changed == targets | {""}, "UNREVIEWED_LOCK_CHANGE")
    for node in (set(before) & set(after)) - targets - {""}:
        need(before[node] == after[node], "UNRELATED_LOCK_CHANGED")
    # Removal must not strand a dependency of any retained record, even when
    # it was previously reachable only through SheetJS.
    for node, record in after.items():
        for name in dependencies(record, include_dev=(node == "")):
            old = resolve(before, node, name)
            if old in removed:
                need(resolve(after, node, name) is not None, "REMOVED_DEPENDENCY_STILL_REQUIRED")
    for node, record in after.items():
        if not node:
            continue
        need(not record.get("link"), "LINKED_DEPENDENCY_REJECTED")
        if reviewed_bundle_record(node, record, after):
            continue
        need("inBundle" not in record, "UNREVIEWED_BUNDLED_DEPENDENCY")
        url = urllib.parse.urlsplit(record.get("resolved", ""))
        need(not url.username and not url.password and not url.query and not url.fragment and
             url.scheme == "https" and
             (url.hostname == "registry.npmjs.org" or
              (node == "node_modules/xlsx" and record["resolved"] == SHEETJS_URL)),
             "UNREVIEWED_DEPENDENCY_ORIGIN")
    return {"changed": sorted(changed), "removed": sorted(removed), "added": sorted(added)}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        raise Hold("VENDOR_REDIRECT_REJECTED")


def download_vendor(opener=None):
    opener = opener or urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(SHEETJS_URL, headers={
        "Accept-Encoding": "identity", "User-Agent": "ABIT-ORCH21-Browser-Lock/1"})
    try:
        with opener.open(request, timeout=60) as response:
            need(response.status == 200 and response.geturl() == SHEETJS_URL, "VENDOR_RESPONSE_DRIFT")
            need(response.headers.get("Content-Encoding", "").lower() in ("", "identity"),
                 "VENDOR_ENCODED_RESPONSE")
            length = response.headers.get("Content-Length")
            need(length is None or (length.isdigit() and 0 < int(length) <= MAX_DOWNLOAD),
                 "VENDOR_SIZE_LIMIT")
            chunks = []
            total = 0
            while True:
                chunk = response.read(min(1024 * 1024, MAX_DOWNLOAD + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                need(total <= MAX_DOWNLOAD, "VENDOR_SIZE_LIMIT")
                chunks.append(chunk)
            raw = b"".join(chunks)
            need(raw and (length is None or int(length) == len(raw)), "VENDOR_LENGTH_MISMATCH")
            return raw
    except Hold:
        raise
    except Exception:
        raise Hold("VENDOR_DOWNLOAD_FAILED") from None


def bounded_vendor_tar(raw):
    # TarFile processes PAX/GNU extension bodies before yielding a member.
    # Bound the entire decompressed stream, including those bodies and padding,
    # before exposing any archive-controlled length to its parser.
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
        while True:
            chunk = compressed.read(min(1024 * 1024, MAX_ARCHIVE_CONTENT + 1 - result.tell()))
            if not chunk:
                break
            need(result.tell() + len(chunk) <= MAX_ARCHIVE_CONTENT, "VENDOR_ARCHIVE_LIMIT")
            result.write(chunk)
    result.seek(0)
    return result


def inspect_vendor(raw):
    need(0 < len(raw) <= MAX_DOWNLOAD, "VENDOR_SIZE_LIMIT")
    seen = set()
    content_size = 0
    package_raw = None
    try:
        with bounded_vendor_tar(raw) as decoded, tarfile.open(fileobj=decoded, mode="r:") as archive:
            for item in archive:
                name = PurePosixPath(item.name)
                need(not name.is_absolute() and ".." not in name.parts and
                     "\\" not in item.name and name.parts and name.parts[0] == "package" and
                     item.name not in seen and (item.isfile() or item.isdir()),
                     "VENDOR_ARCHIVE_MEMBER_REJECTED")
                seen.add(item.name)
                content_size += item.size
                need(len(seen) <= 10000 and 0 <= item.size <= MAX_ARCHIVE_CONTENT and
                     content_size <= MAX_ARCHIVE_CONTENT, "VENDOR_ARCHIVE_LIMIT")
                if item.name == "package/package.json":
                    need(item.isfile() and item.size <= MAX_JSON, "VENDOR_PACKAGE_METADATA_LIMIT")
                    stream = archive.extractfile(item)
                    need(stream is not None, "VENDOR_PACKAGE_METADATA_MISSING")
                    package_raw = stream.read(MAX_JSON + 1)
                    need(len(package_raw) == item.size, "VENDOR_PACKAGE_METADATA_TRUNCATED")
    except Hold:
        raise
    except Exception:
        raise Hold("VENDOR_ARCHIVE_INVALID") from None
    need(package_raw is not None, "VENDOR_PACKAGE_METADATA_MISSING")
    package = decode(package_raw)
    need(package.get("name") == "xlsx" and package.get("version") == "0.20.3",
         "VENDOR_PACKAGE_IDENTITY_DRIFT")
    # Preserve only already reviewed dependency edges, if the actual archive
    # retains them. Never assume the vendor bundle has an empty dependency graph.
    vendor_dependencies = package.get("dependencies", {})
    need(type(vendor_dependencies) is dict and
         all(OLD_XLSX_DEPENDENCIES.get(name) == requirement
             for name, requirement in vendor_dependencies.items()) and
         not package.get("optionalDependencies") and not package.get("peerDependencies"),
         "VENDOR_DEPENDENCIES_UNREVIEWED")
    need(not any(key in package.get("scripts", {})
                 for key in ("preinstall", "install", "postinstall")),
         "VENDOR_INSTALL_SCRIPT_REJECTED")
    return {"name": "xlsx", "version": "0.20.3", "url": SHEETJS_URL,
            "bytes": len(raw), "sha256": sha256(raw), "integrity": sri(raw),
            "package_json_sha256": sha256(package_raw), "dependencies": vendor_dependencies}


def command(args, root, *, timeout=30):
    try:
        result = subprocess.run(args, cwd=root, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout, check=False)
    except Exception:
        raise Hold("FIXED_COMMAND_FAILED") from None
    need(result.returncode == 0, "FIXED_COMMAND_FAILED")
    need(len(result.stdout) <= 2 * 1024 * 1024, "FIXED_COMMAND_OUTPUT_LIMIT")
    return result.stdout


def git(root, *args):
    return command(["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                    "-c", "core.untrackedCache=false", "-c", "gc.auto=0",
                    "-c", "maintenance.auto=false", *args], root)


def regular(path, limit=16 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             before.st_uid == os.geteuid() and 0 <= before.st_size <= limit,
             "SOURCE_FILE_CUSTODY")
        raw = b""
        while True:
            chunk = os.read(fd, min(1024 * 1024, limit + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
            need(len(raw) <= limit, "SOURCE_FILE_SIZE_LIMIT")
        after = os.fstat(fd)
        need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), "SOURCE_FILE_CHANGED")
        return raw
    finally:
        os.close(fd)


def exclusive(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def validate_environment(env, expected):
    need(re.fullmatch(r"[0-9a-f]{40}", expected or "") is not None, "EXACT_COMMIT_REQUIRED")
    need(env.get("BUILD_REASON") == "Manual" and env.get("SYSTEM_DEFINITIONID") == "191" and
         env.get("AGENT_ID") == "258" and env.get("BUILD_REPOSITORY_NAME") == "ABIT-LLC/abit-ai-platform",
         "AZURE_MAINTENANCE_CONTEXT_REQUIRED")
    need(env.get("BUILD_SOURCEBRANCH") == BRANCH and env.get("BUILD_SOURCEVERSION") == expected,
         "AZURE_SOURCE_BINDING_DRIFT")
    need(re.fullmatch(r"[1-9][0-9]*", env.get("BUILD_BUILDID", "")) is not None,
         "AZURE_RUN_REQUIRED")


def validate_directory_custody(info, *, expected_uid, source):
    modes = (0o700, 0o770) if source else (0o700,)
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == expected_uid and info.st_gid == 988 and
         stat.S_IMODE(info.st_mode) in modes, "AZURE_PATH_CUSTODY")


def verify_context(expected):
    validate_environment(os.environ, expected)
    need(pwd.getpwuid(os.geteuid()).pw_name == USER and os.geteuid() != 0, "AZURE_IDENTITY_DRIFT")
    root = Path(os.environ.get("BUILD_SOURCESDIRECTORY", ""))
    artifact = Path(os.environ.get("BUILD_ARTIFACTSTAGINGDIRECTORY", ""))
    temp = Path(os.environ.get("AGENT_TEMPDIRECTORY", ""))
    need(root.is_absolute() and root.name == "s" and root.parent.name.isdigit() and
         root.parent.parent == AGENT_ROOT / "_work" and artifact == root.parent / "a" and
         temp == AGENT_ROOT / "_work" / "_temp", "AZURE_PATH_BINDING_DRIFT")
    for path in (root, artifact, temp):
        need(path.resolve() == path and path.is_dir() and not path.is_symlink(), "AZURE_PATH_CUSTODY")
        info = path.stat()
        validate_directory_custody(info, expected_uid=os.geteuid(), source=(path == root))
        need(command(["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)], root).strip() == b"tmpfs",
             "AZURE_TMPFS_REQUIRED")
    need(not any(artifact.iterdir()) and not (root / "node_modules").exists(), "AZURE_WORKSPACE_NOT_EMPTY")
    # status may invoke a locally configured clean filter; reject such drivers
    # before the first status command, and disable fsmonitor on every Git call.
    config = git(root, "config", "--name-only", "--get-regexp", ".*").decode()
    need(not any(re.fullmatch(r"filter\..*\.(clean|smudge|process)", key, re.I)
                 for key in config.splitlines()), "GIT_FILTER_CONFIGURATION_REJECTED")
    need(git(root, "rev-parse", "HEAD").decode().strip() == expected, "SOURCE_HEAD_DRIFT")
    git(root, "merge-base", "--is-ancestor", BASE_COMMIT, expected)
    need(git(root, "status", "--porcelain=v1", "--untracked-files=all").strip() == b"", "SOURCE_NOT_CLEAN")
    need(command(["npm", "--version"], root).decode().strip() == NPM_VERSION and
         command(["node", "--version"], root).decode().strip() == NODE_VERSION, "NODE_NPM_VERSION_DRIFT")
    return {"root": root, "artifact": artifact, "temp": temp, "run_id": os.environ["BUILD_BUILDID"],
            "source_commit": expected}


def limit_logged_files():
    # Called only after fork in the logged child; never lower the parent limit.
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG_BYTES, MAX_LOG_BYTES))


def run_logged(args, context, label, *, timeout):
    path = context["temp"] / ("orch21-browser-lock-" + context["run_id"] + "-" + label + ".log")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    child_env = dict(os.environ)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    child_env["npm_config_cache"] = str(context["temp"] / "npm-cache")
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            result = subprocess.run(args, cwd=context["root"], env=child_env,
                                    stdout=stream, stderr=subprocess.STDOUT,
                                    timeout=timeout, check=False, preexec_fn=limit_logged_files)
            stream.flush()
            os.fsync(fd)
    except subprocess.TimeoutExpired:
        raise Hold("MAINTENANCE_COMMAND_TIMEOUT") from None
    except Exception:
        raise Hold("MAINTENANCE_COMMAND_FAILED") from None
    finally:
        os.close(fd)
    return result.returncode, path


def verify_fixtures(raw, code):
    need(code == 0 and len(raw) <= MAX_JSON, "OFFLINE_FIXTURES_FAILED")
    text = raw.decode("utf-8")
    passed = re.findall(r"^test_[^\r\n]+ \.\.\. ok$", text, re.M)
    need(len(passed) == FIXTURE_COUNT and
         len(set(passed)) == FIXTURE_COUNT and
         re.search(r"^Ran " + str(FIXTURE_COUNT) + r" tests in [0-9.]+s$", text, re.M) and
         text.rstrip().endswith("OK") and
         not re.search(r"\.\.\. (?:skipped|FAIL|ERROR)|^FAILED\b", text, re.M),
         "OFFLINE_FIXTURE_RESULT_DRIFT")
    return {"passed": FIXTURE_COUNT, "failed": 0, "skipped": 0, "log_sha256": sha256(raw)}


def emit(context, name, raw):
    path = context["artifact"]
    need(path.resolve() == path and path == context["root"].parent / "a", "ARTIFACT_CUSTODY_DRIFT")
    validate_directory_custody(path.stat(), expected_uid=os.geteuid(), source=False)
    need(name in {"package-lock.json", "browser-dependency-lock-summary.json", "offline-fixtures.log",
                  "xlsx-0.20.3.tgz", "sheetjs-package-metadata.json"}, "ARTIFACT_NAME_REJECTED")
    exclusive(path / name, raw)


def generate(context):
    root = context["root"]
    base_manifest_raw = git(root, "show", BASE_COMMIT + ":package.json")
    need(sha256(base_manifest_raw) == BASE_PACKAGE_SHA256, "BASE_MANIFEST_DRIFT")
    manifest_raw = regular(root / "package.json")
    old_raw = regular(root / "package-lock.json")
    need(sha256(old_raw) == BASE_LOCK_SHA256, "BASE_LOCK_DRIFT")
    manifest = decode(manifest_raw)
    validate_manifest(decode(base_manifest_raw), manifest)
    source_hashes = {name: sha256(regular(root / name)) for name in (HELPER, TEST_FILE, "azure-pipelines.yml")}
    code, fixture_log = run_logged([sys.executable, "-B", "-m", "unittest", "discover",
                                    "-s", "scripts/tests", "-p", "test_browser_dependency_lock.py", "-v"],
                                   context, "offline-fixtures", timeout=90)
    fixture_raw = regular(fixture_log, MAX_JSON)
    fixtures = verify_fixtures(fixture_raw, code)
    # Preserve only validated public evidence before a later npm/lock hold.
    # Raw npm logs and rejected, potentially unreviewed lock origins stay private.
    emit(context, "offline-fixtures.log", fixture_raw)
    vendor_raw = download_vendor()
    vendor = inspect_vendor(vendor_raw)
    emit(context, "xlsx-0.20.3.tgz", vendor_raw)
    emit(context, "sheetjs-package-metadata.json", (json.dumps(vendor, indent=2) + "\n").encode())
    need(regular(root / "package.json") == manifest_raw and regular(root / "package-lock.json") == old_raw and
         git(root, "rev-parse", "HEAD").decode().strip() == context["source_commit"] and
         git(root, "status", "--porcelain=v1", "--untracked-files=all").strip() == b"",
         "SOURCE_CHANGED_BEFORE_NPM")
    npm_command = ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit",
                   "--no-fund", "--force", "--registry=" + REGISTRY,
                   "--fetch-retries=0", "--fetch-timeout=60000"]
    code, npm_log = run_logged(npm_command, context, "npm", timeout=300)
    need(code == 0, "NPM_LOCK_GENERATION_FAILED")
    need(regular(root / "package.json") == manifest_raw and
         git(root, "rev-parse", "HEAD").decode().strip() == context["source_commit"] and
         git(root, "status", "--porcelain=v1", "--untracked-files=all").decode().splitlines() ==
         [" M package-lock.json"] and not (root / "node_modules").exists(),
         "NPM_CHANGED_UNAPPROVED_SOURCE")
    for name, digest in source_hashes.items():
        need(sha256(regular(root / name)) == digest, "MAINTENANCE_SOURCE_CHANGED")
    lock_raw = regular(root / "package-lock.json")
    delta = validate_lock(decode(old_raw), decode(lock_raw), manifest, vendor)
    summary = {
        "schema": "abit.orch21.browser-dependency-lock.v1",
        "source_commit": context["source_commit"], "base_commit": BASE_COMMIT,
        "azure_definition_id": 191, "azure_run_id": int(context["run_id"]), "azure_agent_id": 258,
        "observed_at_unix": int(time.time()), "npm_version": NPM_VERSION, "node_version": NODE_VERSION,
        "input_package_json_sha256": sha256(manifest_raw), "input_lock_sha256": sha256(old_raw),
        "output_lock_sha256": sha256(lock_raw), "source_sha256": source_hashes,
        "offline_fixtures": fixtures, "npm_command": npm_command,
        "npm_log_sha256": sha256(regular(npm_log, MAX_LOG_BYTES)), "vendor": vendor, "lock_delta": delta,
        "bundled_origin": {"parent": BUNDLE_PARENT, "parent_version": BUNDLE_PARENT_RECORD["version"],
                           "parent_integrity": BUNDLE_PARENT_RECORD["integrity"],
                           "materialized_records": sorted(BUNDLED_LOCK_RECORDS),
                           "parent_record_unchanged": True},
        "lock_regeneration_completed": True, "release_artifact": False,
        "dependency_security_acceptance": False, "production_acceptance_proven": False,
        "next_gate": "Review and commit the actual lock, then obtain a fresh full exact-source CI and advisory capture.",
    }
    emit(context, "package-lock.json", lock_raw)
    emit(context, "browser-dependency-lock-summary.json", (json.dumps(summary, indent=2) + "\n").encode())
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    context = None
    try:
        context = verify_context(args.expected_commit)
        result = generate(context)
        print(json.dumps({"lock_regeneration_completed": True, "release_artifact": False,
                          "azure_run_id": result["azure_run_id"],
                          "output_lock_sha256": result["output_lock_sha256"]}))
        return 0
    except Hold as error:
        # No environment, npm logs, remote exception URLs or credential-bearing
        # configuration is printed or exported.
        if context is not None:
            failure = {"schema": "abit.orch21.browser-dependency-lock.v1",
                       "source_commit": context["source_commit"], "azure_run_id": int(context["run_id"]),
                       "azure_definition_id": 191, "azure_agent_id": 258, "error_code": str(error),
                       "lock_regeneration_completed": False, "release_artifact": False,
                       "dependency_security_acceptance": False, "production_acceptance_proven": False}
            try:
                emit(context, "browser-dependency-lock-summary.json",
                     (json.dumps(failure, indent=2) + "\n").encode())
            except Exception:
                pass
        print("Browser dependency lock held: " + str(error), file=sys.stderr)
        return 1
    except Exception:
        print("Browser dependency lock held: UNEXPECTED_FAILURE", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
