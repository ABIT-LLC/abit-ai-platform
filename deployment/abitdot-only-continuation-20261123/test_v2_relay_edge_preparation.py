"""Production-free Relay/Edge installer contracts and original-effect fixtures.

Only temporary fixture files/SQLite databases are opened. Tests never construct
the live adapter; systemd, process signals and production readers are replaced.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import tempfile
import time
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "v2_relay_edge_preparation_fixture", Path(__file__).with_name("v2_relay_edge_preparation.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fixture():
    plan = {
        "schema": module.SCHEMA, "observed_at_unix": int(time.time()),
        "files_before": {
            label: {"sha256": item[4], "uid": item[1], "gid": item[2], "mode": item[3],
                    "size": 0 if item[4] is None else 100}
            for label, item in module.FILES.items()},
        "installed_sha256": {label: hashlib.sha256(label.encode()).hexdigest() for label in module.FILES},
        "processes_before": {}, "services_before": {
            service: {"unit_sha256": module.FILES["edge_unit"][4] if service == module.EDGE_SERVICE else "1" * 64,
                      "dropins": {path: "2" * 64 for path in paths}}
            for service, paths in module.DROPINS.items()},
        "relay_status_before": {
            "ok": True, "protocol": "v1_graceful_relay_drain", "pid": 0, "draining": False,
            "server_closed": False, **{k: 0 for k in module.STATUS_COUNTS}},
        "known_job_references": [], "job_reference_scope": module.JOB_SCOPE,
        "interruption": dict(module.INTERRUPTION), "live_difference_review_sha256": "3" * 64,
        "oauth_before": {"database_dev": 10, "database_ino": 20,
                         "auth_source_dev": 10, "auth_source_ino": 30,
                         "auth_source_sha256": module.AUTH_SOURCE_SHA,
                         "auth_source_mode_before": 0o666, "auth_source_mode_after": 0o644},
    }
    for index, label in enumerate(sorted(module.PROCESS_LABELS), 101):
        service = module.SERVICE_LABELS.get(label, module.WATCHDOG)
        uid, gid = (997, 987) if label == "edge" else (722237112, 988) if label == "backend" else (999, 988)
        plan["processes_before"][label] = {
            "pid": index, "start_ticks": 1000 + index, "uid": uid, "gid": gid,
            "exe": "/usr/local/bin/node" if label in ("relay", "edge", "backend", "egress") else "/fixture/executable",
            "cmdline_sha256": hashlib.sha256(label.encode()).hexdigest(),
            "cgroup": "0::/system.slice/" + service,
        }
    plan["relay_status_before"]["pid"] = plan["processes_before"]["relay"]["pid"]
    manifest = {"owner_route_v2": {"relay_edge": {
        "edge_secret_path": str(module.FILES["edge_secret"][0]),
        "edge_secret_sha256": module.CORE_SECRET_SHA,
        "relay_preimage_sha256": module.FILES["relay_runtime"][4],
        "edge_gateway_preimage_sha256": module.FILES["edge_runtime"][4],
    }}}
    return manifest, plan


class RelayEdgePreparationTests(unittest.TestCase):
    def setUp(self):
        self.manifest, self.plan = fixture()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def denied(self, modify):
        plan = copy.deepcopy(self.plan)
        modify(plan)
        with self.assertRaises(ValueError):
            module.validate_plan(self.manifest, plan)

    def test_exact_plan_has_eighteen_targets_and_distinct_account_groups(self):
        self.assertIs(module.validate_plan(self.manifest, self.plan), self.plan)
        self.assertEqual(len(module.FILES), 18)
        self.assertEqual(module.FILES["edge_secret"][1:4], (997, 987, 0o600))
        self.assertEqual(module.FILES["relay_pin"][1:4], (999, 988, 0o600))
        self.assertEqual(module.FILES["auth_source"][1:4], (0, 0, 0o666))
        self.assertEqual(self.plan["oauth_before"]["auth_source_mode_after"], 0o644)

    def test_extra_missing_or_legacy_secret_target_is_rejected(self):
        for modify in (
                lambda p: p["files_before"].pop("edge_wire"),
                lambda p: p["files_before"].__setitem__("backend", {}),
                lambda p: p["installed_sha256"].pop("auth_source")):
            self.denied(modify)
        manifest = copy.deepcopy(self.manifest)
        manifest["owner_route_v2"]["relay_edge"]["edge_secret_path"] = str(module.LEGACY_SECRET)
        with self.assertRaises(ValueError):
            module.validate_plan(manifest, self.plan)

    def test_unreviewed_preimage_custody_or_existing_new_pin_is_rejected(self):
        for label, key, value in (
                ("relay_module", "sha256", "f" * 64), ("relay_module", "gid", 999),
                ("edge_module", "uid", 997), ("edge_pin", "sha256", "f" * 64),
                ("edge_secret", "mode", 0o644), ("auth_source", "mode", 0o644),
                ("relay_runtime", "size", True)):
            self.denied(lambda p, a=label, b=key, c=value: p["files_before"][a].__setitem__(b, c))

    def test_watchdog_backend_primary_restart_and_native_replay_are_denied(self):
        for key in ("watchdog_restart_permitted", "backend_restart_permitted",
                    "primary_restart_permitted", "native_replay_permitted"):
            self.denied(lambda p, k=key: p["interruption"].__setitem__(k, True))
        self.denied(lambda p: p["interruption"].__setitem__("edge", "graceful"))

    def test_process_overlap_wrong_uid_group_or_cgroup_is_rejected(self):
        for field, value in (("uid", 999), ("gid", 988), ("cgroup", "0::/other"), ("exe", "/tmp/node")):
            self.denied(lambda p, k=field, v=value: p["processes_before"]["edge"].__setitem__(k, v))
        self.denied(lambda p: p["processes_before"]["edge"].__setitem__(
            "pid", p["processes_before"]["backend"]["pid"]))

    def test_effective_unit_dropin_or_unknown_service_is_rejected(self):
        self.denied(lambda p: p["services_before"][module.EDGE_SERVICE]["dropins"].__setitem__(
            "/etc/systemd/system/other.conf", "f" * 64))
        self.denied(lambda p: p["services_before"].__setitem__("unreviewed.service", {}))
        self.denied(lambda p: p["services_before"][module.EDGE_SERVICE].__setitem__("unit_sha256", "f" * 64))

    def test_active_relay_work_or_missing_real_drain_protocol_is_rejected(self):
        for key in module.STATUS_COUNTS:
            self.denied(lambda p, k=key: p["relay_status_before"].__setitem__(k, 1))
        for key, value in (("draining", True), ("server_closed", True), ("protocol", "unknown")):
            self.denied(lambda p, k=key, v=value: p["relay_status_before"].__setitem__(k, v))

    def test_caller_known_job_scope_never_claims_complete_registry(self):
        self.plan["known_job_references"] = [{
            "job_id": "11111111-2222-3333-4444-555555555555", "state": "acknowledgement_uncertain",
            "readback_sha256": "a" * 64, "observed_at_unix": self.plan["observed_at_unix"]}]
        module.validate_plan(self.manifest, self.plan)
        self.denied(lambda p: p.__setitem__("job_reference_scope", "all_jobs"))
        self.denied(lambda p: p["known_job_references"][0].__setitem__("state", "running"))
        self.denied(lambda p: p["known_job_references"][0].__setitem__("observed_at_unix", 1))
        self.denied(lambda p: p["known_job_references"].append(dict(p["known_job_references"][0])))

    def test_oauth_custody_narrowing_requires_exact_original_and_final_modes(self):
        for key, value in (("auth_source_mode_before", 0o644), ("auth_source_mode_after", 0o600),
                           ("auth_source_sha256", "f" * 64), ("auth_source_ino", 0)):
            self.denied(lambda p, k=key, v=value: p["oauth_before"].__setitem__(k, v))

    def test_unified_patch_requires_exact_context_and_counts(self):
        original = b"one\ntwo\nthree\nfour\n"
        patch = b"--- old\n+++ new\n@@ -1,3 +1,4 @@\n one\n-two\n+TWO\n+inserted\n three\n"
        self.assertEqual(module.exact_patch(original, patch), b"one\nTWO\ninserted\nthree\nfour\n")
        for wrong in (patch.replace(b"-two\n", b"-other\n"),
                      patch.replace(b"+1,4", b"+1,3"),
                      patch.replace(b"-1,3", b"-2,3"),
                      patch + b"unexpected\n"):
            with self.assertRaises(ValueError):
                module.exact_patch(original, wrong)

    def test_unified_patch_rejects_overlap_fuzz_and_external_headers(self):
        original = b"a\nb\n"
        patch = b"--- a\n+++ b\n@@ -1 +1 @@\n-a\n+A\n"
        self.assertEqual(module.exact_patch(original, patch), b"A\nb\n")
        for wrong in (patch + b"@@ -1 +1 @@\n-a\n+B\n",
                      b"diff --git a b\n" + patch, b"--- a\n+++ b\n"):
            with self.assertRaises(ValueError):
                module.exact_patch(original, wrong)

    def test_launcher_fence_preserves_all_original_customization_bytes(self):
        original = b"#!/bin/bash\nset -euo pipefail\numask 077\nexport ABIT_DOT_CONFIG=/fixture/config\nexec node fixture\n"
        item = (*module.FILES["relay_launcher"][:4], module.sha(original))
        marker = module.canonical({"files": {}}) + b"\n"
        with mock.patch.dict(module.FILES, {"relay_launcher": item}):
            value = module.launcher_candidate(original, marker)
        before, after = original.split(b"umask 077\n")
        self.assertTrue(value.startswith(before + b"umask 077\n"))
        self.assertTrue(value.endswith(after))
        self.assertEqual(value.count(b"export ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2\n"), 1)
        self.assertIn(module.sha(marker).encode(), value)
        self.assertIn(b"os.O_NOFOLLOW", value)

    def test_edge_unit_fence_only_adds_condition_and_protocol(self):
        original = b"[Unit]\nDescription=fixture\n[Service]\nUser=mcpauth\nExecStart=/fixture/node\n"
        with mock.patch.dict(module.FILES, {"edge_unit": (*module.FILES["edge_unit"][:4], module.sha(original))}):
            value = module.edge_unit_candidate(original)
        restored = value.replace(b"ConditionPathExists=" + str(module.MARKER).encode() + b"\n", b"").replace(
            b"Environment=ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2\n", b"")
        self.assertEqual(restored, original)
        self.assertNotIn(b"ExecStop", value)

    def test_regular_file_reader_rejects_links_and_custody_drift(self):
        path = self.root / "fixture"
        path.write_bytes(b"only fixture")
        path.chmod(0o600)
        raw, observation = module.regular(path, os.getuid(), os.getgid(), 0o600)
        self.assertEqual(raw, b"only fixture")
        self.assertEqual(observation["sha256"], module.sha(raw))
        link = self.root / "symlink"
        link.symlink_to(path)
        with self.assertRaises((OSError, ValueError)):
            module.regular(link, os.getuid(), os.getgid(), 0o600)
        hard = self.root / "hardlink"
        os.link(path, hard)
        with self.assertRaises(ValueError):
            module.regular(path, os.getuid(), os.getgid(), 0o600)

    def test_new_target_absence_is_distinct_from_existing_file(self):
        path = self.root / "new"
        raw, observation = module.regular(path, os.getuid(), os.getgid(), 0o600, absent=True)
        self.assertIsNone(raw)
        self.assertIsNone(observation["sha256"])
        path.write_bytes(b"existing")
        path.chmod(0o600)
        self.assertNotEqual(module.regular(path, os.getuid(), os.getgid(), 0o600, absent=True)[1], observation)

    def test_fixed_localhost_health_rejects_redirects_and_changed_final_url(self):
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        url = "http://127.0.0.1:8794/healthz"
        with self.assertRaises(ValueError):
            module.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "http://external/")
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = "http://external/healthz"
        response.read.return_value = b'{"status":"ok"}'
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(module.urllib.request, "build_opener", return_value=opener) as built:
            with self.assertRaises(ValueError):
                adapter.http(url)
            self.assertIsInstance(built.call_args.args[0], module.urllib.request.ProxyHandler)
            self.assertEqual(built.call_args.args[0].proxies, {})
            self.assertIsInstance(built.call_args.args[1], module.NoRedirect)
        response.geturl.return_value = url
        with mock.patch.object(module.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(adapter.http(url), {"status": "ok"})
        with self.assertRaises(ValueError):
            adapter.http("http://127.0.0.1:8794/mcp")

    def test_target_drift_after_broad_guard_preserves_concurrent_bytes(self):
        for originally_absent in (False, True):
            with self.subTest(originally_absent=originally_absent):
                target = self.root / ("new-file" if originally_absent else "old-file")
                old = None if originally_absent else b"original reviewed bytes"
                if old is not None:
                    target.write_bytes(old)
                    target.chmod(0o600)
                before = {"sha256": None if old is None else module.sha(old),
                          "uid": os.getuid(), "gid": os.getgid(), "mode": 0o600,
                          "size": 0 if old is None else len(old)}
                adapter = object.__new__(module.FixedRelayEdgePreparation)
                adapter.sources = {"relay_module": b"reviewed candidate"}
                adapter.expected_files = {"relay_module": dict(before)}
                adapter.plan = {"files_before": {"relay_module": dict(before)}}
                adapter.manifest = {"release_id": "ABIT-ORCH-21-fixture"}
                adapter.rc = types.SimpleNamespace(_fsync_directory=lambda p: None)
                calls = []
                def guard():
                    calls.append("guard")
                    if len(calls) == 2:
                        target.write_bytes(b"concurrent writer must be preserved")
                        target.chmod(0o600)
                adapter.guard = guard
                item = (target, os.getuid(), os.getgid(), 0o600, before["sha256"])
                with mock.patch.dict(module.FILES, {"relay_module": item}), \
                     mock.patch.object(module.os, "replace") as replaced, \
                     mock.patch.object(module.os, "link") as linked:
                    with self.assertRaisesRegex(ValueError, "target changed"):
                        adapter.install("relay_module")
                    replaced.assert_not_called()
                    linked.assert_not_called()
                self.assertEqual(target.read_bytes(), b"concurrent writer must be preserved")

    def fake_adapter(self, fail=None):
        events = []
        adapter = types.SimpleNamespace(
            plan=copy.deepcopy(self.plan), expected_processes=copy.deepcopy(self.plan["processes_before"]),
            backup_index={"sha256": "b" * 64}, guard=lambda **kw: events.append(("guard",)),
        )
        def action(name, value=None):
            events.append((name,) if value is None else (name, value))
            if fail is not None and (fail == name or fail == value):
                raise TimeoutError("original effect acknowledgement was lost")
        def install(label):
            action("install", label)
        adapter.install = install
        adapter.daemon_reload = lambda: action("daemon-reload")
        adapter.narrow_auth_source = lambda: action("narrow-auth") or {
            "bytes_unchanged": True, "inode_unchanged": True, "mode_after": 0o644}
        def relay():
            action("relay-signal")
            old = adapter.expected_processes["relay"]
            adapter.expected_processes["relay"] = {**old, "pid": old["pid"] + 1000,
                                                   "start_ticks": old["start_ticks"] + 1000}
            return {"signal_count": 1, "graceful_original_drain": True, "watchdog_restarted": False}
        adapter.drain_relay_once = relay
        def edge():
            action("edge-restart")
            old = adapter.expected_processes["edge"]
            adapter.expected_processes["edge"] = {**old, "pid": old["pid"] + 1000,
                                                  "start_ticks": old["start_ticks"] + 1000}
            return {"restart_count": 1, "transport_interruption": module.INTERRUPTION["edge"],
                    "graceful_drain_claimed": False, "backend_preserved": True}
        adapter.restart_edge_once = edge
        rows = []
        journal = types.SimpleNamespace(record=lambda name, **kw: rows.append((name, kw)))
        return adapter, journal, events, rows

    def test_fences_and_marker_precede_exact_original_process_effects(self):
        adapter, journal, events, rows = self.fake_adapter()
        result = module.execute(adapter, journal)
        self.assertLess(events.index(("narrow-auth",)), events.index(("install", "relay_launcher")))
        self.assertLess(events.index(("install", "edge_unit")), events.index(("daemon-reload",)))
        self.assertLess(events.index(("daemon-reload",)), events.index(("install", "edge_runtime")))
        self.assertLess(events.index(("install", "ready_marker")), events.index(("relay-signal",)))
        self.assertLess(events.index(("relay-signal",)), events.index(("edge-restart",)))
        self.assertEqual(sum(e == ("relay-signal",) for e in events), 1)
        self.assertEqual(sum(e == ("edge-restart",) for e in events), 1)
        self.assertEqual({e[1] for e in events if e[0] == "install"}, set(module.FILES) - {"auth_source"})
        self.assertTrue(result["protected_processes_preserved"])
        self.assertFalse(result["job_registry_enumerated"])
        self.assertFalse(result["activation_performed"])
        self.assertFalse(result["original_request_replayed"])
        self.assertFalse(result["legacy_fallback_permitted"])

    def test_missing_preservation_denies_before_any_transport_effect(self):
        adapter, journal, events, rows = self.fake_adapter()
        adapter.backup_index = None
        with self.assertRaises(ValueError):
            module.execute(adapter, journal)
        self.assertFalse(any(e[0] != "guard" for e in events))

    def test_unknown_file_write_preserves_intent_and_prevents_restarts(self):
        adapter, journal, events, rows = self.fake_adapter("edge_runtime")
        with self.assertRaises(TimeoutError):
            module.execute(adapter, journal)
        self.assertTrue(any(name == "transport_file_install_intent" and item["label"] == "edge_runtime"
                            for name, item in rows))
        self.assertNotIn(("relay-signal",), events)
        self.assertNotIn(("edge-restart",), events)
        self.assertFalse(any(name == "transport_preparation_verified" for name, item in rows))

    def test_unknown_reload_does_not_install_modules_or_signal(self):
        adapter, journal, events, rows = self.fake_adapter("daemon-reload")
        with self.assertRaises(TimeoutError):
            module.execute(adapter, journal)
        self.assertNotIn(("install", "edge_runtime"), events)
        self.assertNotIn(("relay-signal",), events)

    def test_unknown_relay_signal_has_no_repeat_or_edge_effect(self):
        adapter, journal, events, rows = self.fake_adapter("relay-signal")
        with self.assertRaises(TimeoutError):
            module.execute(adapter, journal)
        self.assertEqual(events.count(("relay-signal",)), 1)
        self.assertNotIn(("edge-restart",), events)
        self.assertFalse(any(name == "transport_relay_original_drain_verified" for name, item in rows))

    def test_unknown_edge_restart_is_not_repeated_or_reported_installed(self):
        adapter, journal, events, rows = self.fake_adapter("edge-restart")
        with self.assertRaises(TimeoutError):
            module.execute(adapter, journal)
        self.assertEqual(events.count(("edge-restart",)), 1)
        self.assertFalse(any(name == "transport_preparation_verified" for name, item in rows))

    def test_backend_child_or_nonisolated_edge_process_blocks_interruption(self):
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        adapter.expected_processes = copy.deepcopy(self.plan["processes_before"])
        backend = adapter.expected_processes["backend"]["pid"]
        edge = adapter.expected_processes["edge"]["pid"]
        for backend_members, edge_members, accepted in (
                (str(backend), str(edge), True),
                (str(backend) + "\n99999", str(edge), False),
                (str(backend), str(edge) + "\n99999", False)):
            def read(path, *args, **kwargs):
                if str(path).endswith(module.BACKEND + "/cgroup.procs"):
                    return backend_members
                self.assertTrue(str(path).endswith(module.EDGE_SERVICE + "/cgroup.procs"))
                return edge_members
            with mock.patch.object(Path, "read_text", autospec=True, side_effect=read):
                if accepted:
                    self.assertFalse(adapter.backend_quiet()["job_registry_enumerated"])
                else:
                    with self.assertRaises(ValueError):
                        adapter.backend_quiet()

    def test_relay_signal_uses_original_pidfd_and_only_sigterm(self):
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        old = self.plan["processes_before"]["relay"]
        adapter.expected_processes = {"relay": old}
        adapter.guard = lambda **kwargs: None
        adapter.http = lambda url: self.plan["relay_status_before"]
        adapter.wait_relay_replacement = lambda original, fd: {**original, "pid": 9999}
        with mock.patch.object(module.os, "pidfd_open", return_value=711) as opened, \
             mock.patch.object(module.os, "close") as closed, \
             mock.patch.object(module, "process_identity", return_value=old), \
             mock.patch.object(module.signal, "pidfd_send_signal") as sent:
            value = adapter.drain_relay_once()
        opened.assert_called_once_with(old["pid"], 0)
        sent.assert_called_once_with(711, signal.SIGTERM, None, 0)
        closed.assert_called_once_with(711)
        self.assertTrue(value["graceful_original_drain"])

    def test_pid_reuse_before_relay_signal_denies_without_signal(self):
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        old = self.plan["processes_before"]["relay"]
        adapter.expected_processes = {"relay": old}
        adapter.guard = lambda **kwargs: None
        adapter.http = lambda url: self.plan["relay_status_before"]
        with mock.patch.object(module.os, "pidfd_open", return_value=711), \
             mock.patch.object(module.os, "close"), \
             mock.patch.object(module, "process_identity", return_value={**old, "start_ticks": 999999}), \
             mock.patch.object(module.signal, "pidfd_send_signal") as sent:
            with self.assertRaises(ValueError):
                adapter.drain_relay_once()
            sent.assert_not_called()

    def test_edge_restart_cannot_target_backend_or_watchdog(self):
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        old = self.plan["processes_before"]["edge"]
        new = {**old, "pid": old["pid"] + 1, "start_ticks": old["start_ticks"] + 1}
        adapter.expected_processes = {"edge": old}
        adapter.expected_services = {module.EDGE_SERVICE: {"reviewed": True}}
        adapter.guard = lambda **kwargs: None
        adapter.backend_quiet = lambda: {"job_registry_enumerated": False}
        adapter.http = lambda url: {"status": "ok"}
        adapter.service_observation = lambda service: (new["pid"], {"reviewed": True})
        adapter.command = mock.Mock(return_value=b"")
        adapter.runtime = types.SimpleNamespace(verified={"deadline": time.monotonic() + 60})
        with mock.patch.object(module, "process_identity", return_value=new), \
             mock.patch.object(module, "protocol_environment", return_value="2"):
            result = adapter.restart_edge_once()
        adapter.command.assert_called_once_with(
            ["/usr/bin/systemctl", "restart", "--", module.EDGE_SERVICE], timeout=60)
        self.assertFalse(result["graceful_drain_claimed"])

    def test_auth_mode_narrowing_preserves_real_fixture_bytes_and_inode(self):
        path = self.root / "auth.js"
        raw = b"export const persistentOAuth = true;\n"
        path.write_bytes(raw)
        path.chmod(0o666)
        initial = path.stat()
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        before = {"sha256": module.sha(raw), "uid": 0, "gid": 0, "mode": 0o666, "size": len(raw)}
        adapter.expected_files = {"auth_source": dict(before)}
        adapter.plan = {"files_before": {"auth_source": dict(before)}, "oauth_before": {
            "auth_source_dev": initial.st_dev, "auth_source_ino": initial.st_ino}}
        adapter.guard = lambda **kw: None
        adapter.rc = types.SimpleNamespace(_fsync_directory=lambda p: None)
        real_fstat = os.fstat
        def metadata(fd):
            info = real_fstat(fd)
            return types.SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino,
                st_mode=info.st_mode, st_nlink=info.st_nlink, st_uid=0, st_gid=0, st_size=info.st_size)
        with mock.patch.object(module, "AUTH_SOURCE", path), \
             mock.patch.object(module, "AUTH_SOURCE_SHA", module.sha(raw)), \
             mock.patch.object(module.os, "fstat", side_effect=metadata), \
             mock.patch.object(module.os, "replace") as replaced, \
             mock.patch.object(module.os, "chown") as chowned:
            result = adapter.narrow_auth_source()
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(path.stat().st_ino, initial.st_ino)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertTrue(result["inode_unchanged"])
        replaced.assert_not_called()
        chowned.assert_not_called()

    def oauth_fixture(self):
        source = self.root / "auth.sqlite"
        database = sqlite3.connect(source)
        self.addCleanup(database.close)
        database.execute("PRAGMA journal_mode=WAL")
        database.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)")
        database.execute("INSERT INTO records(value) VALUES ('fixture persisted in WAL')")
        database.commit()
        for path in (source, Path(str(source) + "-wal"), Path(str(source) + "-shm")):
            path.chmod(0o600)
        adapter = object.__new__(module.FixedRelayEdgePreparation)
        adapter.oauth_identity = lambda: source.stat()
        adapter.rc = types.SimpleNamespace(_fsync_directory=lambda p: None)
        def write(path, raw):
            with path.open("xb") as stream:
                stream.write(raw)
            path.chmod(0o600)
            return {"name": path.name, "sha256": module.sha(raw)}
        adapter.runtime = types.SimpleNamespace(
            fresh=lambda: None, verified={"deadline": time.monotonic() + 60},
            _artifact=lambda name: self.root / name, _write=write)
        original_regular = module.regular
        def fixture_regular(path, uid, gid, mode, **kwargs):
            self.assertTrue(path.is_relative_to(self.root))
            return original_regular(path, os.getuid(), os.getgid(), mode, **kwargs)
        return source, adapter, fixture_regular

    def test_oauth_online_backup_includes_wal_and_verifies_standalone_restore(self):
        source, adapter, reader = self.oauth_fixture()
        before = source.stat().st_ino
        with mock.patch.object(module, "AUTH_DATABASE", source), \
             mock.patch.object(module, "regular", side_effect=reader):
            result = adapter.backup_oauth_database()
        self.assertTrue(result["committed_wal_included"])
        self.assertTrue(result["restore_copy_verified"])
        self.assertEqual(source.stat().st_ino, before)
        target = self.root / result["name"]
        with sqlite3.connect(target.as_uri() + "?mode=ro", uri=True) as check:
            self.assertEqual(check.execute("SELECT value FROM records").fetchone()[0],
                             "fixture persisted in WAL")
        self.assertEqual(target.read_bytes(), (self.root / result["restore_name"]).read_bytes())

    def test_oauth_backup_does_not_overwrite_an_original_artifact(self):
        source, adapter, reader = self.oauth_fixture()
        target = self.root / "transport-oauth.sqlite"
        target.write_bytes(b"original uncertain evidence")
        with mock.patch.object(module, "AUTH_DATABASE", source), \
             mock.patch.object(module, "regular", side_effect=reader):
            with self.assertRaises(ValueError):
                adapter.backup_oauth_database()
        self.assertEqual(target.read_bytes(), b"original uncertain evidence")

    def test_oauth_backup_requires_real_wal_and_shm_without_immutable_fallback(self):
        source, adapter, reader = self.oauth_fixture()
        def denied(path, uid, gid, mode, **kwargs):
            if str(path).endswith("-shm"):
                raise FileNotFoundError("fixture absent companion")
            return reader(path, uid, gid, mode, **kwargs)
        with mock.patch.object(module, "AUTH_DATABASE", source), \
             mock.patch.object(module, "regular", side_effect=denied):
            with self.assertRaises(FileNotFoundError):
                adapter.backup_oauth_database()
        self.assertFalse((self.root / "transport-oauth.sqlite").exists())

    def test_final_protected_process_drift_cannot_be_reported_prepared(self):
        adapter, journal, events, rows = self.fake_adapter()
        original = adapter.restart_edge_once
        def changed():
            value = original()
            adapter.expected_processes["backend"]["start_ticks"] += 1
            return value
        adapter.restart_edge_once = changed
        with self.assertRaises(ValueError):
            module.execute(adapter, journal)
        self.assertFalse(any(name == "transport_preparation_verified" for name, item in rows))


if __name__ == "__main__":
    unittest.main()
