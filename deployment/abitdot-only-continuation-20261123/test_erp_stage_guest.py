"""Isolated ERP-stage guest regressions: no Docker, systemd, ERP or network effects."""
from __future__ import annotations

import base64
import copy
from contextlib import ExitStack, nullcontext
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import types
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "linux/abit-ai/erp_eight_service_operator.py"
spec = importlib.util.spec_from_file_location("orch21_erp_stage_guest_tests", SOURCE)
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


WORKER_SUPERVISOR_SOURCE = "\"\"\"Supervise native Frappe workers in erp.abit.ai's exact running backend runtime.\nThis does not modify Frappe, queue contents, limits, permissions, or business records.\n\"\"\"\nimport json,subprocess,sys\nTARGET='erpnext-abit-backend-1'\nMODES={'default':'default','short-long':'short,long','webhook-a':'abit_webhooks','webhook-b':'abit_webhooks'}\naction,mode=sys.argv[1:]\nassert action in ('run','stop') and mode in MODES\nmarker='erp-abit-queue-'+mode\nmetadata=json.loads(subprocess.check_output(['docker','inspect',TARGET],text=True))[0]\nassert metadata['Config']['Labels'].get('com.docker.compose.project')=='erpnext-abit'\nassert any(m.get('Name')=='erpnext-abit_sites' and m['Destination']=='/home/frappe/frappe-bench/sites' for m in metadata['Mounts'])\nbase=['docker','exec','-i','--user','frappe','-e','ABIT_QUEUE_RECOVERY_SERVICE='+marker,'-w','/home/frappe/frappe-bench/sites',TARGET,'/home/frappe/frappe-bench/env/bin/python','-']\ncommon=\"import os,json,pathlib,sys,time,signal,fcntl\\nmarker=\"+repr(marker)+\"\\nmode=\"+repr(mode)+\"\\npidfile=pathlib.Path('/tmp/'+marker+'.pid')\\n\"\nif action=='run':\n code=common+\"\"\"\nlock=open('/tmp/'+marker+'.lock','a')\ntry: fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept BlockingIOError: raise SystemExit(75)\npidfile.write_text(json.dumps({'pid':os.getpid(),'mode':mode}))\npidfile.chmod(0o600)\ntry:\n from frappe.utils.background_jobs import start_worker\n from rq.worker import DequeueStrategy\n start_worker(queue=QUEUES,quiet=True,strategy=DequeueStrategy.ROUND_ROBIN)\nfinally:\n if pidfile.exists(): pidfile.unlink()\n\"\"\".replace('QUEUES',repr(MODES[mode]))\nelse:\n code=common+\"\"\"\nif not pidfile.exists(): raise SystemExit(0)\npid=int(json.loads(pidfile.read_text())['pid'])\nproc=pathlib.Path('/proc')/str(pid)\nif not proc.exists(): raise SystemExit(0)\nexpected=('ABIT_QUEUE_RECOVERY_SERVICE='+marker).encode()\nassert expected in (proc/'environ').read_bytes().split(b'\\\\0'),'Refusing to signal unrelated process'\nos.kill(pid,signal.SIGTERM)\n# RQ warm shutdown: allow the active job to finish; never force-kill business work.\nfor _ in range(1750):\n if not proc.exists(): raise SystemExit(0)\n time.sleep(1)\nraise SystemExit('Worker is still completing a job; no force kill performed')\n\"\"\"\nresult=subprocess.run(base,input=code,text=True)\nsys.exit(result.returncode)\n".encode()


def sha(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode()).hexdigest()



def metadata_rows(*, after=False):
    names = sorted(guest.STAGE_METADATA_EXPORTS)
    user = "fixture@example.test"
    sidebar = "My Workspaces-" + user
    rows = {}
    for table, count in guest.STAGE_METADATA_COUNTS.items():
        if table == "Workspace":
            rows[table] = [{"name": name, "title": name, "label": name, "module": "Fixture",
                            "app": "fixture", "public": 1, "hide_custom": 0,
                            "modified": "2026-01-01 00:00:00", "content": "[]"} for name in names]
        elif table == "Workspace Sidebar":
            rows[table] = [{"name": sidebar, "for_user": user, "app": "frappe",
                            "module": None, "standard": 0 if after else 1,
                            "modified": "2026-01-01 00:00:00"}]
        else:
            rows[table] = [{"name": table + "-" + str(i),
                            "parent": sidebar if table == "Workspace Sidebar Item" else names[0],
                            "parenttype": "Workspace Sidebar" if table == "Workspace Sidebar Item" else "Workspace",
                            "idx": i + 1, "value": "retained"} for i in range(count)]
            rows[table].sort(key=lambda row: row["name"])
    return rows


def metadata_raw(rows):
    return json.dumps(rows, sort_keys=True, separators=(",", ":"), default=str).encode()


def metadata_fixture(manifest):
    source_files = [{"path": "abit_ai_assistant/" + name,
                     "sha256": sha(name), "bytes": len(name.encode()), "mode": "100644"}
                    for name in guest.STAGE_NATIVE_FILES]
    source_files.extend({"path": "abit_ai_assistant/fixture/source_" + str(i).zfill(3) + ".txt",
                         "sha256": sha("source-" + str(i)), "bytes": len(("source-" + str(i)).encode()),
                         "mode": "100644"} for i in range(266))
    source_files.sort(key=lambda row: row["path"])
    exports = []
    for name, path in sorted(guest.STAGE_METADATA_EXPORTS.items()):
        raw = json.dumps({"doctype": "Workspace", "name": name}, sort_keys=True).encode()
        exports.append({"name": name, "path": path, "sha256": sha(raw), "bytes": len(raw),
                        "uid": 1000, "gid": 1000, "mode": 0o644, "preimage_sha256": None})
    return {"schema": guest.STAGE_METADATA_SCHEMA,
            "before_rows_sha256": sha(metadata_raw(metadata_rows())),
            "after_rows_sha256": sha(metadata_raw(metadata_rows(after=True))),
            "row_counts": dict(guest.STAGE_METADATA_COUNTS),
            "sidebar": {"name": "My Workspaces-fixture@example.test", "for_user": "fixture@example.test"},
            "exports": exports,
            "source_inventory": {"commit": manifest["source_commit"], "tree": manifest["source_tree"],
                                 "package_tree": "a" * 40, "count": 269, "files": source_files},
            "cache_policy": "forbid", "bytecode_environment": {"PYTHONDONTWRITEBYTECODE": "1"}}


def fixture():
    release = "ABIT-ORCH-21-stage-fixture"
    config = b'{"db_name":"retained-db","db_password":"test-only","pause_scheduler":1}\n'
    candidate = b'{"db_name":"retained-db","db_password":"test-only","pause_scheduler":1,"workers":{"agentic-governance":{"timeout":600}}}\n'
    plan = {
        "schema": guest.STAGE_SCHEMA, "command_id": "erp-stage-original-001",
        "site_id": guest.STAGE_SITE, "shared_sites": list(guest.STAGE_SHARED_SITES),
        "source_ci_sha256": "c" * 64,
        "backup": {"guest_path": "/root/orch21-site-cold-snapshot-20261205.tar.zst",
                   "sha256": "d" * 64, "created_at_unix": int(time.time()),
                   "max_age_seconds": 3600, "restore_probe_sha256": "e" * 64,
                   "offguest_copy_sha256": "f" * 64},
        "rollback": {"policy": "schema_compatible_images_only",
                     "compatibility_evidence_sha256": "a" * 64,
                     "compatible_sites": list(guest.STAGE_SHARED_SITES)},
        "native_source_sha256": {name: sha(name) for name in guest.STAGE_NATIVE_FILES},
        "site_config_preimages": {site: sha(config) for site in guest.STAGE_SHARED_SITES},
        "legacy_channel": {
            "service": guest.STAGE_CHANNEL, "unit_preimages": {}, "files": {},
            "rollback_archive_path": "/root/orch21-erp-stage-" + release + "-legacy-rollback.tar",
            "rollback_archive_sha256": "b" * 64,
        },
    }
    manifest = {"release_id": release, "source_commit": "1" * 40,
                "source_tree": "2" * 40, "erp_stage": plan, "containers": {}, "images": {}}
    plan["metadata_preservation"] = metadata_fixture(manifest)
    files = {}
    for role, path in guest.STAGE_TARGETS.items():
        original = config if role == "site_config" else ("old-" + role).encode()
        next_bytes = candidate if role == "site_config" else ("candidate-" + role).encode()
        source = "/root/orch21-erp-stage-" + release + "-" + role + ".candidate"
        files[str(path)] = original
        files[source] = next_bytes
        plan["legacy_channel"]["files"][role] = {
            "source_path": source, "target_path": str(path),
            "preimage_sha256": sha(original), "candidate_sha256": sha(next_bytes),
        }
    for site in guest.STAGE_SHARED_SITES:
        files[str(guest.STAGE_SITES / site / "site_config.json")] = config
    return manifest, files


class DockerFixture:
    def __init__(self, manifest, events):
        self.manifest = manifest
        self.events = events
        self.containers = {}
        self.images = {}
        for index, role in enumerate(guest.NAMES, 1):
            identity = f"{index:064x}"
            config = {"Image": "sha256:" + f"{index + 10:064x}", "Labels": {},
                      "Cmd": ["fixed", role], "Volumes": {}, "User": "frappe"}
            item = {"Id": identity, "Name": "/" + guest.NAMES[role],
                    "Image": config["Image"], "State": {"Running": True},
                    "Config": config, "HostConfig": {"Binds": None, "Mounts": []},
                    "Mounts": [], "NetworkSettings": {"Networks": {
                        guest.NETWORK: {"Aliases": [guest.NAMES[role]]}}}}
            self.containers[identity] = item
            manifest["containers"][role] = guest.container_identity(item)
        for index, role in enumerate(("backend_worker", "scheduler", "frontend"), 100):
            tag = "candidate:" + role
            label_role = role.replace("_", "-")
            config = {"Labels": {"org.abit.orch21.erp.source_commit": manifest["source_commit"],
                                 "org.abit.orch21.erp.source_tree": manifest["source_tree"],
                                 "org.abit.orch21.erp.role": label_role,
                                 "org.abit.orch21.erp.source_package_tree": manifest["erp_stage"]["metadata_preservation"]["source_inventory"]["package_tree"]}}
            image = {"Id": "sha256:" + f"{index:064x}", "Config": config,
                     "RootFS": {"Type": "layers", "Layers": [role]}}
            self.images[tag] = image
            manifest["images"][role] = {"tag": tag, "config_sha256": guest.digest(config),
                                       "rootfs_sha256": guest.digest(image["RootFS"]),
                                       "label_role": label_role}
        self.next_id = 1000

    def inspect_container(self, name):
        for identity, value in self.containers.items():
            if identity == name or value["Name"].lstrip("/") == name:
                return copy.deepcopy(value)
        error = RuntimeError("missing fixture container")
        error.status_code = 404
        raise error

    def inspect_image(self, name):
        return copy.deepcopy(self.images[name])

    def stop(self, identity, timeout=30):
        self.events.append(("stop", identity))
        self.containers[identity]["State"]["Running"] = False

    def rename(self, identity, name):
        self.events.append(("rename", identity, name))
        self.containers[identity]["Name"] = "/" + name

    def create_container_from_config(self, payload, name):
        self.next_id += 1
        identity = f"{self.next_id:064x}"
        self.events.append(("create", name, identity))
        config = copy.deepcopy(payload)
        host = config.pop("HostConfig")
        networks = config.pop("NetworkingConfig")["EndpointsConfig"]
        self.containers[identity] = {
            "Id": identity, "Name": "/" + name, "Image": config["Image"],
            "State": {"Running": False}, "Config": config, "HostConfig": host,
            "Mounts": [], "NetworkSettings": {"Networks": networks}}
        return {"Id": identity}

    def start(self, identity):
        self.events.append(("start", self.containers[identity]["Name"], identity))
        self.containers[identity]["State"]["Running"] = True


class StageFixture:
    def __init__(self):
        self.manifest, self.files = fixture()
        self.events, self.intents = [], {}
        self.api = DockerFixture(self.manifest, self.events)
        old = self.manifest["containers"]["backend"]["id"]
        for unit in guest.STAGE_UNITS:
            text = "[Service]\nUser=root\n"
            if unit == guest.STAGE_CHANNEL:
                text += ("ExecStartPre=/usr/bin/python3 /usr/local/libexec/"
                         "abit-erp-agentic-channel/host_guard.py\n")
                text += "ExecStop=/usr/bin/docker exec " + old + " stop\n"
            text += "ExecStart=/usr/bin/docker exec " + old + " fixed-worker\n"
            text += "NoNewPrivileges=true\nProtectSystem=strict\n"
            raw = text.encode()
            self.files[str(guest.STAGE_UNIT_DIR / unit)] = raw
            self.manifest["erp_stage"]["legacy_channel"]["unit_preimages"][unit] = sha(raw)
        self.units = {unit: "active" for unit in guest.STAGE_UNITS}
        self.units["abit-erp-agentic-channel-v2.service"] = "inactive"
        self.queue_busy = False
        self.fail_migration = False
        self.metadata_classified = False
        self.metadata_exports = {}
        self.metadata_calls = []
        self.metadata_corrupt_rows = False
        self.metadata_source_drift = False
        self.metadata_fail_export = None
        self.metadata_fail_cleanup = None
        self.metadata_unreviewed_orphan = False
        self.temp = tempfile.TemporaryDirectory()
        self.stage_path = Path(self.temp.name) / "stage.json"
        self.install_path = Path(self.temp.name) / "install.json"
        self.rollback_path = Path(self.temp.name) / "stage-rollback.json"
        self.stack = ExitStack()

    def __enter__(self):
        patches = {
            "_stage_private_sha": self.private_sha, "_stage_regular": self.regular,
            "_stage_target_write": self.write, "_stage_private_write": self.private_write,
            "_stage_paths": lambda manifest: (self.stage_path, self.install_path),
            "_stage_rollback_path": lambda manifest: self.rollback_path,
            "_stage_operation_lock": lambda manifest: nullcontext(),
            "_stage_run": self.run, "_stage_queues": self.queues,
            "_stage_metadata_call": self.metadata_call,
            "check_mtls_files": lambda manifest: [],
            "atomic_intent": self.atomic, "load_install_intent": self.load_intent,
            "optional_container": lambda api, name: next((copy.deepcopy(v) for v in api.containers.values() if v["Name"].lstrip("/") == name), None),
        }
        for name, value in patches.items():
            self.stack.enter_context(patch.object(guest, name, value))
        return self

    def __exit__(self, *args):
        self.stack.close()
        self.temp.cleanup()

    def private_sha(self, path):
        if str(path) in self.files:
            return sha(self.files[str(path)])
        plan = self.manifest["erp_stage"]
        if str(path) == plan["backup"]["guest_path"]:
            return plan["backup"]["sha256"]
        return plan["legacy_channel"]["rollback_archive_sha256"]

    def regular(self, path, **kwargs):
        key = str(path)
        if key in self.intents:
            data = guest.canonical(self.intents[key]) + b"\n"
        else:
            if key not in self.files:
                raise FileNotFoundError(key)
            data = self.files[key]
        uid = kwargs.get("uid", 1000)
        modes = kwargs.get("modes") or {0o600}
        mode = min(modes)
        return data, types.SimpleNamespace(st_uid=uid,
            st_gid=1001 if key == str(guest.STAGE_RQ_SUPERVISOR) else uid,
            st_mode=stat.S_IFREG | mode)

    def write(self, path, raw, *, expected_sha=None, absent=False, **kwargs):
        key = str(path)
        if absent:
            if key in self.files:
                raise RuntimeError("unexpected existing fixture file")
        elif sha(self.files[key]) != expected_sha:
            raise RuntimeError("fixture preimage drift")
        self.events.append(("write", key))
        self.files[key] = raw

    def private_write(self, path, raw):
        key = str(path)
        if key in self.files:
            raise FileExistsError(key)
        self.events.append(("private-write", key))
        self.files[key] = raw

    def atomic(self, path, value, *, first=False):
        key = str(path)
        if first and key in self.intents:
            raise FileExistsError(key)
        self.intents[key] = copy.deepcopy(value)
        self.events.append(("intent", key, value.get("phase")))

    def load_intent(self, path):
        key = str(self.install_path) if str(path).endswith("-install.intent.json") else str(path)
        value = copy.deepcopy(self.intents[key])
        return value, guest.digest(value)

    def queues(self, api, **kwargs):
        return {"idle": not self.queue_busy, "queue_lengths": {},
                "worker_states": {"worker": "idle"}, "inflight_count": 0,
                "queued_jobs": 1 if self.queue_busy else 0}


    def metadata_call(self, backend_id, manifest, mode, **kwargs):
        plan = manifest["erp_stage"]["metadata_preservation"]
        self.metadata_calls.append((mode, kwargs.get("index"), len(self.events)))
        if mode in {"export", "classify", "cleanup", "cleanup-directories"}:
            self.events.append(("metadata", mode, kwargs.get("index")))
        def inventory():
            return {"source_inventory_sha256": "0" * 64 if self.metadata_source_drift else guest.digest(plan["source_inventory"]),
                    "source_file_count": 269, "observed_file_count": 269 + len(self.metadata_exports),
                    "temporary_export_count": len(self.metadata_exports),
                    "compiled_cache_count": 0, "cache_policy": "forbid"}
        def observed_rows():
            rows = metadata_rows(after=self.metadata_classified)
            if self.metadata_corrupt_rows:
                rows["Workspace"][0]["content"] = "unexpected change"
            raw = metadata_raw(rows)
            return {"rows_sha256": sha(raw), "protected_row_count": 79,
                    "row_counts": dict(guest.STAGE_METADATA_COUNTS),
                    "orphan_scope_verified": not self.metadata_unreviewed_orphan,
                    "orphan_set_sha256": sha("fixture-orphan-set-" + mode),
                    "prospective_deletion_count": 0 if mode in {"verify", "classify"} else (5 if self.metadata_classified else 6),
                    "cleanup_source_sha256": {"model/sync.py": sha("reviewed-sync")},
                    "snapshot_b64": base64.b64encode(raw).decode()}
        if mode == "source":
            return inventory()
        if mode in {"before", "verify", "rollback-before", "rollback-after",
                    "rollback-current-before", "rollback-current-after"}:
            return observed_rows()
        if mode == "after":
            return {**observed_rows(), "inventory": inventory()}
        if mode == "export":
            index = kwargs["index"]
            if index == self.metadata_fail_export:
                raise RuntimeError("unknown metadata export outcome")
            item = plan["exports"][index]
            raw = json.dumps({"doctype": "Workspace", "name": item["name"]}, sort_keys=True).encode()
            self.metadata_exports[index] = raw
            directories = [{"path": str(Path(item["path"]).parent), "uid": 1000, "gid": 1000, "mode": 0o755}]
            if index == 0:
                directories.insert(0, {"path": "workspace", "uid": 1000, "gid": 1000, "mode": 0o755})
            return {"file": {key: item[key] for key in ("path", "bytes", "sha256", "uid", "gid", "mode")},
                    "file_b64": base64.b64encode(raw).decode(), "native_import_skipped": True,
                    "native_file_map_verified": True, "created_directories": directories}
        if mode == "classify":
            self.metadata_classified = True
            return observed_rows()
        if mode == "cleanup":
            index = kwargs["index"]
            if index == self.metadata_fail_cleanup:
                raise RuntimeError("unknown metadata cleanup outcome")
            pin = plan["exports"][index]
            if sha(self.metadata_exports[index]) != pin["sha256"]:
                raise RuntimeError("metadata export bytes changed")
            del self.metadata_exports[index]
            return {"removed": True, "verified_sha256": pin["sha256"]}
        if mode == "cleanup-directories":
            return {"removed_directory_count": len(kwargs["directories"])}
        if mode == "observe":
            return {"observed_exports": [{"path": plan["exports"][i]["path"],
                                          "matches_pin": sha(raw) == plan["exports"][i]["sha256"]}
                                         for i, raw in sorted(self.metadata_exports.items())]}
        raise AssertionError("Unexpected finite metadata mode")

    def run(self, argv, **kwargs):
        self.events.append(("command", tuple(argv)))
        result = {"returncode": 0, "stdout": b"", "stderr": b""}
        if argv[0] == "/usr/bin/systemctl":
            op = argv[1]
            if op == "is-active":
                state = self.units[argv[2]]
                return {**result, "returncode": 0 if state == "active" else 3,
                        "stdout": state.encode()}
            if op == "show":
                unit = argv[-1]
                return {**result, "stdout": (
                    "FragmentPath=" + str(guest.STAGE_UNIT_DIR / unit) + "\nDropInPaths=\n").encode()}
            if op in ("start", "stop"):
                self.units[argv[2]] = "active" if op == "start" else "inactive"
            return result
        if len(argv) > 2 and argv[-2:] == ["migrate", "--skip-search-index"]:
            if self.fail_migration:
                raise RuntimeError("unknown migration outcome")
            return {**result, "stdout": b"migration complete"}
        if argv[-1] == "build-search-index":
            return {**result, "stdout": b"index complete"}
        if argv[-1] == guest._STAGE_HTTP_QUEUE_PROBE:
            http = {"site_id": guest.STAGE_SITE, "queue_name": "agentic-governance",
                    "queue_timeout_seconds": 600, "observed_at_unix": int(time.time()),
                    "ready": True, "authenticated_request": True,
                    "response_sha256": "e" * 64}
            return {**result, "stdout": json.dumps(http).encode()}
        if argv[-1] == guest._STAGE_NATIVE_PROBE:
            worker = self.api.inspect_container(guest.NAMES["agentic_governance_worker"])
            count = 1 if worker["State"]["Running"] else 0
            native = {
                "site_id": guest.STAGE_SITE,
                "source_sha256": self.manifest["erp_stage"]["native_source_sha256"],
                "app_installed": True, "metadata_ready": True,
                "queue_name": "frappe-bench:agentic-governance",
                "expected_queue_name": "frappe-bench:agentic-governance",
                "queue_timeout_seconds": 600, "effective_timeout_seconds": 600,
                "worker_count": count, "workers": [] if not count else [{"name": "new-worker"}],
                "observed_at_unix": int(time.time()),
            }
            return {**result, "stdout": json.dumps(native).encode()}
        raise AssertionError("Unreviewed fixture argv: " + repr(argv))


class ERPStageGuestTests(unittest.TestCase):
    def test_pure_plan_rejects_scope_paths_and_rollback_substitutions(self):
        manifest, _ = fixture()
        # Complete fixture fills exact source-bound unit hashes.
        manifest["erp_stage"]["legacy_channel"]["unit_preimages"] = {
            unit: sha(unit) for unit in guest.STAGE_UNITS}
        self.assertEqual(guest.validate_erp_stage_plan(manifest), manifest["erp_stage"])
        mutations = [
            lambda p: p.update(site_id="other.example"),
            lambda p: p.update(shared_sites=["erp.abit.ai"]),
            lambda p: p["rollback"].update(compatible_sites=["erp.abit.ai"]),
            lambda p: p["rollback"].update(policy="restore-database-automatically"),
            lambda p: p["backup"].update(guest_path="/tmp/untrusted.tar.zst"),
            lambda p: p["backup"].update(max_age_seconds=True),
            lambda p: p["legacy_channel"]["files"]["client"].update(target_path="/etc/passwd"),
            lambda p: p["legacy_channel"]["files"]["client"].update(source_path="/root/arbitrary.py"),
            lambda p: p["legacy_channel"]["files"]["client"].update(preimage_sha256=None),
            lambda p: p["native_source_sha256"].pop("hooks.py"),
            lambda p: p["legacy_channel"]["unit_preimages"].pop(guest.STAGE_RQ_UNITS[0]),
            lambda p: p.update(extra_command=["sh", "-c", "unreviewed"]),
        ]
        for mutate in mutations:
            changed = copy.deepcopy(manifest)
            mutate(changed["erp_stage"])
            with self.subTest(mutate=mutate), self.assertRaises(RuntimeError):
                guest.validate_erp_stage_plan(changed)

    def test_busy_queue_preflight_is_read_only_and_requires_drain(self):
        with StageFixture() as f:
            f.queue_busy = True
            result = guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            detail = result["journal"]["erp_stage"]
            self.assertTrue(detail["ready"])
            self.assertTrue(detail["drain_required"])
            self.assertFalse(detail["mutation_performed"])
            self.assertFalse(f.intents)
            self.assertFalse(any(e[0] in ("stop", "start", "write", "create") for e in f.events))

    def test_stale_backup_blocks_before_guest_changes(self):
        with StageFixture() as f:
            f.manifest["erp_stage"]["backup"]["created_at_unix"] -= 4000
            with self.assertRaisesRegex(RuntimeError, "stale"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.events)

    def test_changed_backup_bytes_block_before_guest_changes(self):
        with StageFixture() as f, patch.object(guest, "_stage_private_sha", return_value="0" * 64):
            with self.assertRaisesRegex(RuntimeError, "backup"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)

    def test_existing_scheduler_pause_is_preserved(self):
        with StageFixture() as f:
            value = guest._stage_config_inputs(f.manifest["erp_stage"])
            self.assertEqual(json.loads(value[guest.STAGE_SITE][0])["pause_scheduler"], 1)

    def test_config_candidate_cannot_change_database_credentials(self):
        with StageFixture() as f:
            plan = f.manifest["erp_stage"]
            entry = plan["legacy_channel"]["files"]["site_config"]
            value = json.loads(f.files[entry["source_path"]])
            value["db_password"] = "changed"
            data = guest.canonical(value)
            f.files[entry["source_path"]] = data
            entry["candidate_sha256"] = sha(data)
            with self.assertRaisesRegex(RuntimeError, "unrelated settings"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)

    def test_stage_orders_migration_before_workers_and_preserves_infrastructure(self):
        with StageFixture() as f:
            original = copy.deepcopy(f.manifest["containers"])
            result = guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            detail = result["journal"]["erp_stage"]
            self.assertEqual(detail["status"], "completed")
            self.assertTrue(detail["migration_verified"])
            self.assertTrue(detail["legacy_channel_verified"])
            self.assertFalse(detail["v2_activation_performed"])
            self.assertFalse(detail["database_rollback_performed"])
            migrate = next(i for i, e in enumerate(f.events) if e[0] == "command" and e[1][-2:] == ("migrate", "--skip-search-index"))
            worker = next(i for i, e in enumerate(f.events) if e[0] == "start" and e[1] == "/" + guest.NAMES["agentic_governance_worker"])
            frontend = next(i for i, e in enumerate(f.events) if e[0] == "start" and e[1] == "/" + guest.NAMES["frontend"])
            index = next(i for i, e in enumerate(f.events) if e[0] == "command" and e[1][-1] == "build-search-index")
            http = next(i for i, e in enumerate(f.events) if e[0] == "command" and e[1][-1] == guest._STAGE_HTTP_QUEUE_PROBE)
            self.assertLess(migrate, index)
            self.assertLess(index, worker)
            self.assertLess(http, frontend)
            self.assertLess(worker, frontend)
            for role in set(guest.NAMES) - set(guest.APP_ROLES):
                self.assertEqual(result["container_roles"][role], original[role])
            self.assertEqual(f.intents[str(f.install_path)]["phase"], "confirmed")
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "confirmed")
            self.assertEqual(result["journal"]["erp_stage"]["governance_queue_readback"]["worker_count"], 1)

    def test_unknown_migration_holds_without_replay_or_worker_start(self):
        with StageFixture() as f:
            f.fail_migration = True
            with self.assertRaisesRegex(RuntimeError, "unknown migration"):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "before:native-migration")
            self.assertFalse(any(e[0] == "start" and e[1] in (
                "/" + guest.NAMES["agentic_governance_worker"], "/" + guest.NAMES["scheduler"])
                for e in f.events))
            calls = len([e for e in f.events if e[0] == "command" and e[1][-2:] == ("migrate", "--skip-search-index")])
            with self.assertRaises(Exception):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(calls, len([e for e in f.events if e[0] == "command" and e[1][-2:] == ("migrate", "--skip-search-index")]))

    def test_reconciliation_of_unknown_migration_is_read_only(self):
        with StageFixture() as f:
            f.fail_migration = True
            with self.assertRaises(RuntimeError):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            start = len(f.events)
            result = guest.stage_reconcile(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(result["journal"]["erp_stage"]["status"], "held")
            self.assertFalse(result["journal"]["erp_stage"]["mutation_performed"])
            self.assertEqual(len(f.events), start)

    def test_installed_channel_drift_prevents_completion_readback(self):
        with StageFixture() as f:
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            f.files[str(guest.STAGE_TARGETS["client"])] += b"changed"
            with self.assertRaisesRegex(RuntimeError, "channel bytes drifted"):
                guest.stage_readback(f.api, f.manifest, "a" * 64, "b" * 64)

    def test_native_probe_rejects_wrong_source_and_missing_queue(self):
        with StageFixture() as f:
            old_run = f.run
            def wrong(argv, **kwargs):
                value = old_run(argv, **kwargs)
                if argv[-1] == guest._STAGE_NATIVE_PROBE:
                    native = json.loads(value["stdout"])
                    native["source_sha256"]["hooks.py"] = "0" * 64
                    value["stdout"] = json.dumps(native).encode()
                return value
            with patch.object(guest, "_stage_run", wrong):
                with self.assertRaisesRegex(RuntimeError, "native dependency"):
                    guest._stage_native_readback(f.manifest["containers"]["backend"]["id"],
                                                 f.manifest, require_worker=True)

    def test_worker_warmup_repeats_reads_only(self):
        with patch.object(guest, "_stage_native_readback",
                          side_effect=[guest._StageWorkerPending("warming"),
                                       {"worker_count": 1}]) as read, \
             patch("time.sleep") as sleep:
            self.assertEqual(guest._stage_wait_worker("backend", {}), {"worker_count": 1})
            self.assertEqual(read.call_count, 2)
            sleep.assert_called_once_with(1)

    def test_worker_warmup_does_not_retry_non_readiness_failure(self):
        with patch.object(guest, "_stage_native_readback",
                          side_effect=RuntimeError("source changed")) as read, \
             patch("time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                guest._stage_wait_worker("backend", {})
            self.assertEqual(read.call_count, 1)
            sleep.assert_not_called()

    def test_original_unit_render_retains_policy_and_rejects_unrelated_backend(self):
        old, new = "a" * 64, "b" * 64
        raw = ("[Service]\nExecStart=/usr/bin/docker exec " + old +
               " fixed\nNoNewPrivileges=true\nProtectSystem=strict\n").encode()
        rendered = guest._stage_render_unit(guest.STAGE_RQ_UNITS[0], raw, old, new)
        self.assertIn(b"NoNewPrivileges=true", rendered)
        self.assertIn(new.encode(), rendered)
        self.assertNotIn(old.encode(), rendered)
        with self.assertRaisesRegex(RuntimeError, "not bound"):
            guest._stage_render_unit(guest.STAGE_RQ_UNITS[0],
                                      b"[Service]\nExecStart=/usr/bin/docker exec unrelated worker\n",
                                      old, new)

    def test_bounded_command_output_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "output limit"):
            guest._stage_run(["python3", "-c", "print('x'*300000)"], timeout=10)

    def test_duplicate_stage_intent_never_reopens_original(self):
        with StageFixture() as f:
            f.intents[str(f.stage_path)] = {"phase": "before:native-migration"}
            with self.assertRaises(FileExistsError):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "before:native-migration")
            self.assertFalse(any(e[0] in ("stop", "start", "write", "create") for e in f.events))


    def test_cli_queue_probe_cannot_substitute_for_actual_http_evidence(self):
        with StageFixture() as f:
            with self.assertRaisesRegex(RuntimeError, "actual serving HTTP"):
                guest._stage_governance_receipt(
                    {"queue_timeout_seconds": 600}, f.manifest, {})
            old_run = f.run
            def wrong_http(argv, **kwargs):
                result = old_run(argv, **kwargs)
                if argv[-1] == guest._STAGE_HTTP_QUEUE_PROBE:
                    value = json.loads(result["stdout"])
                    value["authenticated_request"] = False
                    result["stdout"] = json.dumps(value).encode()
                return result
            with patch.object(guest, "_stage_run", wrong_http):
                with self.assertRaisesRegex(RuntimeError, "authenticated HTTP"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            frontend = f.api.inspect_container(guest.NAMES["frontend"])
            self.assertFalse(frontend["State"]["Running"])
            self.assertNotEqual(f.intents[str(f.stage_path)]["phase"], "confirmed")

    def test_after_migrate_jobs_hold_without_starting_workers_or_deleting_jobs(self):
        with StageFixture() as f:
            old_run = f.run
            def index_enqueued(argv, **kwargs):
                result = old_run(argv, **kwargs)
                if argv[-1] == "build-search-index":
                    f.queue_busy = True
                return result
            with patch.object(guest, "_stage_run", index_enqueued):
                with self.assertRaisesRegex(RuntimeError, "enqueued work"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertTrue(f.queue_busy)
            self.assertFalse(f.api.inspect_container(
                guest.NAMES["agentic_governance_worker"])["State"]["Running"])
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "after:metadata-cleanup-directories")

    def test_unknown_index_execution_blocks_rollback_without_effects(self):
        with StageFixture() as f:
            old_run = f.run
            def fail_index(argv, **kwargs):
                if argv[-1] == "build-search-index":
                    raise RuntimeError("index outcome unknown")
                return old_run(argv, **kwargs)
            with patch.object(guest, "_stage_run", fail_index):
                with self.assertRaisesRegex(RuntimeError, "index outcome unknown"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            intent, pinned = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(intent["phase"], "before:search-index")
            before = len(f.events)
            with self.assertRaisesRegex(RuntimeError, "uncertain"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                     rollback_command_id="rollback-original-001",
                                     stage_intent_sha256=pinned)
            self.assertEqual(len(f.events), before)
            self.assertNotIn(str(f.rollback_path), f.intents)

    def test_stage_rollback_restores_all_preimages_before_restart_and_is_read_only_afterward(self):
        with StageFixture() as f:
            original_files = {key: value for key, value in f.files.items()
                              if not key.startswith("/root/")}
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            original_start = f.api.start
            def guarded_start(identity):
                if identity in {pin["id"] for pin in f.manifest["containers"].values()}:
                    self.assertEqual({key: f.files[key] for key in original_files},
                                     original_files)
                if identity == f.manifest["containers"]["frontend"]["id"]:
                    self.assertTrue(all(f.units[u] == "active" for u in guest.STAGE_UNITS))
                return original_start(identity)
            with patch.object(f.api, "start", guarded_start):
                result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                            rollback_command_id="rollback-original-001",
                            stage_intent_sha256=stage_sha)
            detail = result["journal"]["erp_stage"]
            self.assertEqual(detail["status"], "rolled_back")
            self.assertEqual(result["container_roles"], f.manifest["containers"])
            self.assertEqual(detail["original_stage_intent_sha256"], stage_sha)
            self.assertTrue(detail["legacy_preimages_verified"])
            self.assertFalse(detail["database_rollback_performed"])
            self.assertFalse(detail["v2_activation_performed"])
            for mode in ("readback", "reconcile"):
                before = len(f.events)
                observed = (guest.stage_rollback_readback if mode == "readback"
                            else guest.stage_reconcile)(
                                f.api, f.manifest, "a" * 64, "b" * 64)
                self.assertEqual(observed["journal"]["erp_stage"]["status"], "rolled_back")
                self.assertFalse(observed["journal"]["erp_stage"]["mutation_performed"])
                self.assertFalse(any(e[0] in ("write", "stop", "start", "rename", "intent")
                                     for e in f.events[before:]))
            with self.assertRaisesRegex(RuntimeError, "already exists"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                            rollback_command_id="rollback-original-002",
                            stage_intent_sha256=stage_sha)

    def test_raw_install_and_rollback_cannot_bypass_stage_contract(self):
        with StageFixture() as f:
            with self.assertRaisesRegex(RuntimeError, "purpose-signed stage"):
                guest.install(f.api, f.manifest, "a" * 64, "b" * 64)
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            before = len(f.events)
            with self.assertRaisesRegex(RuntimeError, "stage-aware rollback"):
                guest.rollback(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(len(f.events), before)

    def test_rollback_requires_exact_stage_digest_and_pinned_preimage_bytes(self):
        with StageFixture() as f:
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            before = len(f.events)
            with self.assertRaisesRegex(RuntimeError, "intent changed"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                            rollback_command_id="rollback-original-001",
                            stage_intent_sha256="0" * 64)
            self.assertEqual(len(f.events), before)
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            saved = "/root/orch21-erp-stage-" + f.manifest["release_id"] + "-client.preimage"
            f.files[saved] += b"drift"
            with self.assertRaisesRegex(RuntimeError, "original file bytes"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                            rollback_command_id="rollback-original-001",
                            stage_intent_sha256=stage_sha)
            self.assertNotIn(str(f.rollback_path), f.intents)

    def test_rollback_unit_start_failure_keeps_frontend_stopped_and_reconcile_read_only(self):
        with StageFixture() as f:
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            old_run = f.run
            def fail_unit(argv, **kwargs):
                if argv == ["/usr/bin/systemctl", "start", guest.STAGE_RQ_UNITS[-1]]:
                    raise RuntimeError("original unit start unknown")
                return old_run(argv, **kwargs)
            with patch.object(guest, "_stage_run", fail_unit):
                with self.assertRaisesRegex(RuntimeError, "unit start unknown"):
                    guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                rollback_command_id="rollback-original-001",
                                stage_intent_sha256=stage_sha)
            self.assertFalse(f.api.inspect_container(guest.NAMES["frontend"])["State"]["Running"])
            before = len(f.events)
            observed = guest.stage_reconcile(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(observed["journal"]["erp_stage"]["status"], "held")
            self.assertIn("rollback_intent_phase", observed["journal"]["erp_stage"])
            self.assertEqual(len(f.events), before)

    def test_operation_lock_excludes_different_release_ids(self):
        real_open, real_fstat = os.open, os.fstat
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "global.lock"
            seen = []
            def open_lock(name, flags, mode):
                seen.append(str(name))
                return real_open(path, flags, mode)
            def root_info(fd):
                info = real_fstat(fd)
                return types.SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink,
                                             st_uid=0)
            with patch.object(guest.os, "open", open_lock), \
                 patch.object(guest.os, "fstat", root_info), \
                 patch.object(guest.os, "geteuid", return_value=0):
                with guest._stage_operation_lock({"release_id": "release-first"}):
                    with self.assertRaisesRegex(RuntimeError, "still running"):
                        with guest._stage_operation_lock({"release_id": "release-second"}):
                            self.fail("second release acquired active ERP lock")
                with guest._stage_operation_lock({"release_id": "release-third"}):
                    pass
            self.assertEqual(set(seen), {"/root/orch21-erp-stage.operation.lock"})



    def test_busy_to_idle_drain_keeps_original_workers_until_exact_idle_proof(self):
        with StageFixture() as f:
            f.queue_busy = True
            drains = []
            def observing(api, **kwargs):
                current = f.intents.get(str(f.stage_path), {})
                if current.get("phase") == "drain_wait":
                    self.assertTrue(f.api.inspect_container(
                        f.manifest["containers"]["backend"]["id"])["State"]["Running"])
                    self.assertTrue(f.api.inspect_container(
                        f.manifest["containers"]["agentic_governance_worker"]["id"])["State"]["Running"])
                    self.assertFalse(f.api.inspect_container(
                        f.manifest["containers"]["frontend"]["id"])["State"]["Running"])
                    self.assertFalse(f.api.inspect_container(
                        f.manifest["containers"]["scheduler"]["id"])["State"]["Running"])
                    self.assertTrue(all(f.units[u] == "active" for u in guest.STAGE_RQ_UNITS))
                    drains.append(True)
                    if len(drains) == 3:
                        f.queue_busy = False
                    f.events.append(("drain-observation", not f.queue_busy))
                return f.queues(api, **kwargs)
            with patch.object(guest, "_stage_queues", observing), patch("time.sleep") as sleep:
                result = guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(len(drains), 3)
            self.assertEqual(sleep.call_count, 2)
            idle = next(i for i, e in enumerate(f.events)
                        if e == ("drain-observation", True))
            for role in ("backend", "agentic_governance_worker"):
                stopped = next(i for i, e in enumerate(f.events)
                               if e == ("stop", f.manifest["containers"][role]["id"]))
                self.assertLess(idle, stopped)
            self.assertEqual(result["journal"]["erp_stage"]["drain_readback"]["status"], "idle")

    def test_drain_timeout_never_stops_workers_or_replaces_containers_and_reconcile_is_read_only(self):
        with StageFixture() as f:
            f.queue_busy = True
            with patch("time.monotonic", side_effect=[0, 301]):
                with self.assertRaisesRegex(guest._StageDrainTimeout, "drain timed out"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "drain_timeout")
            self.assertEqual(f.intents[str(f.install_path)]["phase"], "after:stop:scheduler")
            self.assertEqual(f.intents[str(f.stage_path)]["new_ids"], {})
            self.assertFalse(any(e[0] in ("create", "rename") for e in f.events))
            for role in ("backend", "agentic_governance_worker"):
                self.assertNotIn(("stop", f.manifest["containers"][role]["id"]), f.events)
                self.assertTrue(f.api.inspect_container(
                    f.manifest["containers"][role]["id"])["State"]["Running"])
            self.assertTrue(all(f.units[u] == "active" for u in guest.STAGE_RQ_UNITS))
            before = len(f.events)
            observed = guest.stage_reconcile(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(observed["journal"]["erp_stage"]["status"], "held")
            self.assertEqual(observed["journal"]["erp_stage"]["drain_readback"]["status"], "timed_out")
            self.assertEqual(len(f.events), before)

    def test_signed_drain_cancellation_preserves_busy_workers_and_original_backend(self):
        with StageFixture() as f:
            original_files = copy.deepcopy(f.files)
            f.queue_busy = True
            with patch("time.monotonic", side_effect=[0, 301]):
                with self.assertRaises(guest._StageDrainTimeout):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            before = len(f.events)
            result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                        rollback_command_id="cancel-drain-original-001",
                        stage_intent_sha256=stage_sha)
            detail = result["journal"]["erp_stage"]
            self.assertTrue(detail["drain_cancelled"])
            self.assertEqual(detail["status"], "rolled_back")
            self.assertEqual(result["container_roles"], f.manifest["containers"])
            self.assertTrue(f.queue_busy)
            changed = f.events[before:]
            for role in ("backend", "agentic_governance_worker"):
                identity = f.manifest["containers"][role]["id"]
                self.assertFalse(any(e[0] == "stop" and e[1] == identity
                                     or e[0] == "start" and e[2] == identity for e in changed))
            self.assertFalse(any(e[0] in ("create", "rename") for e in changed))
            self.assertFalse(any(e[0] == "command" and len(e[1]) > 2
                                 and e[1][1] in ("start", "stop")
                                 and e[1][2] in guest.STAGE_RQ_UNITS for e in changed))
            for site in guest.STAGE_SHARED_SITES:
                key = str(guest.STAGE_SITES / site / "site_config.json")
                self.assertEqual(f.files[key], original_files[key])

    def test_drain_cancellation_rejects_cutover_or_identity_drift_before_effects(self):
        for mutation in ("new_id", "original_identity"):
            with self.subTest(mutation=mutation), StageFixture() as f:
                f.queue_busy = True
                with patch("time.monotonic", side_effect=[0, 301]):
                    with self.assertRaises(guest._StageDrainTimeout):
                        guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
                if mutation == "new_id":
                    f.intents[str(f.stage_path)]["new_ids"]["backend"] = "f" * 64
                else:
                    identity = f.manifest["containers"]["backend"]["id"]
                    f.api.containers[identity]["Image"] = "sha256:" + "f" * 64
                _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
                before = len(f.events)
                with self.assertRaisesRegex(RuntimeError, "pre-cutover|eight exact original"):
                    guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                rollback_command_id="cancel-drain-original-001",
                                stage_intent_sha256=stage_sha)
                self.assertEqual(len(f.events), before)
                self.assertNotIn(str(f.rollback_path), f.intents)

    def test_interrupted_read_only_drain_can_be_cancelled_without_replaying_stage(self):
        with StageFixture() as f:
            f.queue_busy = True
            def failed_read(api, **kwargs):
                if f.intents.get(str(f.stage_path), {}).get("phase") == "drain_wait":
                    raise RuntimeError("drain observation unavailable")
                return f.queues(api, **kwargs)
            with patch.object(guest, "_stage_queues", failed_read):
                with self.assertRaisesRegex(RuntimeError, "observation unavailable"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "drain_wait")
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                        rollback_command_id="cancel-drain-original-001",
                        stage_intent_sha256=stage_sha)
            self.assertTrue(result["journal"]["erp_stage"]["drain_cancelled"])
            self.assertFalse(any(e[0] in ("create", "rename") for e in f.events))



    def configure_observed_supervisor(self, f):
        f.files[str(guest.STAGE_RQ_SUPERVISOR)] = WORKER_SUPERVISOR_SOURCE
        for unit in guest.STAGE_RQ_UNITS:
            mode = unit.removeprefix("erp-abit-queue-").removesuffix(".service")
            raw = ("[Service]\nUser=codex\n"
                   "WorkingDirectory=/home/codex/erp-abit-worker-recovery\n"
                   "ExecStart=/usr/bin/python3 " + str(guest.STAGE_RQ_SUPERVISOR) +
                   " run " + mode + "\nExecStop=/usr/bin/python3 " +
                   str(guest.STAGE_RQ_SUPERVISOR) + " stop " + mode +
                   "\nTimeoutStopSec=1800\nKillMode=process\n").encode()
            f.files[str(guest.STAGE_UNIT_DIR / unit)] = raw
            f.manifest["erp_stage"]["legacy_channel"]["unit_preimages"][unit] = sha(raw)

    def test_observed_name_bound_worker_units_are_preserved_and_supervisor_pinned(self):
        with StageFixture() as f:
            self.configure_observed_supervisor(f)
            originals = {unit: f.files[str(guest.STAGE_UNIT_DIR / unit)]
                         for unit in guest.STAGE_RQ_UNITS}
            result = guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            evidence = result["journal"]["erp_stage"]["legacy_channel_readback"]["worker_supervisor"]
            self.assertEqual(evidence["sha256"], guest.STAGE_RQ_SUPERVISOR_SHA256)
            self.assertEqual(evidence["path"], str(guest.STAGE_RQ_SUPERVISOR))
            for unit, raw in originals.items():
                path = str(guest.STAGE_UNIT_DIR / unit)
                self.assertEqual(f.files[path], raw)
                self.assertNotIn(("write", path), f.events)
            f.files[str(guest.STAGE_RQ_SUPERVISOR)] += b"drift"
            with self.assertRaisesRegex(RuntimeError, "supervisor changed"):
                guest.stage_readback(f.api, f.manifest, "a" * 64, "b" * 64)

    def test_unreviewed_worker_supervisor_is_rejected_before_stage_effects(self):
        with StageFixture() as f:
            self.configure_observed_supervisor(f)
            f.files[str(guest.STAGE_RQ_SUPERVISOR)] += b"drift"
            with self.assertRaisesRegex(RuntimeError, "supervisor changed"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)
            self.assertFalse(any(e[0] in ("write", "stop", "start", "create") for e in f.events))

    def test_unsupported_worker_commands_fail_preflight_before_migration(self):
        with StageFixture() as f:
            unit = guest.STAGE_RQ_UNITS[0]
            raw = b"[Service]\nExecStart=/usr/bin/python3 /tmp/unreviewed_worker.py\n"
            f.files[str(guest.STAGE_UNIT_DIR / unit)] = raw
            f.manifest["erp_stage"]["legacy_channel"]["unit_preimages"][unit] = sha(raw)
            with self.assertRaisesRegex(RuntimeError, "not bound"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)



    def test_native_frappe_probe_runs_from_sites_for_bench_log_paths(self):
        with StageFixture() as f:
            guest._stage_native_readback(f.manifest["containers"]["backend"]["id"],
                                         f.manifest, require_worker=True)
            argv = next(e[1] for e in f.events if e[0] == "command"
                        and e[1][-1] == guest._STAGE_NATIVE_PROBE)
            self.assertEqual(argv[argv.index("--workdir") + 1],
                             "/home/frappe/frappe-bench/sites")
            self.assertEqual(argv[argv.index("--workdir") + 3],
                             "/home/frappe/frappe-bench/env/bin/python")




class StageQueueObserverTests(unittest.TestCase):
    """Exercise the real observer against the installed RQ Redis key contract."""

    queue = "rq:queue:home-frappe-frappe-bench:default"
    worker = "rq:worker:fixture"
    marker = queue + ":intermediate:first_seen:erp.example.test||scheduled_job||fixture"

    def responses(self, *, queues=(), wip=(), started=(), workers=None):
        if workers is None:
            workers = {self.worker: ("idle", "")}
        values = {
            ("--scan", "--pattern", "rq:queue:*"): "\n".join(queues),
            ("--scan", "--pattern", "rq:wip:*"): "\n".join(wip),
            ("--scan", "--pattern", "rq:started:*"): "\n".join(started),
            ("--scan", "--pattern", "rq:worker:*"): "\n".join(workers),
        }
        for key, (state, job) in workers.items():
            values[("HGET", key, "state")] = state
            values[("HGET", key, "current_job")] = job
        return values

    def observe(self, values, **kwargs):
        values = copy.deepcopy(values)
        calls = []
        def redis(api, argv):
            command = tuple(argv)
            calls.append(command)
            self.assertIn(argv[0], {"--scan", "TYPE", "GET", "PTTL", "LLEN", "ZCARD", "HGET"})
            self.assertIn(command, values, "Unexpected Redis command")
            value = values[command]
            if isinstance(value, list):
                self.assertTrue(value, "Redis observation was unexpectedly repeated")
                return value.pop(0)
            return value
        with patch.object(guest, "_stage_redis", redis):
            result = guest._stage_queues(object(), **kwargs)
        return result, calls

    def metadata(self, *, value="1796451412.125", ttl="74098000", kind="string"):
        values = self.responses(queues=[self.marker])
        values.update({("TYPE", self.marker): kind,
                       ("GET", self.marker): value,
                       ("PTTL", self.marker): ttl})
        return values

    def test_rq261_first_seen_markers_do_not_hide_actual_queued_and_started_work(self):
        queued = self.queue
        wip = "rq:wip:home-frappe-frappe-bench:default"
        markers = [self.marker + str(i) for i in range(13)]
        workers = {"rq:worker:fixture" + str(i): ("idle", "") for i in range(6)}
        workers[self.worker] = ("busy", "fixture-execution")
        values = self.responses(queues=[queued, *markers], wip=[wip], workers=workers)
        values.update({("TYPE", queued): "list", ("LLEN", queued): "11",
                       ("TYPE", wip): "zset", ("ZCARD", wip): "1"})
        for marker in markers:
            values.update({("TYPE", marker): "string", ("GET", marker): "1796451412.125",
                           ("PTTL", marker): "74098000"})
        observed, _ = self.observe(values)
        self.assertFalse(observed["idle"])
        self.assertEqual(observed["queue_lengths"], {queued: 11, wip: 1})
        self.assertEqual(observed["queued_jobs"], 12)
        self.assertEqual(observed["inflight_count"], 1)
        self.assertEqual(len(observed["intermediate_first_seen"]), 13)
        self.assertFalse(observed["unstable_keys"])

    def test_intermediate_list_remains_work_despite_valid_first_seen_metadata(self):
        intermediate = self.queue + ":intermediate"
        values = self.metadata()
        values[("--scan", "--pattern", "rq:queue:*")] = intermediate + "\n" + self.marker
        values.update({("TYPE", intermediate): "list", ("LLEN", intermediate): "2"})
        observed, _ = self.observe(values)
        self.assertFalse(observed["idle"])
        self.assertEqual(observed["queue_lengths"], {intermediate: 2})
        self.assertEqual(observed["queued_jobs"], 2)
        self.assertEqual(len(observed["intermediate_first_seen"]), 1)

    def test_valid_first_seen_metadata_alone_does_not_prevent_idle(self):
        observed, calls = self.observe(self.metadata())
        self.assertTrue(observed["idle"])
        self.assertEqual(observed["queued_jobs"], 0)
        self.assertEqual(observed["intermediate_first_seen"], {
            self.marker: {"first_seen_unix": 1796451412.125, "pttl_ms": 74098000}})
        self.assertIn(("GET", self.marker), calls)
        self.assertIn(("PTTL", self.marker), calls)

    def test_unknown_scalar_key_and_invalid_metadata_shapes_fail_closed(self):
        keys = [self.queue + ":unknown", "rq:queue::intermediate:first_seen:job",
                self.queue + ":intermediate:first_seen:",
                "rq:wip:default:intermediate:first_seen:job"]
        for key in keys:
            with self.subTest(key=key):
                values = self.responses(queues=[key] if key.startswith("rq:queue:") else [],
                                        wip=[key] if key.startswith("rq:wip:") else [])
                values[("TYPE", key)] = "string"
                with self.assertRaisesRegex(RuntimeError, "queue key type differs"):
                    self.observe(values)

    def test_first_seen_wrong_types_fail_closed_even_if_work_bearing(self):
        for kind in ("list", "zset", "hash", "set", "stream"):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(RuntimeError, "metadata type differs"):
                    self.observe(self.metadata(kind=kind))

    def test_first_seen_timestamp_must_be_finite_positive_and_bounded(self):
        for value in ("nan", "NaN", "inf", "-inf", "1e1000", "0", "-1", "invalid", "1" * 65):
            with self.subTest(value=value):
                with self.assertRaisesRegex(RuntimeError, "intermediate metadata"):
                    self.observe(self.metadata(value=value))

    def test_first_seen_requires_a_positive_at_most_24_hour_expiry(self):
        for ttl in ("-1", "0", "86400001", "invalid"):
            with self.subTest(ttl=ttl):
                with self.assertRaisesRegex(RuntimeError, "metadata expiry differs"):
                    self.observe(self.metadata(ttl=ttl))
        for ttl in ("1", "86400000"):
            with self.subTest(valid_ttl=ttl):
                observed, _ = self.observe(self.metadata(ttl=ttl))
                self.assertTrue(observed["idle"])

    def test_first_seen_expired_before_type_is_observed_as_absent(self):
        observed, calls = self.observe(self.metadata(kind="none"))
        self.assertTrue(observed["idle"])
        self.assertEqual(observed["expired_metadata_keys"], [self.marker])
        self.assertFalse(observed["intermediate_first_seen"])
        self.assertNotIn(("GET", self.marker), calls)

    def test_first_seen_expiry_between_get_and_ttl_needs_confirmed_absence(self):
        for value, ttl in (("", "-2"), ("1796451412.125", "-2"), ("", "74098000")):
            with self.subTest(value=value, ttl=ttl):
                values = self.metadata(value=value, ttl=ttl, kind=["string", "none"])
                observed, _ = self.observe(values)
                self.assertTrue(observed["idle"])
                self.assertEqual(observed["expired_metadata_keys"], [self.marker])

    def test_missing_first_seen_value_or_ttl_is_rejected_if_key_still_exists(self):
        for value, ttl in (("", "-2"), ("1796451412.125", "-2"), ("", "74098000")):
            for second_type in ("string", "list", "hash"):
                with self.subTest(value=value, ttl=ttl, second_type=second_type):
                    values = self.metadata(value=value, ttl=ttl, kind=["string", second_type])
                    with self.assertRaisesRegex(RuntimeError, "metadata changed during read"):
                        self.observe(values)

    def test_vanished_work_key_does_not_claim_idle_during_blmove_race(self):
        keys = (self.queue, self.queue + ":intermediate",
                "rq:wip:home-frappe-frappe-bench:default", "rq:started:default")
        for key in keys:
            with self.subTest(key=key):
                values = self.responses(
                    queues=[key] if key.startswith("rq:queue:") else [],
                    wip=[key] if key.startswith("rq:wip:") else [],
                    started=[key] if key.startswith("rq:started:") else [])
                values[("TYPE", key)] = "none"
                observed, _ = self.observe(values)
                self.assertFalse(observed["idle"])
                self.assertEqual(observed["unstable_keys"], [key])
                self.assertEqual(observed["queued_jobs"], 0)

    def test_work_key_disappearing_after_type_also_keeps_observation_non_idle(self):
        for kind, count_command in (("list", "LLEN"), ("zset", "ZCARD")):
            with self.subTest(kind=kind):
                values = self.responses(queues=[self.queue])
                values.update({("TYPE", self.queue): kind, (count_command, self.queue): "0"})
                observed, _ = self.observe(values)
                self.assertFalse(observed["idle"])
                self.assertEqual(observed["unstable_keys"], [self.queue])

    def test_missing_worker_or_active_job_cannot_be_idle(self):
        for state, job in (("", ""), ("idle", "fixture-job"), ("busy", "")):
            with self.subTest(state=state, job=job):
                observed, _ = self.observe(self.responses(workers={self.worker: (state, job)}))
                self.assertFalse(observed["idle"])
        observed, _ = self.observe(self.responses(workers={}))
        self.assertFalse(observed["idle"])
        observed, _ = self.observe(self.responses(workers={}), require_workers=False)
        self.assertTrue(observed["idle"])


class MetadataPreservationTests(unittest.TestCase):
    def test_signed_metadata_scope_rejects_expanded_exports_or_bytecode_policy(self):
        with StageFixture() as f:
            guest.validate_erp_stage_plan(f.manifest)
            for change in (
                lambda p: p["exports"][0].update(path="../unrelated.json"),
                lambda p: p["exports"][0].update(preimage_sha256="a" * 64),
                lambda p: p["exports"][0].update(uid=0),
                lambda p: p.update(cache_policy="ignore"),
                lambda p: p.update(bytecode_environment={"PYTHONDONTWRITEBYTECODE": "0"}),
                lambda p: p["source_inventory"]["files"].pop(),
                lambda p: p["source_inventory"]["files"][0].update(sha256="0" * 64),
                lambda p: p["sidebar"].update(name="Unrelated"),
            ):
                bad = copy.deepcopy(f.manifest)
                change(bad["erp_stage"]["metadata_preservation"])
                with self.assertRaises(RuntimeError):
                    guest.validate_erp_stage_plan(bad)

    def test_live_metadata_drift_blocks_read_only_preflight(self):
        with StageFixture() as f:
            f.metadata_corrupt_rows = True
            with self.assertRaisesRegex(RuntimeError, "protected rows differ"):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)
            self.assertFalse(f.metadata_exports)
            self.assertFalse(f.metadata_classified)

    def test_protected_rows_are_rechecked_under_fence_before_first_export(self):
        with StageFixture() as f:
            original = f.metadata_call
            observations = []
            def drift_after_preflight(backend, manifest, mode, **kwargs):
                if mode == "before":
                    observations.append(mode)
                    if len(observations) == 2:
                        f.metadata_corrupt_rows = True
                return original(backend, manifest, mode, **kwargs)
            with patch.object(guest, "_stage_metadata_call", drift_after_preflight):
                with self.assertRaisesRegex(RuntimeError, "protected rows differ"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(len(observations), 2)
            self.assertFalse(f.metadata_exports)
            self.assertFalse(any(e[0] == "command" and e[1][-2:] ==
                                 ("migrate", "--skip-search-index") for e in f.events))

    def test_native_exports_are_saved_and_removed_before_any_worker_start(self):
        with StageFixture() as f:
            result = guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            events = f.events
            migration = next(i for i,e in enumerate(events) if e[0] == "command" and
                             e[1][-2:] == ("migrate", "--skip-search-index"))
            index = next(i for i,e in enumerate(events) if e[0] == "command" and
                         e[1][-1] == "build-search-index")
            worker = next(i for i,e in enumerate(events) if e[0] == "start" and
                          e[1] == "/" + guest.NAMES["agentic_governance_worker"])
            exports = [i for i,e in enumerate(events) if e[:2] == ("metadata", "export")]
            cleanup = [i for i,e in enumerate(events) if e[:2] == ("metadata", "cleanup")]
            self.assertEqual(len(exports), 5)
            self.assertEqual(len(cleanup), 5)
            self.assertLess(max(exports), migration)
            self.assertLess(index, min(cleanup))
            self.assertLess(max(cleanup), worker)
            self.assertFalse(f.metadata_exports)
            full_after = [position for mode, _, position in f.metadata_calls if mode == "after"]
            self.assertTrue(any(position < worker for position in full_after))
            detail = result["journal"]["erp_stage"]["metadata_preservation"]
            self.assertEqual(detail["protected_row_count"], 79)
            self.assertTrue(detail["temporary_exports_removed"])
            self.assertEqual(detail["source_inventory_sha256"],
                             guest.digest(f.manifest["erp_stage"]["metadata_preservation"]["source_inventory"]))
            private_exports = [p for p in f.files if "/root/" in p and ".export-" in p]
            self.assertEqual(len(private_exports), 5)
            self.assertTrue(all(events.index(("private-write", p)) < migration for p in private_exports))

    def test_unknown_cleanup_stays_held_and_never_replays_or_starts_workers(self):
        with StageFixture() as f:
            f.metadata_fail_cleanup = 2
            with self.assertRaisesRegex(RuntimeError, "unknown metadata cleanup"):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "before:metadata-cleanup:2")
            self.assertEqual(set(f.metadata_exports), {2, 3, 4})
            self.assertFalse(any(e[0] == "start" and e[1] in {
                "/" + guest.NAMES["agentic_governance_worker"], "/" + guest.NAMES["frontend"]}
                for e in f.events))
            before = list(f.events)
            receipt = guest.stage_reconcile(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(receipt["journal"]["erp_stage"]["status"], "held")
            self.assertEqual(before, f.events)
            _, intent_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            with self.assertRaisesRegex(RuntimeError, "uncertain"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                     rollback_command_id="rollback-metadata-001",
                                     stage_intent_sha256=intent_sha)

    def test_post_migration_row_loss_blocks_cleanup_activation_and_image_rollback(self):
        with StageFixture() as f:
            run = f.run
            def corrupt_after_index(argv, **kwargs):
                value = run(argv, **kwargs)
                if argv[-1] == "build-search-index":
                    f.metadata_corrupt_rows = True
                return value
            with patch.object(guest, "_stage_run", corrupt_after_index):
                with self.assertRaisesRegex(RuntimeError, "protected rows differ"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertEqual(set(f.metadata_exports), set(range(5)))
            self.assertFalse(any(e[:2] == ("metadata", "cleanup") for e in f.events))
            _, intent_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            before = list(f.events)
            with self.assertRaisesRegex(RuntimeError, "protected rows differ"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                     rollback_command_id="rollback-row-loss-001",
                                     stage_intent_sha256=intent_sha)
            self.assertFalse(any(e[0] in {"write", "private-write", "intent", "start", "stop", "rename", "metadata"}
                                 for e in f.events[len(before):]))

    def test_source_drift_blocks_export_and_later_readback(self):
        with StageFixture() as f:
            f.metadata_source_drift = True
            with self.assertRaisesRegex(RuntimeError, "source inventory differs"):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.metadata_exports)
        with StageFixture() as f:
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            f.metadata_source_drift = True
            with self.assertRaisesRegex(RuntimeError, "source inventory differs"):
                guest.stage_readback(f.api, f.manifest, "a" * 64, "b" * 64)

    def test_bytecode_environment_is_one_order_preserving_stage_only_change(self):
        with StageFixture() as f:
            for role in guest.APP_ROLES:
                old = f.api.containers[f.manifest["containers"][role]["id"]]
                old["Config"]["Env"] = ["FIRST=unchanged", "PYTHONDONTWRITEBYTECODE=0", "LAST=unchanged"]
                f.manifest["containers"][role] = guest.container_identity(old)
            original = copy.deepcopy(f.api.containers)
            result = guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            for role in guest.APP_ROLES:
                new = f.api.inspect_container(guest.NAMES[role])
                self.assertEqual(new["Config"]["Env"],
                                 ["FIRST=unchanged", "PYTHONDONTWRITEBYTECODE=1", "LAST=unchanged"])
                old_id = f.manifest["containers"][role]["id"]
                self.assertEqual(f.api.containers[old_id]["Config"], original[old_id]["Config"])
                raw = guest.replacement_payload(original[old_id], new["Image"], {}, role, [],
                                                f.manifest["release_id"])
                self.assertEqual(raw["Env"], original[old_id]["Config"]["Env"])
            new = f.api.inspect_container(guest.NAMES["backend"])
            f.api.containers[new["Id"]]["Config"]["Env"].append("UNAPPROVED=1")
            with self.assertRaisesRegex(RuntimeError, "Config changed|Installed eight-container result differs"):
                guest.stage_readback(f.api, f.manifest, "a" * 64, "b" * 64)
        with StageFixture() as f:
            old = f.api.containers[f.manifest["containers"]["backend"]["id"]]
            old["Config"]["Env"] = ["DUP=one", "DUP=two"]
            f.manifest["containers"]["backend"] = guest.container_identity(old)
            with self.assertRaisesRegex(RuntimeError, "duplicate keys"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)

    def test_image_package_tree_is_bound_to_all_three_pins(self):
        with StageFixture() as f:
            pin = f.manifest["images"]["frontend"]
            image = f.api.images[pin["tag"]]
            image["Config"]["Labels"]["org.abit.orch21.erp.source_package_tree"] = "f" * 40
            pin["config_sha256"] = guest.digest(image["Config"])
            with self.assertRaisesRegex(RuntimeError, "package tree"):
                guest.stage_preflight(f.api, f.manifest, "a" * 64, "b" * 64)

    def test_metadata_rollback_retains_only_confirmed_sidebar_correction(self):
        with StageFixture() as f:
            guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            _, intent_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                         rollback_command_id="rollback-retain-001",
                                         stage_intent_sha256=intent_sha)
            detail = result["journal"]["erp_stage"]["metadata_preservation"]
            self.assertTrue(detail["sidebar_classification_retained"])
            self.assertEqual(detail["observed_rows_sha256"],
                             f.manifest["erp_stage"]["metadata_preservation"]["after_rows_sha256"])
        with StageFixture() as f:
            f.queue_busy = True
            with patch("time.monotonic", side_effect=[0, 301]):
                with self.assertRaises(guest._StageDrainTimeout):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            _, intent_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                         rollback_command_id="rollback-precorrection-001",
                                         stage_intent_sha256=intent_sha)
            self.assertFalse(result["journal"]["erp_stage"]["metadata_preservation"]["sidebar_classification_retained"])
            self.assertFalse(any(mode in {"source", "export", "after", "classify"}
                                 for mode, _, _ in f.metadata_calls))

    def test_bounded_stdin_transfers_private_bytes_without_command_line_payload(self):
        raw = b"finite-private-input-" * 8192
        result = guest._stage_run(
            ["python3", "-B", "-c", "import sys,hashlib;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())"],
            input_bytes=raw, timeout=10)
        self.assertEqual(result["stdout"].strip().decode(), sha(raw))
        with patch.object(guest.subprocess, "Popen") as process:
            with self.assertRaisesRegex(RuntimeError, "input exceeds"):
                guest._stage_run(["unexecuted"], input_bytes=b"x" * (1024 * 1024 + 1))
            process.assert_not_called()

    def test_shared_helper_inventory_and_cleanup_reject_drift_symlinks_and_caches(self):
        namespace = {"__name__": "metadata_helper_unit"}
        exec(compile(guest._STAGE_METADATA_PROGRAM, "<metadata-helper>", "exec"), namespace)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "abit_ai_assistant"
            root.mkdir()
            namespace["ROOT"] = root
            with StageFixture() as f:
                plan = f.manifest["erp_stage"]["metadata_preservation"]
                for item in plan["source_inventory"]["files"]:
                    path = root / item["path"].removeprefix("abit_ai_assistant/")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if path.name in guest.STAGE_NATIVE_FILES:
                        raw = path.name.encode()
                    else:
                        raw = ("source-" + str(int(path.stem.split("_")[-1]))).encode()
                    path.write_bytes(raw)
                    path.chmod(0o644)
                real_file_item = namespace["file_item"]
                def fixture_owned(path):
                    item, raw = real_file_item(path)
                    item.update(uid=1000, gid=1000)
                    return item, raw
                namespace["file_item"] = fixture_owned
                observed = namespace["package_inventory"](plan)
                self.assertEqual(observed["source_file_count"], 269)
                pin = plan["exports"][0]
                export = root / pin["path"]
                export.parent.mkdir(parents=True)
                raw = json.dumps({"doctype": "Workspace", "name": pin["name"]}, sort_keys=True).encode()
                export.write_bytes(raw)
                export.chmod(0o644)
                namespace["package_inventory"](plan, allow_exports=True)
                export.write_bytes(raw + b"changed")
                with self.assertRaises(RuntimeError):
                    namespace["remove_one"](plan, 0)
                self.assertTrue(export.exists())
                export.unlink()
                outside = Path(directory) / "unrelated.json"
                outside.write_bytes(raw)
                export.symlink_to(outside)
                with self.assertRaises(RuntimeError):
                    namespace["remove_one"](plan, 0)
                self.assertTrue(outside.exists())
                export.unlink()
                export.write_bytes(raw)
                export.chmod(0o644)
                namespace["remove_one"](plan, 0)
                self.assertFalse(export.exists())
                cache = root / "__pycache__"
                cache.mkdir()
                (cache / "unexpected.pyc").write_bytes(b"unowned-cache")
                with self.assertRaises(RuntimeError):
                    namespace["package_inventory"](plan)
                self.assertEqual((cache / "unexpected.pyc").read_bytes(), b"unowned-cache")



    def test_acknowledged_classification_crash_can_be_verified_without_replay(self):
        with StageFixture() as f:
            rows_check = guest._stage_metadata_rows
            def interrupt_after_ack(value, plan, *, after):
                result = rows_check(value, plan, after=after)
                current = f.intents.get(str(f.stage_path), {})
                if after and current.get("phase") == "after:metadata-classify-sidebar":
                    raise RuntimeError("interrupted after acknowledged classification")
                return result
            with patch.object(guest, "_stage_metadata_rows", interrupt_after_ack):
                with self.assertRaisesRegex(RuntimeError, "interrupted after acknowledged"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            original = copy.deepcopy(f.intents[str(f.stage_path)])
            self.assertEqual(original["phase"], "after:metadata-classify-sidebar")
            self.assertFalse(original["metadata_preservation"]["classification_applied"])
            self.assertTrue(f.metadata_classified)
            observed = guest.stage_reconcile(f.api, f.manifest, "a" * 64, "b" * 64)
            proof = observed["journal"]["erp_stage"]["metadata_preservation"]["classification_retained_readback"]
            self.assertTrue(proof["sidebar_classification_retained"])
            self.assertEqual(original, f.intents[str(f.stage_path)])
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            result = guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                         rollback_command_id="rollback-known-ack-001",
                                         stage_intent_sha256=stage_sha)
            self.assertTrue(result["journal"]["erp_stage"]["metadata_preservation"]["sidebar_classification_retained"])
            self.assertEqual(original, f.intents[str(f.stage_path)])
            self.assertEqual(len([e for e in f.events if e[:2] == ("metadata", "classify")]), 1)
            self.assertFalse(any(e[0] == "command" and e[1][-2:] ==
                                 ("migrate", "--skip-search-index") for e in f.events))

    def test_unacknowledged_classification_remains_held_even_if_database_changed(self):
        with StageFixture() as f:
            original_call = f.metadata_call
            def unknown_classification(backend_id, manifest, mode, **kwargs):
                result = original_call(backend_id, manifest, mode, **kwargs)
                if mode == "classify":
                    raise RuntimeError("unknown classification acknowledgement")
                return result
            with patch.object(guest, "_stage_metadata_call", unknown_classification):
                with self.assertRaisesRegex(RuntimeError, "unknown classification"):
                    guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertTrue(f.metadata_classified)
            original = copy.deepcopy(f.intents[str(f.stage_path)])
            self.assertEqual(original["phase"], "before:metadata-classify-sidebar")
            _, stage_sha = guest._stage_load_intent(f.manifest, "a" * 64, "b" * 64)
            with self.assertRaisesRegex(RuntimeError, "uncertain"):
                guest.stage_rollback(f.api, f.manifest, "a" * 64, "b" * 64,
                                     rollback_command_id="rollback-unknown-ack-001",
                                     stage_intent_sha256=stage_sha)
            self.assertEqual(original, f.intents[str(f.stage_path)])


    def test_unreviewed_orphan_blocks_stage_before_any_mutation(self):
        with StageFixture() as f:
            f.metadata_unreviewed_orphan = True
            with self.assertRaises(RuntimeError):
                guest.stage(f.api, f.manifest, "a" * 64, "b" * 64)
            self.assertFalse(f.intents)
            self.assertFalse(f.metadata_exports)
            self.assertFalse(f.metadata_classified)

    def test_shared_helper_orphan_guard_covers_all_seven_types_and_phase_sets(self):
        namespace = {"__name__": "metadata_orphan_unit"}
        exec(compile(guest._STAGE_METADATA_PROGRAM, "<metadata-helper>", "exec"), namespace)
        source_bytes = {"model/sync.py": b"reviewed-sync", "modules/import_file.py": b"reviewed-import"}
        namespace["CLEANUP_SOURCES"] = {key: sha(value) for key, value in source_bytes.items()}
        namespace["regular"] = lambda path: (
            source_bytes["/".join(path.parts[-2:])], None)
        entities = ["Workspace", "Dashboard", "Page", "Report", "Notification",
                    "Workspace Sidebar", "Desktop Icon"]
        names = sorted(guest.STAGE_METADATA_EXPORTS)
        sidebar = {"name": "My Workspaces-fixture@example.test", "for_user": "fixture@example.test"}
        tables = {entity: [] for entity in entities}
        tables["Workspace"] = [{"name": name} for name in names]
        tables["Workspace Sidebar"] = [{"name": sidebar["name"], "app": "frappe"}]
        mappings = {entity: {} for entity in entities[:5]}
        files_present = set()
        duplicates = []
        class Database:
            def __init__(self):
                self.calls = []
            def sql(self, query, params=None, as_dict=False):
                self.calls.append(query)
                table = query.split("tab", 1)[1].split(chr(96), 1)[0]
                if "icon_type=%s" in query:
                    return [row for row in duplicates if row["app"] == params[1]]
                return copy.deepcopy(tables[table])
        db = Database()
        fake = types.ModuleType("frappe")
        fake.db = db
        fake.get_installed_apps = lambda: ["frappe", "erpnext", "hrms", "abit_ai_assistant"]
        fake.get_app_path = lambda app: "/fixed/" + app
        model = types.ModuleType("frappe.model")
        sync = types.ModuleType("frappe.model.sync")
        sync.create_entity_file_map = lambda requested: {k: mappings[k] for k in requested}
        sync.check_if_record_exists = lambda kind, path, entity, name: name in files_present
        with patch.dict("sys.modules", {"frappe": fake, "frappe.model": model, "frappe.model.sync": sync}):
            policy = {"sidebar": sidebar}
            guard = namespace["orphan_scope"]
            result = guard(fake, policy, names, True)
            self.assertEqual(result["prospective_deletion_count"], 6)
            self.assertTrue(result["orphan_scope_verified"])
            for entity in entities:
                row = {"name": "unreviewed-" + entity, "app": "missing-app"}
                tables[entity].append(row)
                with self.assertRaises(RuntimeError, msg=entity):
                    guard(fake, policy, names, True)
                tables[entity].pop()
            mappings["Workspace"] = {name: "/fixed/" + name for name in names}
            self.assertEqual(guard(fake, policy, [], True)["prospective_deletion_count"], 1)
            tables["Workspace Sidebar"] = []
            self.assertEqual(guard(fake, policy, [], False)["prospective_deletion_count"], 0)
            mappings["Workspace"] = {}
            self.assertEqual(guard(fake, policy, names, False)["prospective_deletion_count"], 5)
            duplicates.extend([{"name": "native-icon", "app": "frappe"},
                               {"name": "unreviewed-custom-icon", "app": "frappe"}])
            files_present.add("native-icon")
            with self.assertRaises(RuntimeError):
                guard(fake, policy, names, False)
            duplicates.clear()
            db.calls.clear()
            source_bytes["model/sync.py"] = b"changed-cleanup-code"
            with self.assertRaises(RuntimeError):
                guard(fake, policy, names, False)
            self.assertFalse(db.calls)


    def test_shared_helper_canonicalization_sorts_full_parent_and_child_rows(self):
        namespace = {"__name__": "metadata_helper_rows_unit"}
        exec(compile(guest._STAGE_METADATA_PROGRAM, "<metadata-helper>", "exec"), namespace)
        expected = metadata_rows()
        class Database:
            def __init__(self):
                self.queries = []
            def sql(self, query, values, as_dict):
                self.queries.append((query, values))
                table = query.split("tab", 1)[1].split(chr(96), 1)[0]
                return list(reversed(expected[table]))
        db = Database()
        sidebar = {"name": "My Workspaces-fixture@example.test", "for_user": "fixture@example.test"}
        value = namespace["snapshot"](db, sidebar)
        self.assertEqual(namespace["canon"](value), metadata_raw(expected))
        self.assertEqual(sum(len(rows) for rows in value.values()), 79)
        self.assertTrue(all(query.startswith("SELECT * FROM") for query, _ in db.queries))
        role_query = next((q, p) for q, p in db.queries if "tabHas Role" in q)
        self.assertIn("parenttype=%s", role_query[0])
        self.assertEqual(role_query[1][-1], "Workspace")


if __name__ == "__main__":
    unittest.main()
