"""Isolated ERP-stage guest regressions: no Docker, systemd, ERP or network effects."""
from __future__ import annotations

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
                                 "org.abit.orch21.erp.role": label_role}}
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
            self.assertEqual(f.intents[str(f.stage_path)]["phase"], "after:search-index")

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


if __name__ == "__main__":
    unittest.main()
