"""One signed preparation of the existing private owner-route runtime.

Only the fixed enforcement files/worker launcher and the separately enumerated
Relay/Edge preparation targets may change. The serving 8888 application,
MCP backend, Relay watchdog, existing five private units, policy keys and
business records remain protected. Preparation creates one genuinely new
held route; it never enables it or retries an ambiguous effect.
"""
from __future__ import annotations

from contextlib import closing
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import time

SCHEMA = "abit.orch21.v2-preparation.v1"
PURPOSE = "abit.owner-route.preparation.v1"
STATIC_ROLES = (
    "operator_recovery", "backup", "independent_review", "azure_ci",
    "namespace_canary", "erp_dependencies", "erp_channel_client", "qa",
)
TABLES = frozenset((
    "governance_agent", "governance_event", "governance_gateway_audit",
    "governance_gateway_call", "governance_gateway_session", "governance_gateway_session_route",
    "governance_inbox", "governance_invocation", "governance_project_control",
    "governance_task_lease", "governance_verification", "native_post_v2",
    "owner_route", "owner_route_command", "owner_route_invocation", "sqlite_sequence",
))
DEPLOY_LABELS = frozenset((
    "core_app", "core_gateway", "core_canary_policy", "core_governance",
    "core_worker_runtime", "core_events", "core_executor", "core_gateway_sessions",
    "core_gateway_operations", "core_sandbox_budget", "core_erp_channel", "core_erp_runtime", "core_bridge",
    "core_relay_scope", "core_primary", "core_control_intents", "core_onboarding",
    "core_contract_validator", "core_worker_launcher",
))
# The existing mcpdev account is UID999 with primary group988; these differ.
SERVICE_GID = 988
MAX_FILE = 1024 * 1024
MAX_DB = 8 * 1024 * 1024 * 1024
RESERVE_BYTES = 128 * 1024 * 1024


def need(rc, condition, detail):
    if not condition:
        raise rc.ReleaseBlocked("v2 preparation: " + detail)


def prefix(manifest):
    return manifest["release_id"] + ".v2-preparation."


def _load_transport(rc, manifest):
    path = Path(rc.__file__).with_name("v2_operator_transport.py")
    raw = rc._read_regular(path, 262144)
    expected = manifest["owner_route_v2"]["source_sha256"]["operator_transport"]
    need(rc, rc.sha256_bytes(raw) == expected, "transport source changed")
    spec = importlib.util.spec_from_file_location("orch21_preparation_transport", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    need(rc, rc.sha256_file(path) == expected, "transport changed during load")
    return module



def _load_relay_edge(rc, manifest):
    path = Path(rc.__file__).with_name("v2_relay_edge_preparation.py")
    raw = rc._read_regular(path, 131072)
    expected = manifest["owner_route_v2"]["source_sha256"]["relay_edge_preparation"]
    need(rc, rc.sha256_bytes(raw) == expected, "Relay/Edge preparation source changed")
    spec = importlib.util.spec_from_file_location("orch21_transport_preparation", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    need(rc, rc.sha256_file(path) == expected, "Relay/Edge preparation changed during load")
    return module


def validate_plan(rc, manifest, transport):
    value = manifest.get("v2_preparation")
    need(rc, type(value) is dict and set(value) == {
        "schema", "files", "services_before", "ledger_before", "private_db_before",
        "observed_at_unix", "live_difference_review_sha256", "relay_edge",
    } and value["schema"] == SCHEMA, "exact signed preparation snapshot is missing")
    need(rc, type(value["files"]) is dict
         and set(value["files"]) == set(transport.CORE_INSTALLED_FILES)
         and DEPLOY_LABELS <= set(value["files"]), "fixed file inventory differs")
    for label, before in value["files"].items():
        need(rc, type(before) is dict and set(before) == {"sha256", "uid", "gid", "mode", "size"}
             and type(before["uid"]) is int and before["uid"] == transport.CORE_INSTALLED_FILES[label][1]
             and type(before["gid"]) is int
             and before["gid"] == (0 if before["uid"] == 0 else SERVICE_GID)
             and type(before["mode"]) is int and before["mode"] == (0o644 if before["uid"] == 0 else 0o640)
             and type(before["size"]) is int and 0 <= before["size"] <= MAX_FILE,
             "file preimage custody differs: " + label)
        if before["sha256"] is None:
            need(rc, label == "core_canary_policy" and before["size"] == 0,
                 "only the new policy module may be absent")
        else:
            need(rc, rc._v2_hash(before["sha256"]) and before["size"] > 0,
                 "file preimage digest is invalid")
        if label not in DEPLOY_LABELS:
            need(rc, before["sha256"] == manifest["owner_route_v2"]["source_sha256"][label],
                 "unchanged file or unit requires a separate reviewed deployment: " + label)
    states = value["services_before"]
    need(rc, type(states) is dict and set(states) == set(transport.FixedV2NewServiceStopper.STOP_ORDER)
         and all(state in ("active", "inactive") for state in states.values()),
         "five-service prestate differs")
    ledger = value["ledger_before"]
    need(rc, type(ledger) is dict and set(ledger) == {
        "path", "dev", "ino", "schema_sha256", "row_counts"}
         and ledger["path"] == transport.CORE_PRIVATE_DATA_DIR + "/agentic-governance.sqlite"
         and all(type(ledger[key]) is int and ledger[key] > 0 for key in ("dev", "ino"))
         and rc._v2_hash(ledger["schema_sha256"])
         and type(ledger["row_counts"]) is dict and set(ledger["row_counts"]) == TABLES
         and all(type(count) is int and count == 0 for count in ledger["row_counts"].values()),
         "private ledger is not the original empty sixteen-table database")
    private = value["private_db_before"]
    core = manifest["owner_route_v2"]["core"]
    need(rc, type(private) is dict and set(private) == {
        "path", "old_primary_path", "owner_uid", "mode", "private_dev", "private_ino",
        "old_primary_dev", "old_primary_ino", "owner_user_verified",
        "distinct_inode_verified", "backup_sha256"}
         and private["path"] == transport.CORE_PRIVATE_DATA_DIR + "/webui.db"
         and private["old_primary_path"] == core["old_primary_webui_db_path"]
         and type(private["owner_uid"]) is int and private["owner_uid"] == transport.CORE_OWNER_UID
         and type(private["mode"]) is int and private["mode"] == 0o600
         and all(type(private[key]) is int and private[key] > 0 for key in (
             "private_dev", "private_ino", "old_primary_dev", "old_primary_ino"))
         and (private["private_dev"], private["private_ino"]) !=
             (private["old_primary_dev"], private["old_primary_ino"])
         and private["owner_user_verified"] is True and private["distinct_inode_verified"] is True
         and private["backup_sha256"] == core["private_webui_db_backup_sha256"],
         "private database snapshot differs")
    need(rc, type(value["observed_at_unix"]) is int and value["observed_at_unix"] > 0
         and rc._v2_hash(value["live_difference_review_sha256"]),
         "preparation observation/review identity is invalid")
    try:
        relay_edge = _load_relay_edge(rc, manifest).validate_plan(manifest, value["relay_edge"])
    except (ValueError, KeyError, TypeError) as error:
        raise rc.ReleaseBlocked("v2 preparation: Relay/Edge signed plan is invalid") from error
    need(rc, relay_edge["observed_at_unix"] == value["observed_at_unix"]
         and relay_edge["live_difference_review_sha256"] == value["live_difference_review_sha256"],
         "Core and transport preparation observations/reviews differ")
    return value


def authority(rc, manifest, digest, directory, trust, source_root, commit, transport):
    plan = validate_plan(rc, manifest, transport)
    names = prefix(manifest)
    required, blockers = rc._verify_receipt_set(
        manifest, digest, directory, trust, commit, kinds=STATIC_ROLES,
        filename_prefix=names)
    need(rc, not blockers, "; ".join(blockers))
    hashes = {}
    for kind in STATIC_ROLES:
        again, envelope_sha = rc.verify_signed_receipt(
            directory / (names + kind + ".json"), rc._trusted_key(trust, kind),
            kind=kind, manifest_sha256=digest, commit=commit, include_envelope_sha256=True)
        need(rc, again == required[kind], "preparation role changed during read")
        hashes[kind] = envelope_sha
    plan_sha = rc.sha256_bytes(rc.canonical_json(plan))
    operator = required["operator_recovery"]
    need(rc, operator.get("attestation_type") == "v2_preparation_snapshot"
         and operator.get("preparation_plan_sha256") == plan_sha
         and operator.get("preparation_readback") == plan,
         "operator did not attest the exact prestate")
    for role in ("independent_review", "qa"):
        need(rc, required[role].get("preparation_plan_sha256") == plan_sha
             and required[role].get("live_difference_review_sha256") ==
                 plan["live_difference_review_sha256"]
             and required[role].get("live_only_changes_preserved") is True,
             "review/QA did not bind inspected live differences")
    approval, approval_sha = rc.verify_signed_receipt(
        directory / (manifest["release_id"] + ".v2-preparation-approval.json"),
        rc._trusted_key(trust, "release_approval"), kind="release_approval",
        manifest_sha256=digest, commit=commit, include_envelope_sha256=True)
    rc.verify_v2_signoff_receipt(
        "release_approval", approval,
        rc._v2_signoff_policy(manifest, manifest["owner_route_v2"]["source_sha256"]))
    need(rc, set(approval) == {
        "schema", "kind", "status", "release_id", "manifest_sha256", "commit",
        "attestation_type", "purpose", "approved_by", "approved_at_unix", "expires_at_unix",
        "signoff_mode", "delegation_source_sha256", "independent_human_review_claimed",
        "evidence_envelope_sha256", "preparation_plan_sha256", "enable_permitted",
        "native_mutations_permitted", "original_request_replayed",
    } and approval["release_id"] == manifest["release_id"]
         and approval["attestation_type"] == "v2_runtime_preparation"
         and approval["purpose"] == PURPOSE
         and approval["evidence_envelope_sha256"] == hashes
         and approval["preparation_plan_sha256"] == plan_sha
         and approval["enable_permitted"] is False
         and approval["native_mutations_permitted"] is False
         and approval["original_request_replayed"] is False,
         "preparation approval purpose/evidence differs")
    now = int(time.time())
    need(rc, type(approval["approved_at_unix"]) is int
         and type(approval["expires_at_unix"]) is int
         and 0 < approval["approved_at_unix"] <= now < approval["expires_at_unix"]
         and 0 < approval["expires_at_unix"] - approval["approved_at_unix"] <= 3600
         and -30 <= now - plan["observed_at_unix"] <= 300,
         "preparation authority or observed prestate is stale")
    rc.verify_erp_governance_worker_freshness(required["erp_dependencies"], now_unix=now)
    baseline = rc._v2_completed_erp_baseline(
        required["erp_dependencies"], manifest, require_fresh=True)
    return {
        "plan": plan, "plan_sha256": plan_sha, "required": required,
        "approval": approval, "approval_sha256": approval_sha, "baseline": baseline,
        "deadline": time.monotonic() + approval["expires_at_unix"] - time.time(),
    }


class FixedPreparation:
    """Fixed files, units, databases and original CAS only; no shell-selected target."""

    def __init__(self, rc, transport, manifest, digest, commit, source_root, directory,
                 verified, guest_manifest_copy, guest_journal_backup):
        self.rc, self.transport, self.manifest = rc, transport, manifest
        self.digest, self.commit, self.directory = digest, commit, directory
        self.repo = source_root.resolve(strict=True).parents[1]
        self.verified, self.plan = verified, verified["plan"]
        self.expected_services = dict(self.plan["services_before"])
        info = directory.lstat()
        need(rc, os.geteuid() == 0 and directory.resolve(strict=True) == directory
             and stat.S_ISDIR(info.st_mode) and info.st_uid == 0
             and stat.S_IMODE(info.st_mode) == 0o700, "private root artifact custody required")
        source = manifest["owner_route_v2"]["source_sha256"]
        guest = manifest["owner_route_v2"]["guest"]
        self.route = transport.FixedV2OperatorCommandRoute(
            core_helper_sha256=source["core_operator"],
            ssh_config_sha256=guest["ssh_config_sha256"])
        self.cas = transport.SignedV2RouteCas(
            route=self.route, release_id=manifest["release_id"],
            manifest_sha256=digest, commit=commit, receipts_dir=directory)
        raw = rc._read_regular(guest_manifest_copy, 1024 * 1024)
        need(rc, transport._private_artifact_sha256(guest_manifest_copy) ==
             guest["operator_manifest_sha256"] == rc.sha256_bytes(raw),
             "original guest manifest copy changed")
        operator = json.loads(raw, object_pairs_hook=rc._unique_object)
        preimage, images, preimage_sha = rc._v2_guest_operator_inputs(
            manifest, manifest["owner_route_v2"], operator)
        self.erp = transport.FixedV2CompletedERPReadback(
            authority=verified["baseline"], source_root=self.repo, source_sha256=source,
            history_dir=directory, route=self.route, release_id=guest["erp_stage_release_id"],
            manifest_sha256=guest["operator_manifest_sha256"],
            operator_sha256=guest["operator_sha256"], preimage=preimage,
            candidate_images=images, release_images=manifest["owner_route_v2"]["images"],
            release_containers=manifest["owner_route_v2"]["containers"])
        self.guest_runtime = transport.FixedV2GuestRuntimeReadback(
            route=self.route, release_id=guest["erp_stage_release_id"],
            manifest_sha256=guest["operator_manifest_sha256"],
            operator_sha256=guest["operator_sha256"], preimage_sha256=preimage_sha,
            source_sha256=source)
        self.guest_journal = transport.FixedV2GuestJournalReadback(
            route=self.route, release_id=guest["erp_stage_release_id"],
            manifest_sha256=guest["operator_manifest_sha256"],
            operator_sha256=guest["operator_sha256"], preimage_sha256=preimage_sha,
            backup_path=guest_journal_backup, backup_sha256=guest["post_journal_backup_sha256"])
        self.lock_fd = None
        self.sources = {}
        for label in DEPLOY_LABELS:
            path = rc._safe_release_path(self.repo, rc.V2_SOURCE_PATHS[label])
            data = rc._read_regular(path, MAX_FILE)
            need(rc, rc.sha256_bytes(data) == source[label], "reviewed source changed: " + label)
            self.sources[label] = data
        self.relay_edge = _load_relay_edge(rc, manifest).FixedRelayEdgePreparation(self)

    def fresh(self):
        need(self.rc, time.time() < self.verified["approval"]["expires_at_unix"]
             and time.monotonic() < self.verified["deadline"], "preparation approval expired")

    def _artifact(self, name):
        need(self.rc, name and "/" not in name and "\\" not in name and name not in (".", ".."),
             "invalid fixed backup name")
        return self.directory / (prefix(self.manifest) + name)

    def _write(self, path, raw):
        self.fresh()
        self.transport.FixedV2CanaryPermitStore._write_new(path, raw, 0o600)
        return {"name": path.name, "sha256": self.rc.sha256_bytes(raw), "bytes": len(raw)}

    def file_preimages(self):
        observed = {}
        for label, (name, uid) in self.transport.CORE_INSTALLED_FILES.items():
            path = Path(name)
            need(self.rc, path.parent.resolve(strict=True) == path.parent,
                 "runtime directory has a symlink")
            parent = path.parent.lstat()
            need(self.rc, stat.S_ISDIR(parent.st_mode) and parent.st_uid in (0, uid)
                 and not parent.st_mode & 0o022, "runtime directory custody differs")
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except FileNotFoundError:
                need(self.rc, label == "core_canary_policy", "required installed file is missing")
                observed[label] = {"sha256": None, "uid": uid, "gid": SERVICE_GID, "mode": 0o640, "size": 0}
                continue
            try:
                before = os.fstat(fd)
                need(self.rc, stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                     and before.st_uid == uid and before.st_gid == (0 if uid == 0 else SERVICE_GID)
                     and stat.S_IMODE(before.st_mode) == (0o644 if uid == 0 else 0o640)
                     and 0 < before.st_size <= MAX_FILE, "file custody differs: " + label)
                data = os.read(fd, MAX_FILE + 1)
                after, live = os.fstat(fd), path.lstat()
                fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                          "st_size", "st_mtime_ns", "st_ctime_ns")
                need(self.rc, len(data) == before.st_size
                     and all(getattr(before, key) == getattr(after, key) == getattr(live, key)
                             for key in fields), "file changed during read: " + label)
                observed[label] = {
                    "sha256": self.rc.sha256_bytes(data), "uid": before.st_uid,
                    "gid": before.st_gid, "mode": stat.S_IMODE(before.st_mode), "size": len(data)}
            finally:
                os.close(fd)
        return observed

    def _database(self, path):
        primary = Path(self.manifest["owner_route_v2"]["core"]["old_primary_webui_db_path"])
        allowed = {
            primary,
            Path(self.transport.CORE_PRIVATE_DATA_DIR) / "webui.db",
            Path(self.transport.CORE_PRIVATE_DATA_DIR) / "agentic-governance.sqlite",
        }
        need(self.rc, path in allowed and path.resolve(strict=True) == path,
             "database path is outside the fixed preservation set or has a symlink")
        info = path.lstat()
        # Preserve the serving primary's existing custody; private databases
        # retain their narrower mode. This reader never normalizes live files.
        expected_mode = 0o664 if path == primary else 0o600
        need(self.rc, stat.S_ISREG(info.st_mode) and info.st_uid == self.transport.CORE_OWNER_UID
             and info.st_gid == SERVICE_GID and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == expected_mode
             and 0 < info.st_size <= MAX_DB, "database custody/size differs")
        return info

    def ledger(self):
        path = Path(self.transport.CORE_PRIVATE_DATA_DIR) / "agentic-governance.sqlite"
        before = self._database(path)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            need(self.rc, tables == TABLES, "private ledger table inventory differs")
            rows = {name: db.execute('SELECT count(*) FROM "' + name + '"').fetchone()[0]
                    for name in sorted(TABLES)}
            schema = list(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"))
        after = self._database(path)
        need(self.rc, (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino),
             "private ledger inode changed")
        return {"path": str(path), "dev": before.st_dev, "ino": before.st_ino,
                "schema_sha256": self.rc.sha256_bytes(self.rc.canonical_json(schema)),
                "row_counts": rows}

    def unit_sources(self):
        tunnel = Path("/etc/systemd/system") / self.transport.CORE_TUNNEL_SERVICE
        info = tunnel.lstat()
        need(self.rc, stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644
             and self.transport._sha(tunnel) ==
                 self.manifest["owner_route_v2"]["source_sha256"]["ssh_tunnel_unit"],
             "existing SSH tunnel unit differs")
        # This guest reader checks exact unit/module/bridge bytes and custody.
        self.guest_runtime.read_installed_files()
        for service in self.transport.FixedV2NewServiceStopper.STOP_ORDER:
            args = ["systemctl", "show", "-p", "FragmentPath", "-p", "DropInPaths",
                    "-p", "NeedDaemonReload", "--no-pager", service]
            if service in (self.transport.GUEST_V2_SERVICE, self.transport.GUEST_BRIDGE_SERVICE):
                argv = self.route._ssh_argv("sudo -n " + " ".join(args))
            else:
                argv = ["/usr/bin/" + args[0], *args[1:]]
            result = subprocess.run(argv, input=b"", capture_output=True, timeout=20, check=False)
            need(self.rc, result.returncode == 0 and not result.stderr and len(result.stdout) <= 4096,
                 "effective unit readback unavailable")
            lines = result.stdout.decode("ascii").splitlines()
            fields = dict(line.split("=", 1) for line in lines if "=" in line)
            need(self.rc, len(lines) == 3 and fields == {
                "FragmentPath": "/etc/systemd/system/" + service,
                "DropInPaths": "", "NeedDaemonReload": "no",
            }, "effective unit requires separate deployment: " + service)

    def policy_absent(self):
        for path in (self.transport.FixedV2CanaryPermitStore.PERMIT,
                     self.transport.FixedV2CanaryPermitStore.PUBLIC_KEY,
                     self.transport.FixedV2CanaryPermitStore.IDENTITY):
            need(self.rc, not path.exists() and not path.is_symlink(),
                 "existing policy must be reconciled before preparation")

    def primary(self):
        expected = self.manifest["owner_route_v2"]["core"]["old_primary_identity"]
        need(self.rc, self.route.read_old_primary_identity() == expected
             and self.route.guest_legacy_channel_status() == "active",
             "serving primary or legacy ERP channel changed")

    def no_original_cas_intent(self):
        # An empty ledger is not permission to repeat an unacknowledged CAS.
        # Any original prepare fence on this one private ledger needs reconciliation.
        for pattern, root in (
                ("ABIT-ORCH-21-*.v2-prepare*.json", self.directory),
                ("operator-orch21-v2-prepare-*.intent", Path(self.transport.CORE_PRIVATE_DATA_DIR))):
            need(self.rc, next(root.glob(pattern), None) is None,
                 "an original held-route intent already exists; reconcile without replay")

    def unused_intents(self):
        self.no_original_cas_intent()
        for suffix in (".v2-preparation.journal.jsonl", ".v2-preparation.result.json"):
            path = self.directory / (self.manifest["release_id"] + suffix)
            need(self.rc, not path.exists() and not path.is_symlink(),
                 "this original preparation already has evidence; reconcile without replay")

    def before(self):
        self.fresh()
        self.unused_intents()
        self.primary()
        self.policy_absent()
        need(self.rc, self.route.read_owner_route_optional() is None,
             "owner route already exists; original preparation cannot be replayed")
        need(self.rc, self.file_preimages() == self.plan["files"],
             "live file preimages differ from reviewed snapshot")
        need(self.rc, self.ledger() == self.plan["ledger_before"]
             and self.route.read_private_webui_db() == self.plan["private_db_before"]
             and self.route.read_new_v2_services() == self.plan["services_before"],
             "empty ledger, private database or service prestate changed")
        self.unit_sources()
        need(self.rc, self.erp.read_completed_baseline(v2_state="inactive") ==
             self.verified["baseline"]["baseline_sha256"], "completed ERP baseline changed")
        self.fresh()
        self.primary()
        self.policy_absent()
        need(self.rc, self.file_preimages() == self.plan["files"]
             and self.ledger() == self.plan["ledger_before"]
             and self.route.read_private_webui_db() == self.plan["private_db_before"]
             and self.route.read_new_v2_services() == self.plan["services_before"],
             "prestate changed during native readback")
        self.unused_intents()
        self.relay_edge.before()

    def effect_prestate(self, *, prepared=False, stopped=False):
        """Recheck ordinary writers too; flock alone cannot fence SQLite/CAS users."""
        self.fresh()
        self.primary()
        self.policy_absent()
        core = self.manifest["owner_route_v2"]["core"]
        expected_route = None
        expected_ledger = dict(self.plan["ledger_before"])
        if not prepared:
            self.no_original_cas_intent()
        if prepared:
            expected_route = {
                "owner": core["owner_id"], "connection_hash": core["connection_hash"],
                "target_id": core["target_id"], "key_sha256": core["trust"]["signing_public_sha256"],
                "state": "held", "epoch": core["held_route_epoch"],
            }
            expected_ledger["row_counts"] = {
                name: int(name in ("owner_route", "owner_route_command")) for name in TABLES}
        need(self.rc, self.route.read_owner_route_optional() == expected_route
             and self.ledger() == expected_ledger
             and self.route.read_private_webui_db() == self.plan["private_db_before"],
             "private route, ledger or database changed before its original effect")
        if stopped:
            need(self.rc, self.route.read_new_v2_services() == {
                name: "inactive" for name in self.transport.FixedV2NewServiceStopper.STOP_ORDER},
                 "all private writers must remain stopped before replacement")

    def acquire(self):
        path = Path(self.plan["ledger_before"]["path"])
        self.lock_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(self.lock_fd)
            need(self.rc, (info.st_dev, info.st_ino) ==
                 (self.plan["ledger_before"]["dev"], self.plan["ledger_before"]["ino"]),
                 "preparation lock is not the original private ledger")
        except Exception:
            self.close()
            raise

    def close(self):
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def backup_database(self, path, name):
        """SQLite backup includes committed WAL contents without touching the source."""
        self.fresh()
        before = self._database(path)
        destination = self._artifact(name + ".sqlite")
        need(self.rc, shutil.disk_usage(self.directory).free >= before.st_size * 2 + RESERVE_BYTES,
             "insufficient preservation space")
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        started = time.monotonic()
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as source:
            source.execute("PRAGMA query_only=ON")
            page_size = source.execute("PRAGMA page_size").fetchone()[0]
            need(self.rc, type(page_size) is int and 512 <= page_size <= 65536
                 and page_size & (page_size - 1) == 0, "database page size differs")
            def progress(status, remaining, total):
                self.fresh()
                need(self.rc, time.monotonic() - started < 60 and total * page_size <= MAX_DB
                     and shutil.disk_usage(self.directory).free >=
                         remaining * page_size + RESERVE_BYTES,
                     "database backup exceeded its bounded budget")
            with closing(sqlite3.connect(destination, timeout=2)) as target:
                source.backup(target, pages=256, progress=progress, sleep=0.01)
                target.set_progress_handler(
                    lambda: int(time.monotonic() - started >= 60
                                or time.monotonic() >= self.verified["deadline"]), 1000)
                need(self.rc, target.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                     "database backup integrity failed")
        after = self._database(path)
        need(self.rc, (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino),
             "database source inode changed during backup")
        os.chmod(destination, 0o600)
        fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.rc._fsync_directory(self.directory)
        return {"name": destination.name,
                "sha256": self.transport._private_artifact_sha256(destination, maximum=MAX_DB),
                "source_dev": before.st_dev, "source_ino": before.st_ino,
                "committed_wal_included": True}

    def backup_files(self):
        saved = {}
        for label in sorted(DEPLOY_LABELS):
            before = self.plan["files"][label]
            expected = self.manifest["owner_route_v2"]["source_sha256"][label]
            if before["sha256"] is None or before["sha256"] == expected:
                continue
            path = Path(self.transport.CORE_INSTALLED_FILES[label][0])
            data = self.rc._read_regular(path, MAX_FILE)
            need(self.rc, self.rc.sha256_bytes(data) == before["sha256"],
                 "file changed before preservation")
            saved[label] = {**self._write(self._artifact(label + ".preimage"), data),
                            "original_custody": before}
        return saved

    def service(self, action, name):
        need(self.rc, action in ("stop", "start")
             and name in self.transport.FixedV2NewServiceStopper.STOP_ORDER,
             "unreviewed service operation")
        self.fresh()
        self.primary()
        before = self.route.read_new_v2_services()
        need(self.rc, before == self.expected_services
             and before[name] == ("active" if action == "stop" else "inactive"),
             "service prestate differs before its original operation")
        self.unit_sources()
        self.effect_prestate(prepared=action == "start")
        need(self.rc, self.route.read_new_v2_services() == before,
             "service prestate changed during its before-effect checks")
        if name in (self.transport.GUEST_V2_SERVICE, self.transport.GUEST_BRIDGE_SERVICE):
            argv = self.route._ssh_argv("sudo -n systemctl " + action + " -- " + name)
        else:
            argv = ["/usr/bin/systemctl", action, "--", name]
        result = subprocess.run(argv, input=b"", capture_output=True, timeout=60, check=False)
        need(self.rc, result.returncode == 0 and not result.stdout and not result.stderr,
             "original service operation outcome is unknown")
        expected = {**before, name: "inactive" if action == "stop" else "active"}
        need(self.rc, self.route.read_new_v2_services() == expected,
             "original service state did not reconcile")
        self.expected_services = expected
        self.primary()

    def install_file(self, label):
        need(self.rc, label in DEPLOY_LABELS, "file is outside reviewed write inventory")
        self.effect_prestate(stopped=True)
        before = self.plan["files"][label]
        current = self.file_preimages()
        need(self.rc, current[label] == before, "file changed before original replacement")
        raw = self.sources[label]
        if self.rc.sha256_bytes(raw) == before["sha256"]:
            return False
        target = Path(self.transport.CORE_INSTALLED_FILES[label][0])
        temporary = target.with_name("." + target.name + "." + self.manifest["release_id"] + ".prepared")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            need(self.rc, os.write(fd, raw) == len(raw), "runtime write incomplete")
            os.fchown(fd, before["uid"], before["gid"])
            os.fchmod(fd, before["mode"])
            os.fsync(fd)
        finally:
            os.close(fd)
        self.effect_prestate(stopped=True)
        need(self.rc, self.file_preimages()[label] == before, "file preimage changed before rename")
        if before["sha256"] is None:
            os.link(temporary, target, follow_symlinks=False)
            os.unlink(temporary)
        else:
            os.replace(temporary, target)
        self.rc._fsync_directory(target.parent)
        observed = self.file_preimages()[label]
        need(self.rc, observed == {
            **before, "sha256": self.rc.sha256_bytes(raw), "size": len(raw)},
             "installed runtime file differs")
        return True

    def prepared(self):
        self.fresh()
        self.primary()
        self.policy_absent()
        core = self.manifest["owner_route_v2"]["core"]
        need(self.rc, self.rc._v2_route_row(
            self.route.read_owner_route(), core, "held", core["held_route_epoch"]),
             "prepared owner route is not held")
        need(self.rc, self.route.read_new_v2_services() ==
             {name: "active" for name in self.transport.FixedV2NewServiceStopper.STOP_ORDER},
             "prepared services are not all active")
        installed = self.transport.FixedV2CoreRuntimeReadback(
            source_sha256=self.manifest["owner_route_v2"]["source_sha256"]).read_installed_files()
        self.unit_sources()
        self.guest_journal.read_guest_post_journal()
        need(self.rc, self.erp.read_completed_baseline(v2_state="active") ==
             self.verified["baseline"]["baseline_sha256"], "prepared ERP baseline changed")
        ledger = self.ledger()
        expected = dict(self.plan["ledger_before"])
        expected["row_counts"] = {name: int(name in ("owner_route", "owner_route_command"))
                                  for name in TABLES}
        need(self.rc, ledger == expected, "preparation created unexpected private work")
        self.primary()
        return {"installed_files": installed, "ledger": ledger,
                "private_db": self.route.read_private_webui_db(),
                "services": self.route.read_new_v2_services(),
                "owner_route": self.route.read_owner_route(),
                "completed_erp_baseline_sha256": self.verified["baseline"]["baseline_sha256"]}


def execute(rc, runtime, verified, manifest, digest, commit, directory, trust):
    """Ordered effects with an exclusive host journal and original CAS fences."""
    journal = None
    try:
        runtime.acquire()
        runtime.before()
        journal = rc.ReleaseJournal(
            directory / (manifest["release_id"] + ".v2-preparation.journal.jsonl"),
            digest, commit, manifest["release_id"])
        journal.record("preparation_authorized", approval_sha256=verified["approval_sha256"],
                       preparation_plan_sha256=verified["plan_sha256"])
        main = Path(manifest["owner_route_v2"]["core"]["old_primary_webui_db_path"])
        journal.record("main_database_backup_intent")
        backups = {"main_webui": runtime.backup_database(main, "main-webui")}
        journal.record("main_database_backup_verified", artifact=backups["main_webui"])
        journal.record("runtime_preimage_backup_intent")
        backups["files"] = runtime.backup_files()
        journal.record("runtime_preimages_preserved", artifacts=backups["files"])
        journal.record("transport_preimages_backup_intent")
        backups["relay_edge"] = runtime.relay_edge.backup()
        journal.record("transport_preimages_preserved", artifacts=backups["relay_edge"])
        for name in runtime.transport.FixedV2NewServiceStopper.STOP_ORDER:
            if verified["plan"]["services_before"][name] == "active":
                journal.record("private_service_stop_intent", service=name)
                runtime.service("stop", name)
                journal.record("private_service_stop_acknowledged", service=name)
        need(rc, runtime.route.read_new_v2_services() == {
            name: "inactive" for name in runtime.transport.FixedV2NewServiceStopper.STOP_ORDER},
             "private units did not stop")
        for name, filename in (("private-webui", "webui.db"), ("private-ledger", "agentic-governance.sqlite")):
            journal.record("private_database_backup_intent", database=name)
            backups[name] = runtime.backup_database(
                Path(runtime.transport.CORE_PRIVATE_DATA_DIR) / filename, name)
            journal.record("private_database_backup_verified", database=name, artifact=backups[name])
        for label in sorted(DEPLOY_LABELS):
            journal.record("runtime_file_install_intent", label=label)
            changed = runtime.install_file(label)
            journal.record("runtime_file_install_verified", label=label, changed=changed)
        runtime.effect_prestate(stopped=True)
        owner, epoch = rc.operator_binding(verified["required"]["operator_recovery"])
        command = rc._v2_prepare_command(manifest, digest, commit, owner, epoch)
        runtime.fresh()
        journal.record("held_route_prepare_intent", command_id=command["route"]["command_id"],
                       command_sha256=rc.sha256_bytes(rc.canonical_json(command)))
        need(rc, runtime.cas.prepare_owner_route(command) is True, "held-route CAS was not acknowledged")
        core = manifest["owner_route_v2"]["core"]
        held = {"owner": core["owner_id"], "connection_hash": core["connection_hash"],
                "target_id": core["target_id"], "key_sha256": core["trust"]["signing_public_sha256"],
                "state": "held", "epoch": core["held_route_epoch"]}
        ack_sha = rc._v2_verify_command_ack(
            directory, trust, manifest, digest, commit, command, held, phase="prepare")
        journal.record("held_route_prepare_verified", signed_envelope_sha256=ack_sha)
        for name in reversed(runtime.transport.FixedV2NewServiceStopper.STOP_ORDER):
            runtime.fresh()
            need(rc, runtime.route.read_owner_route() == held, "route changed before private service start")
            journal.record("private_service_start_intent", service=name)
            runtime.service("start", name)
            journal.record("private_service_start_acknowledged", service=name)
        runtime.prepared()
        transport_readback = runtime.relay_edge.execute(journal)
        readback = runtime.prepared()
        readback["relay_edge_preparation"] = transport_readback
        journal.record("preparation_readback_verified",
                       readback_sha256=rc.sha256_bytes(rc.canonical_json(readback)))
        journal.record("prepared_held_without_activation")
        result = {
            "schema": SCHEMA + ".result", "prepared": True,
            "release_id": manifest["release_id"], "manifest_sha256": digest, "commit": commit,
            "approval_sha256": verified["approval_sha256"],
            "preparation_plan_sha256": verified["plan_sha256"],
            "prepare_ack_sha256": ack_sha, "route_state": "held",
            "route_epoch": core["held_route_epoch"], "activation_performed": False,
            "production_accepted": False, "original_request_replayed": False,
            "journal": str(journal.path), "readback": readback, "backups": backups,
            "relay_edge_preparation": transport_readback,
        }
        runtime._write(directory / (manifest["release_id"] + ".v2-preparation.result.json"),
                       rc.canonical_json(result) + b"\n")
        return result
    except Exception as error:
        if journal is not None:
            journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise rc.ReleaseBlocked(
            "v2 preparation requires original-intent reconciliation; no automatic retry") from error
    finally:
        if journal is not None:
            journal.close()
        runtime.close()


def prepare(rc, manifest_path, expected_sha256, directory, trust, source_root,
            *, guest_manifest_copy, guest_journal_backup):
    need(rc, os.geteuid() == 0, "preparation requires protected root custody")
    manifest, digest = rc.load_manifest(manifest_path, expected_sha256)
    commit = rc.verify_source_identity(manifest, source_root)
    rc.verify_v2_release_sources(manifest, source_root)
    transport = _load_transport(rc, manifest)
    verified = authority(rc, manifest, digest, directory, trust, source_root, commit, transport)
    runtime = FixedPreparation(
        rc, transport, manifest, digest, commit, source_root, directory, verified,
        guest_manifest_copy, guest_journal_backup)
    return execute(rc, runtime, verified, manifest, digest, commit, directory, trust)
