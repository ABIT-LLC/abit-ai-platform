"""Run one source-pinned canary release phase from the approved Azure agent.

Consumes existing signed artifacts. It neither signs approvals nor retries an
operation. Original stdout, stderr and phase journals remain in private custody;
Azure receives the validated result, journals, and a digest inventory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

SOURCE = Path("/srv/abit-dev-linux/abit-ai-orch21-pr32-integrated-20261128")
TRUST = Path("/etc/abit-ai/orch21-release-trust")
PYTHON = Path("/srv/abit-dev-linux/abit-ai/venv/bin/python")
AZURE_WORK = Path("/dev/shm/orch21-azure-agent-5.282.0/_work")
RELATIVE = "deployment/abitdot-only-continuation-20261123"
PRIVATE_UID = 0
AGENT_UID = 722237112
ACTIONS = ("prepare", "preflight", "enroll", "execute", "accept", "rollback")
SUFFIXES = (
    ".v2-preparation.journal.jsonl",
    ".v2-preparation.result.json",
    ".v2-prepare.json",
    ".v2-prepare.intent.json",
    ".v2-canary-enrollment.journal.jsonl",
    ".v2-canary-execution.journal.jsonl",
    ".v2-canary-enrollment.install-intent.json",
    ".v2-canary-execution.install-intent.json",
    ".v2-activation.journal.jsonl",
    ".v2-rollback.journal.jsonl",
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def regular(path, maximum=1048576):
    need(path.resolve(strict=True) == path, "artifact path has a symlink")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_size <= maximum,
             "artifact is not a bounded regular file")
        raw = b""
        while len(raw) <= maximum:
            part = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not part:
                break
            raw += part
        need(len(raw) <= maximum, "artifact exceeds its bound")
        return raw
    finally:
        os.close(fd)


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def git(root, *arguments):
    result = subprocess.run(
        ["git", "-c", "safe.directory=" + str(root), "-c", "gc.auto=0",
         "-C", str(root), *arguments],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=30,
    )
    return result.stdout.decode().strip()


def azure_paths(source, artifacts):
    ci_root = source.resolve(strict=True)
    artifact_dir = artifacts.resolve(strict=True)
    need(ci_root == source and artifact_dir == artifacts,
         "Azure workspace path has a symlink")
    need(ci_root.name == "s" and artifact_dir.name == "a"
         and ci_root.parent == artifact_dir.parent
         and ci_root.parent.parent == AZURE_WORK
         and re.fullmatch(r"[1-9][0-9]*", ci_root.parent.name) is not None,
         "unexpected Azure source/artifact directories")
    need(artifact_dir.stat().st_uid == AGENT_UID,
         "Azure artifact directory owner differs")
    return ci_root, artifact_dir


def verify_inputs(args):
    need(os.geteuid() == PRIVATE_UID, "private release evidence requires root custody")
    need(args.azure_agent_id == 258 and args.azure_run_id > 0,
         "Azure execution identity differs")
    need(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit) is not None,
         "exact source commit is required")
    need(re.fullmatch(r"[A-Za-z0-9_.-]{8,100}", args.release_id) is not None
         and ".." not in args.release_id, "release ID is invalid")
    need(re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256) is not None,
         "manifest digest is invalid")
    need(args.action in ACTIONS, "unknown canary action")
    need(TRUST.resolve(strict=True) == TRUST, "trust directory is not canonical")
    info = TRUST.stat()
    need(info.st_uid == PRIVATE_UID and stat.S_IMODE(info.st_mode) == 0o700,
         "trust directory custody differs")
    ci_root, artifact_dir = azure_paths(args.ci_source, args.artifact_dir)
    for root in (SOURCE, ci_root):
        need(git(root, "rev-parse", "HEAD") == args.expected_commit,
             "checkout does not match the approved source commit")
        need(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
             "source checkout has unreviewed changes")
    need(regular(SOURCE / RELATIVE / "azure_canary_phase.py")
         == regular(ci_root / RELATIVE / "azure_canary_phase.py"),
         "Azure entry point differs from the reviewed source")
    manifest = TRUST / ("canary-" + args.release_id + "-" +
                        args.manifest_sha256 + ".manifest.json")
    need(digest(regular(manifest, 2097152)) == args.manifest_sha256,
         "private manifest digest differs")
    return manifest



def verify_transport_preparation(value, manifest_path):
    """Require concrete installer readback, including the honest first Edge interruption."""
    manifest = json.loads(regular(manifest_path, 2097152))
    plan = manifest["v2_preparation"]["relay_edge"]
    item = value.get("relay_edge_preparation")
    need(type(item) is dict
         and item.get("schema") == "abit.orch21.relay-edge-preparation.v1.result"
         and item.get("installed") is True
         and item.get("installed_sha256") == plan["installed_sha256"]
         and type(item.get("preimage_index_sha256")) is str
         and re.fullmatch(r"[0-9a-f]{64}", item["preimage_index_sha256"]) is not None
         and item.get("protected_processes_preserved") is True
         and item.get("backend_memory_preserved") is True
         and item.get("original_request_replayed") is False
         and item.get("native_mutations_performed") is False
         and item.get("activation_performed") is False
         and item.get("automatic_restore_permitted") is False
         and item.get("legacy_fallback_permitted") is False
         and item.get("job_registry_enumerated") is False
         and item.get("known_job_references") == plan["known_job_references"]
         and item.get("job_reference_scope") == "caller_known_ids_only_backend_memory_preserved",
         "actual Relay/Edge preparation readback is incomplete")
    protected = ("watchdog", "backend", "primary", "chrome", "egress", "xvfb", "tunnel")
    need(item.get("protected_processes") == {k: plan["processes_before"][k] for k in protected},
         "protected transport processes were not preserved")
    relay, edge = item.get("relay", {}), item.get("edge", {})
    need(relay.get("original") == plan["processes_before"]["relay"]
         and relay.get("signal_count") == 1 and type(relay.get("signal_count")) is int
         and relay.get("graceful_original_drain") is True
         and relay.get("watchdog_restarted") is False
         and edge.get("original") == plan["processes_before"]["edge"]
         and edge.get("restart_count") == 1 and type(edge.get("restart_count")) is int
         and edge.get("transport_interruption") == "bounded_interruption_preserve_backend"
         and edge.get("graceful_drain_claimed") is False and edge.get("backend_preserved") is True,
         "original Relay drain or Edge-only interruption was not verified")
    for process in (relay, edge):
        old, new = process["original"], process.get("replacement", {})
        need(type(new) is dict and set(new) == set(old)
             and type(new.get("pid")) is int and new["pid"] != old["pid"]
             and type(new.get("start_ticks")) is int and new["start_ticks"] > old["start_ticks"]
             and {k: v for k, v in new.items() if k not in ("pid", "start_ticks")} ==
                 {k: v for k, v in old.items() if k not in ("pid", "start_ticks")},
             "replacement transport process identity differs")
    oauth, before = item.get("oauth_source_custody", {}), plan["oauth_before"]
    need(oauth.get("sha256") == before["auth_source_sha256"]
         and oauth.get("uid") == oauth.get("gid") == 0
         and oauth.get("mode_before") == 0o666 and oauth.get("mode_after") == 0o644
         and oauth.get("dev") == before["auth_source_dev"]
         and oauth.get("ino") == before["auth_source_ino"]
         and oauth.get("bytes_unchanged") is True and oauth.get("inode_unchanged") is True
         and value.get("readback", {}).get("relay_edge_preparation") == item,
         "explicit OAuth custody narrowing or nested readback differs")


def run_phase(args):
    manifest = verify_inputs(args)
    prefix = args.release_id + ".azure-canary-" + args.action + "-" + str(args.azure_run_id)
    identity = {
        "schema": "abit.orch21.canary-azure-phase.v1",
        "release_id": args.release_id,
        "commit": args.expected_commit,
        "manifest_sha256": args.manifest_sha256,
        "action": args.action,
        "azure_run_id": args.azure_run_id,
        "azure_agent_id": args.azure_agent_id,
        "started_at_unix": int(time.time()),
        "automatic_retry_permitted": False,
        "approval_signing_performed": False,
        "signing_key_generation_performed": False,
    }
    intent = TRUST / (prefix + ".intent.json")
    write_new(intent, encoded(identity))
    command = [
        str(PYTHON), "-B", str(SOURCE / RELATIVE / "release_controller.py"),
        "--manifest", str(manifest), "--manifest-sha256", args.manifest_sha256,
        "--receipts-dir", str(TRUST), "--trust-dir", str(TRUST),
        "--source-root", str(SOURCE / "backend/open_webui"),
        "--guest-operator-manifest-copy",
        str(TRUST / (args.release_id + ".guest-operator-manifest.json")),
        "--guest-journal-backup", str(TRUST / (args.release_id + ".guest-journal-backup.sqlite")),
        "--canary-" + args.action,
    ]
    # The phase controller owns exclusive effect intents and unknown outcomes.
    # A timeout, cancellation or nonzero exit is never followed by a replay.
    output, error, return_code = b"", b"", None
    launched = False
    failure = None
    stdout_path = TRUST / (prefix + ".stdout")
    stderr_path = TRUST / (prefix + ".stderr")
    # Open originals before dispatch so cancellation cannot erase received output.
    write_new(stdout_path, b"")
    write_new(stderr_path, b"")
    try:
        with stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
            launched = True
            try:
                process = subprocess.run(
                    command, cwd=SOURCE, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, timeout=3600, check=False)
                return_code = process.returncode
            finally:
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
    except subprocess.TimeoutExpired:
        failure = "TimeoutExpired"
    except Exception as exc:
        failure = type(exc).__name__
    # Exact private bytes are retained even when bounded export is rejected.
    output = regular(stdout_path, 2097152)
    error = regular(stderr_path, 2097152)
    result = None
    if return_code == 0:
        try:
            value = json.loads(output)
            need(type(value) is dict and value.get("release_id") == args.release_id
                 and value.get("commit") == args.expected_commit
                 and value.get("manifest_sha256") == args.manifest_sha256,
                 "phase result identity differs")
            if args.action == "prepare":
                need(value.get("prepared") is True and value.get("route_state") == "held"
                     and value.get("route_epoch") == 1
                     and value.get("activation_performed") is False
                     and value.get("production_accepted") is False,
                     "preparation must keep the original route held")
                verify_transport_preparation(value, manifest)
            elif args.action == "accept":
                need(value.get("accepted") is True and value.get("bounded_canary") is True
                     and value.get("general_autonomous_governance_enabled") is False
                     and value.get("result_count") == 1 and value.get("duplicate_count") == 0,
                     "actual original canary acceptance is incomplete")
            elif args.action == "enroll":
                need(value.get("acceptance_pending") is True
                     and value.get("production_accepted") is False
                     and value.get("bounded_canary") is True,
                     "enrollment must remain pending actual canary acceptance")
            elif args.action == "execute":
                need(value.get("phase") == "execution"
                     and value.get("acceptance_pending") is True
                     and value.get("original_invocation_started") is False
                     and value.get("production_accepted") is False
                     and type(value.get("task_id")) is str and bool(value["task_id"]),
                     "execution preparation must not claim a started invocation")
            elif args.action == "rollback":
                need(value.get("rollback_policy") == "retain_verified_completed_erp"
                     and value.get("erp_stage_retained") is True
                     and value.get("erp_rollback_performed") is False
                     and value.get("uncertain_native_rows_preserved") is True,
                     "route rollback must retain the verified ERP stage")
            elif args.action == "preflight":
                need(value.get("ready") is True, "canary preflight is not ready")
            result = value
        except Exception as exc:
            failure = type(exc).__name__
    elif failure is None:
        failure = "ControllerNonzeroExit"
    summary = {
        **identity, "finished_at_unix": int(time.time()),
        "controller_invoked": launched, "controller_return_code": return_code,
        "status": "succeeded" if result is not None else "held",
        "failure_class": failure,
        "mutation_outcome_requires_reconciliation":
            result is None and launched and args.action in {"prepare", "enroll", "execute", "rollback"},
        "stdout_sha256": digest(output), "stderr_sha256": digest(error),
        "production_acceptance_proven": args.action == "accept" and result is not None,
        "general_autonomous_governance_enabled": False,
        "phase_result": result,
        "original_evidence": [],
    }
    originals = [intent] + [TRUST / (args.release_id + suffix) for suffix in SUFFIXES]
    for path in originals:
        try:
            raw = regular(path)
        except FileNotFoundError:
            continue
        info = path.stat()
        need(info.st_uid == PRIVATE_UID and not stat.S_IMODE(info.st_mode) & 0o077,
             "original release evidence custody differs")
        summary["original_evidence"].append(
            {"name": path.name, "sha256": digest(raw), "size": len(raw)})
        # These fixed release intent/journal schemas contain identities and
        # digests, never credential values, private keys or database contents.
        write_new(args.artifact_dir / path.name, raw)
        os.chown(args.artifact_dir / path.name, AGENT_UID, -1)
    raw_summary = encoded(summary)
    write_new(TRUST / (prefix + ".result.json"), raw_summary)
    target = args.artifact_dir / "canary-phase-summary.json"
    write_new(target, raw_summary)
    os.chown(target, AGENT_UID, -1)
    print(json.dumps({key: summary[key] for key in (
        "release_id", "commit", "action", "azure_run_id", "status",
        "failure_class", "production_acceptance_proven",
        "general_autonomous_governance_enabled",
        "mutation_outcome_requires_reconciliation")}, sort_keys=True))
    return 0 if result is not None else 2


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--action", choices=ACTIONS, required=True)
    parser.add_argument("--azure-run-id", type=int, required=True)
    parser.add_argument("--azure-agent-id", type=int, required=True)
    parser.add_argument("--ci-source", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    return run_phase(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
