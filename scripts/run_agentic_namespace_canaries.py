"""Run the two existing native isolation checks in an Azure delegated unit."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

TESTS = (
    "test_agentic_gateway_sessions.Gateway.test_actual_test_namespace_denies_host_files_network_and_git_mutation",
    "test_agentic_gateway_attachments.Attachments.test_actual_namespace_parser_text_pdf_image",
)
SOURCE_FILES = (
    "backend/tests/test_agentic_gateway_sessions.py",
    "backend/tests/test_agentic_gateway_attachments.py",
    "backend/open_webui/utils/agentic_sandbox_budget.py",
    "backend/open_webui/utils/agentic_tool_gateway.py",
    "backend/open_webui/utils/agentic_gateway_attachments.py",
    "backend/open_webui/utils/agentic_gateway_operations.py",
    "backend/open_webui/utils/agentic_gateway_delivery.py",
    "backend/open_webui/utils/agentic_attachment_worker.py",
    "backend/tests/test_agentic_controls_events.py",
    "scripts/run_agentic_namespace_canaries.py",
)
SOURCE = Path("/srv/abit-dev-linux/abit-ai-orch21-pr32-integrated-20261128")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--azure-run-id", type=int, required=True)
    parser.add_argument("--azure-agent-id", type=int, required=True)
    args = parser.parse_args()
    root = args.source_root.resolve(strict=True)
    require(root == args.source_root == SOURCE, "unapproved authoritative source path")
    require(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit) is not None,
            "exact source commit required")
    require(args.azure_agent_id == 258 and args.azure_run_id > 0
            and os.geteuid() == 999 and os.getegid() == 988,
            "approved Azure/service identity required")
    cgroup = Path("/proc/self/cgroup").read_text().strip()
    expected_group = "/system.slice/abit-agov-ci-namespace-" + str(args.azure_run_id) + ".service/controller"
    require(cgroup == "0::" + expected_group, "approved delegated test service required")
    require(Path("/proc/self/attr/current").read_text().strip().split()[0] == "chatgpt",
            "existing namespace AppArmor profile required")
    command = ["git", "-c", "safe.directory=" + str(root), "-c", "gc.auto=0", "-C", str(root)]
    commit = subprocess.check_output(command + ["rev-parse", "HEAD"], text=True).strip()
    require(commit == args.expected_commit, "Azure source commit differs")
    require(not subprocess.check_output(command + [
        "status", "--porcelain=v1", "--untracked-files=all"], text=True).strip(),
        "Azure source has unreviewed changes")
    require(not os.environ.get("ABIT_ORCH21_OWNER_ROUTE_PROTOCOL")
            and os.environ.get("ABIT_CORE_STARTUP_PROFILE") != "owner_route_only",
            "production owner-route environment must not enter isolation tests")
    protected_paths = (
        "/srv/abit-dev-linux/abit-ai/data", "/etc/abit-ai",
        "/srv/abit-dev-linux/abit-ai/releases", "/srv/abit-dev-linux/abit-ai/deployment",
        "/srv/abit-dev-linux/.config", "/srv/abit-dev-linux/relay-runtime",
    )
    require(all(not os.access(path, os.R_OK | os.X_OK) for path in protected_paths),
            "production paths are not masked from the test service")
    source_hashes = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                     for name in SOURCE_FILES}
    # systemd PrivateTmp keeps these test-only stores outside the business data.
    with tempfile.TemporaryDirectory(prefix="orch21-azure-native-") as directory:
        temporary = Path(directory)
        for name in ("data", "static"):
            (temporary / name).mkdir()
        os.environ.update(
            DATA_DIR=str(temporary / "data"), STATIC_DIR=str(temporary / "static"),
            WEBUI_SECRET_KEY="ORCH21-NATIVE-ISOLATION-TEST-ONLY",
            PYTHONDONTWRITEBYTECODE="1",
        )
        sys.dont_write_bytecode = True
        sys.path[:0] = [str(root / "backend/tests"), str(root / "backend")]
        suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in TESTS)
        require(suite.countTestCases() == 2, "native canary inventory differs")
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
        passed = (result.wasSuccessful() and result.testsRun == 2 and not result.skipped)
        for name, expected in source_hashes.items():
            require(hashlib.sha256((root / name).read_bytes()).hexdigest() == expected,
                    "namespace source changed during verification")
        require(subprocess.check_output(command + ["rev-parse", "HEAD"], text=True).strip()
                == args.expected_commit, "source identity changed during verification")
        require(not subprocess.check_output(command + [
            "status", "--porcelain=v1", "--untracked-files=all"], text=True).strip(),
            "source changed during verification")
        report = {
            "schema": "abit.orch21.azure-native-isolation.v1",
            "source_commit": commit, "source_root": str(root),
            "source_origin": "existing-authoritative-checkout",
            "azure_run_id": args.azure_run_id,
            "azure_agent_id": args.azure_agent_id, "service_uid": os.geteuid(),
            "service_gid": os.getegid(),
            "service_cgroup": expected_group, "tests": result.testsRun,
            "failed": len(result.failures) + len(result.errors),
            "skipped": len(result.skipped), "passed": passed,
            "network_isolation_passed": passed, "attachment_isolation_passed": passed,
            "test_ids": list(TESTS), "source_sha256": source_hashes,
            "production_paths_masked": True, "production_data_used": False, "provider_request_performed": False,
            "production_acceptance_proven": False,
        }
        print(json.dumps(report, sort_keys=True))
        return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
