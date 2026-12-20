"""Isolated release gate and unknown-outcome tests; never touch live Core or ERP."""
import asyncio
import base64
import copy
import hashlib
import io
import importlib.util
import ipaddress
import json
import os
import re
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

SOURCE = Path(__file__).with_name("release_controller.py")
spec = importlib.util.spec_from_file_location("orch21_release_controller", SOURCE)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
CHANNEL_SOURCE = SOURCE.parents[2] / release.CHANNEL_CLIENT_SOURCE
CHANNEL_BYTES = CHANNEL_SOURCE.read_bytes()
CHANNEL_RPC_DIGESTS = release.channel_rpc_digests(CHANNEL_SOURCE)
V2_WSS = 'wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2'
V2_PATH = '/api/v1/agentic/erp-channel/v2'
V2_RAW_PUBLIC_HEX = '01' * 32
V2_SIGNING_PUBLIC_SHA256 = hashlib.sha256(bytes.fromhex(V2_RAW_PUBLIC_HEX)).hexdigest()


def channel_receipt(value):
    client = value["erp_channel_client"]
    return {
        "site_id": value["native_erp_site_id"], "host_id": client["remote_host_id"],
        "unit": client["remote_unit"], "path": client["remote_path"],
        "owner_uid": client["remote_owner_uid"], "owner_gid": client["remote_owner_gid"],
        "preimage_sha256": client["preimage_sha256"],
        "deployed_sha256": client["source_sha256"],
        "active_module_sha256": client["source_sha256"],
        "rollback_artifact_path": client["rollback_artifact_path"],
        "rollback_artifact_sha256": client["rollback_artifact_sha256"],
        "launcher_path": client["launcher_path"],
        "launcher_sha256": client["launcher_sha256"],
        "active_launcher_sha256": client["launcher_sha256"],
        "stop_script_path": client["stop_script_path"],
        "stop_script_sha256": client["stop_script_sha256"],
        "unit_path": client["unit_path"], "unit_sha256": client["unit_sha256"],
        "effective_unit_sha256": client["unit_sha256"],
        "unit_execstart_container_id": client["backend_container_id"],
        "running_backend_container_id": client["backend_container_id"],
        "running_backend_image_sha256": client["backend_image_sha256"],
        "active_protocol_version": client["protocol_version"],
        "active_channel_endpoint": client["channel_endpoint"],
        "active_get_rpcs_sha256": client["get_rpcs_sha256"],
        "active_post_rpcs_sha256": client["post_rpcs_sha256"],
        "rollback_launcher_path": client["rollback_launcher_path"],
        "rollback_launcher_sha256": client["rollback_launcher_sha256"],
        "rollback_stop_script_path": client["rollback_stop_script_path"],
        "rollback_stop_script_sha256": client["rollback_stop_script_sha256"],
        "rollback_unit_artifact_path": client["rollback_unit_artifact_path"],
        "rollback_unit_sha256": client["rollback_unit_sha256"],
        "rollback_backend_image_sha256": client["rollback_backend_image_sha256"],
        "deployment_readback_verified": True, "rollback_readback_verified": True,
        "runtime_files_regular_no_symlink": True, "channel_connected": True,
        "v2_rpc_parity_verified": True, "uncertain_actions": 0,
    }


def manifest(commit="a" * 40):
    return {
        "schema_version": 2, "release_id": "ABIT-ORCH-21-fixture-12345678",
        "core_service": release.CORE_SERVICE, "ready_for_production": True,
        "worktree": {"head": commit, "dirty": False},
        "release_authorization": {
            "new_architecture_is_material_scope_change": True,
            "new_explicit_release_approval_required": True,
            "previous_codex_release_approval_reused": False,
        },
        "execution_architecture": {"AI_executor": "ABiTdot only", "fallback_cli": None},
        "native_governance_pr20_head": "2" * 40,
        "native_governance_pr22_head": "4" * 40,
        "native_erp_source": {
            "repository": "ABIT-LLC/AI_ERPNEXT", "repository_id": 1480614709,
            "merged_main": {"commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
                            "tree": release.CANONICAL_ERP_MERGED_MAIN_TREE},
            "pull_requests": {
                "pm_autonomous_pickup": {
                    "number": 17, "head_ref": "fix/pm-autonomous-pickup-20261117",
                    "head_sha": "2" * 40,
                },
                "governance_runtime_truth": {
                    "number": 19, "head_ref": "fix/governance-runtime-truth-20261121",
                    "head_sha": "4" * 40,
                },
            },
        },
        "native_erp_deployment": {
            "repository": "ABIT-LLC/AI_ERPNEXT", "repository_id": 1480614709,
            "app_commit": "4" * 40, "app_tree": "5" * 40,
            "merged_main_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            "merged_main_tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
            "merged_main_ancestor": True,
            "source_readback_sha256": "8" * 64,
            "artifact_sha256": "9" * 64,
            "ancestry_readback_sha256": "a" * 64,
            "pm_autonomous_pickup_ancestor": True,
            "governance_runtime_truth_ancestor": True,
        },
        "native_erp_site_id": "erp-fixture",
        "erp_channel_client": {
            "source_sha256": hashlib.sha256(CHANNEL_BYTES).hexdigest(),
            "remote_host_id": "erp-host-fixture", "remote_unit": "abit-erp-agentic-channel.service",
            "remote_path": "/srv/erp/channel-v2/erp_channel_client.py",
            "remote_owner_uid": 1000, "remote_owner_gid": 1000,
            "preimage_sha256": "6" * 64,
            "rollback_artifact_path": "/srv/erp/rollback/channel-client-preimage.py",
            "rollback_artifact_sha256": "6" * 64,
            "launcher_path": "/srv/erp/channel-v2/run_client.py",
            "launcher_sha256": "7863b8fd30b20322aae53b0b775bd61eec4708f7a4bd422c400836bb95f742e9",
            "stop_script_path": "/srv/erp/channel-v2/stop_client.py",
            "stop_script_sha256": "2ed0bca4b5064866f7b861a517af889ab89f6d0ec8e2e9ed58faa340ea21937d",
            "unit_path": "/etc/systemd/system/abit-erp-agentic-channel.service",
            "unit_sha256": "3" * 64,
            "backend_container_id": "4" * 64,
            "backend_image_sha256": "5" * 64,
            "protocol_version": 1,
            "channel_endpoint": "/api/v1/agentic/erp-channel",
            **CHANNEL_RPC_DIGESTS,
            "rollback_launcher_path": "/srv/erp/channel-v1/run_client.py",
            "rollback_launcher_sha256": "7" * 64,
            "rollback_stop_script_path": "/srv/erp/channel-v1/stop_client.py",
            "rollback_stop_script_sha256": "8" * 64,
            "rollback_unit_artifact_path": "/srv/erp/rollback/abit-erp-agentic-channel.service",
            "rollback_unit_sha256": "9" * 64,
            "rollback_backend_image_sha256": "a" * 64,
        },
        "files": [], "preserved_runtime_lineage": {"schema_version": 1, "modules": []},
    }



def v2_primary_identity():
    legacy = SOURCE.parents[2] / release.V2_SOURCE_PATHS["core_legacy_launcher"]
    return {
        "pid": 4312, "start_ticks": 987654321,
        "cmdline_sha256": hashlib.sha256(b"primary-cmdline").hexdigest(),
        "launcher_sha256": hashlib.sha256(legacy.read_bytes()).hexdigest(),
        "ledger_dev": 177, "ledger_ino": 1842,
    }


def v2_set_source_pin(staged, name, value):
    pattern = re.compile(r'^' + re.escape(name) + r' = [^\n]*$', re.M)
    assert len(pattern.findall(staged)) == 1, name
    return pattern.sub(lambda _: name + ' = ' + repr(value), staged, count=1)


def v2_source_bytes(label):
    if label == "erp_v1_host_guard":
        real = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
        staged = real.read_text()
        for name, candidate in (
                ("RELEASE_ID", "ABIT-ORCH-21-fixture-12345678"),
                ("ERP_SOURCE_COMMIT", "4" * 40),
                ("ERP_SOURCE_TREE", "5" * 40),
                ("CANDIDATE_BACKEND_IMAGE_SHA256", hashlib.sha256(
                    b"backend_worker-candidate").hexdigest()),
                ("OLD_BACKEND_IMAGE_SHA256", hashlib.sha256(
                    b"backend_worker-base").hexdigest())):
            pattern = re.compile(r'^' + name + r' = "[^"]+"$', re.M)
            staged, count = pattern.subn(name + ' = "' + candidate + '"', staged)
            assert count == 1, name
        return staged.encode()
    if label in {"erp_client", "erp_launcher", "erp_stop"}:
        real = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
        staged = real.read_text()
        pins = {
            "APPROVED_OWNER_ID": "owner-fixture",
            "APPROVED_ROUTE_EPOCH": 2,
            **({"APPROVED_TARGET_ID": "target-fixture",
                "APPROVED_CONFIG_PATH": "/srv/erp/channel-v2-separate/config.json",
                "APPROVED_CONTROL_TOKEN_PATH": "/srv/erp/channel-v2-separate/control-token"}
               if label != "erp_stop" else {}),
            **({"APPROVED_POST_JOURNAL_PATH":
                "/var/lib/abit-erp-agentic-channel-v2/post.sqlite"}
               if label == "erp_client" else {}),
            **({"APPROVED_CLIENT_PATH":
                "/srv/erp/channel-v2-separate/erp_channel_client_v2.py"}
               if label == "erp_launcher" else {}),
        }
        for name, value in pins.items():
            staged = v2_set_source_pin(staged, name, value)
        return staged.encode()
    if label == "operator_transport":
        real = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
        staged = real.read_text()
        assert staged.count("CORE_OWNER_UID = 999") == 1
        staged = staged.replace("CORE_OWNER_UID = 999",
                                "CORE_OWNER_UID = 1000", 1)
        installed = release._v2_source_literal(real, "CORE_INSTALLED_FILES")
        units = {"core_unit", "core_worker_unit"}
        assert len(installed) == 25 and units <= installed.keys()
        assert installed["core_sandbox_budget"][0].endswith("/utils/agentic_sandbox_budget.py")
        assert all(uid == (0 if label in units else 999)
                   for label, (_, uid) in installed.items())
        assert staged.count(", 999)") == 23
        return staged.replace(", 999)", ", 1000)").encode()
    if label == "core_operator":
        real = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
        staged = real.read_text()
        pins = {
            "APPROVED_LEDGER_PATH": release.V2_PRIVATE_CORE_DATA_DIR + "/agentic-governance.sqlite",
            "APPROVED_OWNER_UID": 1000,
            "APPROVED_OWNER_ID": "owner-fixture",
            "APPROVED_TARGET_ID": "target-fixture",
            "APPROVED_CONNECTION_HASH": hashlib.sha256(b"connection").hexdigest(),
            "APPROVED_KEY_SHA256": V2_SIGNING_PUBLIC_SHA256,
            "APPROVED_HELD_EPOCH": 1,
            "APPROVED_FINAL_EPOCH": 2,
            "APPROVED_RELEASE_ID": "ABIT-ORCH-21-fixture-12345678",
            "APPROVED_OLD_LEDGER_PATH": "/srv/abit/old-data/agentic-governance.sqlite",
        }
        for name, value in pins.items():
            staged = v2_set_source_pin(staged, name, value)
        return staged.encode()
    if label == "core_erp_runtime":
        return ("from pathlib import Path\nV2_CONTROL_FILE = Path('" +
                release.V2_WSS_CONTROL_FILE + "')\n").encode()
    sha = lambda name: hashlib.sha256(name.encode()).hexdigest()
    if label == "core_app":
        return (f"""from pathlib import Path
APPROVED_LEDGER_PATH = Path('{release.V2_PRIVATE_CORE_DATA_DIR}/agentic-governance.sqlite')
APPROVED_WEBUI_DATABASE_URL = 'sqlite:///{release.V2_PRIVATE_CORE_DATA_DIR}/webui.db'
APPROVED_CONTROL_TOKEN_FILE = Path('{release.V2_RELAY_CONTROL_FILE}')
APPROVED_ERP_CONFIG_FILE = Path('/srv/abit/config/erp-v2.json')
APPROVED_OWNER_UID = 1000
APPROVED_OLD_PRIMARY_IDENTITY = {v2_primary_identity()!r}
PRIVATE_WORKER_SCHEMA_ENABLED = True
OWNER_WORKER_ENABLED = True
EMBEDDED_WORKER_ENABLED = False
EVENT_PATH = '/events/v2'
EVENT_RECEIPT_PATH = '/events/v2/receipt'
""").encode()
    if label == "core_gateway":
        return (f"""from pathlib import Path
V2_TARGET_ID = 'target-fixture'
V2_EVENT_RECEIPT_PATH = '/events/v2/receipt'
V2_EVENT_PROJECT_ID = 'PROJ-fixture'
V2_EVENT_OWNER_ID = 'owner-fixture'
V2_EVENT_SECRET_FILE = Path('/srv/abit/config/erp-event-v2-key')
V2_EVENT_SECRET_SHA256 = '{sha("event_secret_sha256")}'
V2_EVENT_OLD_LEDGER_PATH = Path('/srv/abit/old-data/agentic-governance.sqlite')
V2_SIGNING_KEY_FILE = Path('/srv/abit/config/owner-signing-key')
V2_SIGNING_KEY_SHA256 = '{V2_SIGNING_PUBLIC_SHA256}'
V2_EDGE_KEY_FILE = Path('/srv/abit/config/edge-secret')
V2_EDGE_KEY_SHA256 = '{sha("edge_secret_sha256")}'
V2_TRUST_OWNER_UID = 1000
V2_RECEIPT_READ_TOKEN_FILE = Path('/srv/abit/config/receipt-token')
V2_RECEIPT_READ_TOKEN_SHA256 = '{sha("receipt_read_token_sha256")}'
""").encode()
    if label == "core_primary":
        return (f"""from pathlib import Path
PUBLIC_TRUST_FILE = Path('/srv/abit/config/owner-public.json')
PUBLIC_TARGET_ID = 'target-fixture'
PUBLIC_KEY_SHA256 = '{V2_SIGNING_PUBLIC_SHA256}'
RECEIPT_READ_TOKEN_FILE = Path('/srv/abit/config/receipt-token')
RECEIPT_READ_TOKEN_SHA256 = '{sha("receipt_read_token_sha256")}'
""").encode()
    if label == "core_relay_scope":
        return b"""import os
async def require_relay_scope(row, packet, owner_id):
    version = configured_protocol()
    if os.getenv('ABIT_CORE_STARTUP_PROFILE') == 'owner_route_only' and version != 2:
        raise _unavailable()
    relay_account_for_owner()
    _credentials()
    checked_pair()
"""
    real = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
    if real.is_file():
        return real.read_bytes()
    return ("v2 source " + label + "\n").encode()




# Public historical request fields and public guard source only; no key or token.
HISTORICAL_COMPLETION_REQUEST_15 = json.loads(r'''{"completion_command_id":"ORCH21-ERP-COMPLETE-20261205-05","frontend_container_id":"3661059ffdcea78d0d82f92a047c516db0dcfd5ae9b86bb9e21a79e9d0c89a1b","original_stage_command_id":"ORCH21-ERP-STAGE-20261205-03","prior_recovery_approval_sha256":"2fc305f457ece06a6bc14021b2ebe7d6ccdbba0e688fba3186d4b4e70633874f","prior_recovery_command_id":"ORCH21-ERP-RECOVER-20261205-04","prior_recovery_held_receipt_sha256":"1230d2a7c4da8ccdea0e751a13a22e87fa01033f8bdea5301615f1b763547042","prior_recovery_host_journal_sha256":"24e9cfbc321a4eaa1c6bad2fd413a4a0de908fc5d3de58e4bea86fe9ab60322d","prior_recovery_intent_sha256":"856eb352c9cfff370093750c14a6ec194b395bda3ca8f23d33c61ee03c6b1089","prior_recovery_manifest_sha256":"a0686f4a53cbfa32ae30f00681f293b9d56f79a13b8254bab14052a31466af09","prior_recovery_request":{"authorization_expires_at_unix":1796483914,"authorization_sha256":"2fc305f457ece06a6bc14021b2ebe7d6ccdbba0e688fba3186d4b4e70633874f","guard_candidate_base64":"IiIiR3VhcmQgdGhlIHYxIEVSUCBjaGFubmVsIGFmdGVyIHRoZSBPUkNILTIxIGVpZ2h0LWNvbnRhaW5lciBpbWFnZSBzd2l0Y2guCgpUaGlzIGlzIGEgaGVsZCBjYW5kaWRhdGUuIEl0IHJlcGxhY2VzIG9ubHkgdGhlIG9sZCB1bml0J3MgRXhlY1N0YXJ0UHJlIGFmdGVyCnRoZSBvbmUtc2hvdCBndWVzdCBvcGVyYXRvciBjb25maXJtcyB0aGUgZXhhY3QgcmV0YWluZWQgb3JpZ2luYWxzIGFuZCBuZXcKaW1hZ2VzLiBJdCBwcmVzZXJ2ZXMgdGhlIG5hdGl2ZSBwcml2YXRlIHJ1bnRpbWUncyBmdWxsIDIwNi1maWxlIHByb29mLgoiIiIKZnJvbSBfX2Z1dHVyZV9fIGltcG9ydCBhbm5vdGF0aW9ucwoKaW1wb3J0IGhhc2hsaWIKaW1wb3J0IGpzb24KaW1wb3J0IG9zCmZyb20gcGF0aGxpYiBpbXBvcnQgUGF0aAppbXBvcnQgcmUKaW1wb3J0IHNvY2tldAppbXBvcnQgc3RhdAppbXBvcnQgc3VicHJvY2VzcwoKUkVMRUFTRV9JRCA9ICJBQklULU9SQ0gtMjEtMjAyNjEyMDUtdjItcjMiCkJBQ0tFTkRfTkFNRSA9ICJlcnBuZXh0LWFiaXQtYmFja2VuZC0xIgpTSVRFUyA9IFBhdGgoIi92YXIvbGliL2RvY2tlci92b2x1bWVzL2VycG5leHQtYWJpdF9zaXRlcy9fZGF0YSIpCkVSUF9TT1VSQ0VfQ09NTUlUID0gIjc3ODhiNTdmNTlkOTg2ZTk2YWFhZDc2YjY4MTNjZmQ1YzQ0NThjOTAiCkVSUF9TT1VSQ0VfVFJFRSA9ICI3NWFiYmViM2Y5NzNmZWJlMzY1YmJhY2M1MDk3OWNkZTY4ZDg2Zjk0IgpDQU5ESURBVEVfQkFDS0VORF9JTUFHRV9TSEEyNTYgPSAiZDhjOGM0ZjBhMGJlNjhjZWIzYjUzOGRiYzk3YzUzMzgyZjgzM2E2MDIwZDhjNzFiNWZlOGUzMzNhYWEzZjdkNSIKT0xEX0JBQ0tFTkRfSU1BR0VfU0hBMjU2ID0gIjY0ODVjZTA3YTg4ZGYyZDVmN2ZlZmUzNmZkM2IwYjYzMmM1MWY0ZDI5ZThlYjA0NDNlYWZkZDFiODAwMmNlYjQiClJVTlRJTUUgPSBTSVRFUyAvICJlcnAuYWJpdC5haS9wcml2YXRlL2FnZW50aWMtZ292ZXJuYW5jZS9jaGFubmVsLXJ1bnRpbWUvcG0tcGlja3VwLTE0MTdkYzQzLTIwMjYxMTE3LXYxIgpDT05UQUlORVJfUlVOVElNRSA9ICIvaG9tZS9mcmFwcGUvZnJhcHBlLWJlbmNoL3NpdGVzL2VycC5hYml0LmFpL3ByaXZhdGUvYWdlbnRpYy1nb3Zlcm5hbmNlL2NoYW5uZWwtcnVudGltZS9wbS1waWNrdXAtMTQxN2RjNDMtMjAyNjExMTctdjEiClVOSVQgPSBQYXRoKCIvZXRjL3N5c3RlbWQvc3lzdGVtL2FiaXQtZXJwLWFnZW50aWMtY2hhbm5lbC5zZXJ2aWNlIikKQ0xJRU5UX1NIQTI1NiA9ICIyODA5ZTEzMzQ4NGE0MGJmNDRjMjdjNTczZTUzNGNkMjMyMThlZDAxZWRmYjQxNzI1M2QxNTc1NjAxMDhkYzU1IgpMQVVOQ0hFUl9TSEEyNTYgPSAiNzg2M2I4ZmQzMGIyMDMyMmFhZTUzYjBiNzc1YmQ2MWVlYzQ3MDhmN2E0YmQ0MjJjNDAwODM2YmI5NWY3NDJlOSIKU1RPUF9TSEEyNTYgPSAiMmVkMGJjYTRiNTA2NDg2NmY3Yjg2MWE1MTdhZjg4OWFiODlmNmQwZWM4ZTJlOWVkNThmYWEzNDBlYTIxOTM3ZCIKTkFUSVZFX0dVQVJEX1NIQTI1NiA9ICJmMzJhNGNkOWI5YWNmMGJkMTYwZGI2YjgyNjA3NmJkMGNmNDEyNDUzN2Q5MDkzZWY1OGU4YjRhNWMyODk3MWYyIgpSVU5USU1FX01BTklGRVNUX1NIQTI1NiA9ICJjNWQ2Y2ZmODRiZmYyNDU3YzdmN2I3ZGM2MDE2NDlhNWQ0MWYzMjRmMWNhNzRlNjlkMTFiYjM0YTIxZmVhYjA2IgpPTERfQkFDS0VORF9JRCA9ICI0M2RlMTJkMzljYTJjODRmNDE1NTM2MDU3NTJiNzFhZmJmYzY4NjBhYmUwMGE2NjY3OTc4ZDA4ZDgzNDQ3YTA2IgpFWFBFQ1RFRF9QWVRIT04gPSAiL2hvbWUvZnJhcHBlL2ZyYXBwZS1iZW5jaC9lbnYvYmluL3B5dGhvbiIKRVhQRUNURURfR1VBUkRfUEFUSCA9ICIvdXNyL2xvY2FsL2xpYmV4ZWMvYWJpdC1lcnAtYWdlbnRpYy1jaGFubmVsL29yY2gyMV92MV9jYW5kaWRhdGVfZ3VhcmQucHkiCgoKZGVmIG5lZWQob2s6IGJvb2wsIGRldGFpbDogc3RyKSAtPiBOb25lOgogICAgaWYgbm90IG9rOgogICAgICAgIHJhaXNlIFJ1bnRpbWVFcnJvcihkZXRhaWwpCgoKZGVmIHNoYShwYXRoOiBQYXRoLCAqLCB1aWQ6IGludCwgbW9kZTogaW50LCBsaW1pdDogaW50KSAtPiBzdHI6CiAgICBpbmZvID0gcGF0aC5sc3RhdCgpCiAgICBuZWVkKHN0YXQuU19JU1JFRyhpbmZvLnN0X21vZGUpIGFuZCBpbmZvLnN0X3VpZCA9PSB1aWQKICAgICAgICAgYW5kIHN0YXQuU19JTU9ERShpbmZvLnN0X21vZGUpID09IG1vZGUgYW5kIGluZm8uc3RfbmxpbmsgPT0gMQogICAgICAgICBhbmQgMCA8IGluZm8uc3Rfc2l6ZSA8PSBsaW1pdCwgIkdVQVJEX0ZJTEVfSURFTlRJVFlfQ0hBTkdFRCIpCiAgICBmZCA9IG9zLm9wZW4ocGF0aCwgb3MuT19SRE9OTFkgfCBvcy5PX05PRk9MTE9XKQogICAgdHJ5OgogICAgICAgIGJlZm9yZSA9IG9zLmZzdGF0KGZkKQogICAgICAgIGggPSBoYXNobGliLnNoYTI1NigpCiAgICAgICAgd2hpbGUgVHJ1ZToKICAgICAgICAgICAgYmxvY2sgPSBvcy5yZWFkKGZkLCA2NTUzNikKICAgICAgICAgICAgaWYgbm90IGJsb2NrOgogICAgICAgICAgICAgICAgYnJlYWsKICAgICAgICAgICAgaC51cGRhdGUoYmxvY2spCiAgICAgICAgYWZ0ZXIgPSBvcy5mc3RhdChmZCkKICAgICAgICBuZWVkKGFsbChnZXRhdHRyKGJlZm9yZSwga2V5KSA9PSBnZXRhdHRyKGFmdGVyLCBrZXkpCiAgICAgICAgICAgICAgICAgZm9yIGtleSBpbiAoInN0X2RldiIsICJzdF9pbm8iLCAic3Rfc2l6ZSIsICJzdF9tdGltZV9ucyIpKSwKICAgICAgICAgICAgICJHVUFSRF9GSUxFX0NIQU5HRURfRFVSSU5HX1JFQUQiKQogICAgICAgIHJldHVybiBoLmhleGRpZ2VzdCgpCiAgICBmaW5hbGx5OgogICAgICAgIG9zLmNsb3NlKGZkKQoKCmRlZiBpbnNwZWN0X2NvbnRhaW5lcihpZGVudGl0eTogc3RyKSAtPiBkaWN0OgogICAgcmVzdWx0ID0gc3VicHJvY2Vzcy5ydW4oWyIvdXNyL2Jpbi9kb2NrZXIiLCAiaW5zcGVjdCIsIGlkZW50aXR5XSwKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGNhcHR1cmVfb3V0cHV0PVRydWUsIHRleHQ9VHJ1ZSwgdGltZW91dD0xNSwgY2hlY2s9RmFsc2UpCiAgICBuZWVkKHJlc3VsdC5yZXR1cm5jb2RlID09IDAgYW5kIG5vdCByZXN1bHQuc3RkZXJyCiAgICAgICAgIGFuZCAwIDwgbGVuKHJlc3VsdC5zdGRvdXQpIDw9IDI2MjE0NCwgIkdVRVNUX0RPQ0tFUl9SRUFEQkFDS19VTkFWQUlMQUJMRSIpCiAgICB2YWx1ZXMgPSBqc29uLmxvYWRzKHJlc3VsdC5zdGRvdXQpCiAgICBuZWVkKHR5cGUodmFsdWVzKSBpcyBsaXN0IGFuZCBsZW4odmFsdWVzKSA9PSAxIGFuZCB0eXBlKHZhbHVlc1swXSkgaXMgZGljdCwKICAgICAgICAgIkdVRVNUX0RPQ0tFUl9SRUFEQkFDS19DSEFOR0VEIikKICAgIHJldHVybiB2YWx1ZXNbMF0KCgpkZWYgcmVhZF9iYWNrZW5kKCkgLT4gZGljdDoKICAgIG5lZWQoc29ja2V0LmdldGhvc3RuYW1lKCkgPT0gIlVCVU5UVS1DT0RFWCIsICJHVUVTVF9IT1NUX0lERU5USVRZX0NIQU5HRUQiKQogICAgY3VycmVudCA9IGluc3BlY3RfY29udGFpbmVyKEJBQ0tFTkRfTkFNRSkKICAgIG9yaWdpbmFsID0gaW5zcGVjdF9jb250YWluZXIoT0xEX0JBQ0tFTkRfSUQpCiAgICBsYWJlbHMgPSBjdXJyZW50LmdldCgiQ29uZmlnIiwge30pLmdldCgiTGFiZWxzIikgb3Ige30KICAgIGNhbmRpZGF0ZV9pZCA9IGN1cnJlbnQuZ2V0KCJJZCIpCiAgICBuZWVkKHR5cGUoY2FuZGlkYXRlX2lkKSBpcyBzdHIKICAgICAgICAgYW5kIHJlLmZ1bGxtYXRjaChyIlswLTlhLWZdezY0fSIsIGNhbmRpZGF0ZV9pZCkgaXMgbm90IE5vbmUKICAgICAgICAgYW5kIGNhbmRpZGF0ZV9pZCAhPSBPTERfQkFDS0VORF9JRAogICAgICAgICBhbmQgY3VycmVudC5nZXQoIk5hbWUiKSA9PSAiLyIgKyBCQUNLRU5EX05BTUUKICAgICAgICAgYW5kIGN1cnJlbnQuZ2V0KCJJbWFnZSIpID09ICJzaGEyNTY6IiArIENBTkRJREFURV9CQUNLRU5EX0lNQUdFX1NIQTI1NgogICAgICAgICBhbmQgY3VycmVudC5nZXQoIlN0YXRlIiwge30pLmdldCgiUnVubmluZyIpIGlzIFRydWUKICAgICAgICAgYW5kIGxhYmVscy5nZXQoIm9yZy5hYml0Lm9yY2gyMS5lcnAucmVsZWFzZV9pZCIpID09IFJFTEVBU0VfSUQKICAgICAgICAgYW5kIGxhYmVscy5nZXQoIm9yZy5hYml0Lm9yY2gyMS5lcnAuc291cmNlX2NvbW1pdCIpID09IEVSUF9TT1VSQ0VfQ09NTUlUCiAgICAgICAgIGFuZCBsYWJlbHMuZ2V0KCJvcmcuYWJpdC5vcmNoMjEuZXJwLnNvdXJjZV90cmVlIikgPT0gRVJQX1NPVVJDRV9UUkVFCiAgICAgICAgIGFuZCBsYWJlbHMuZ2V0KCJvcmcuYWJpdC5vcmNoMjEuZXJwLnJvbGUiKSA9PSAiYmFja2VuZC13b3JrZXIiLAogICAgICAgICAiR1VFU1RfQkFDS0VORF9JREVOVElUWV9DSEFOR0VEIikKICAgIG5lZWQob3JpZ2luYWwuZ2V0KCJJZCIpID09IE9MRF9CQUNLRU5EX0lECiAgICAgICAgIGFuZCBvcmlnaW5hbC5nZXQoIk5hbWUiKSAhPSAiLyIgKyBCQUNLRU5EX05BTUUKICAgICAgICAgYW5kIG9yaWdpbmFsLmdldCgiSW1hZ2UiKSA9PSAic2hhMjU2OiIgKyBPTERfQkFDS0VORF9JTUFHRV9TSEEyNTYKICAgICAgICAgYW5kIG9yaWdpbmFsLmdldCgiU3RhdGUiLCB7fSkuZ2V0KCJSdW5uaW5nIikgaXMgRmFsc2UsCiAgICAgICAgICJQUkVTRVJWRURfQkFDS0VORF9JREVOVElUWV9DSEFOR0VEIikKICAgIHJldHVybiB7ImlkIjogY2FuZGlkYXRlX2lkLCAiaW1hZ2UiOiBjdXJyZW50WyJJbWFnZSJdfQoKCmRlZiB2ZXJpZnlfdW5pdChiYWNrZW5kX2lkOiBzdHIpIC0+IE5vbmU6CiAgICBpbmZvID0gVU5JVC5sc3RhdCgpCiAgICBuZWVkKHN0YXQuU19JU1JFRyhpbmZvLnN0X21vZGUpIGFuZCBpbmZvLnN0X3VpZCA9PSAwCiAgICAgICAgIGFuZCBzdGF0LlNfSU1PREUoaW5mby5zdF9tb2RlKSA9PSAwbzY0NCwgIlYxX1VOSVRfQ0hBTkdFRCIpCiAgICB0ZXh0ID0gVU5JVC5yZWFkX3RleHQoKQogICAgbmVlZChPTERfQkFDS0VORF9JRCBub3QgaW4gdGV4dCBhbmQgdGV4dC5jb3VudChiYWNrZW5kX2lkKSA9PSAyLAogICAgICAgICAiVjFfVU5JVF9CQUNLRU5EX0NIQU5HRUQiKQogICAgbGluZXMgPSB0ZXh0LnNwbGl0bGluZXMoKQogICAgZXhwZWN0ZWQgPSB7CiAgICAgICAgIkV4ZWNTdGFydFByZT0vdXNyL2Jpbi9weXRob24zIC1CICIgKyBFWFBFQ1RFRF9HVUFSRF9QQVRILAogICAgICAgICJFeGVjU3RhcnQ9L3Vzci9iaW4vZG9ja2VyIGV4ZWMgLS11c2VyIGZyYXBwZSAtLXdvcmtkaXIgL2hvbWUvZnJhcHBlL2ZyYXBwZS1iZW5jaCAiCiAgICAgICAgKyBiYWNrZW5kX2lkICsgIiAiICsgRVhQRUNURURfUFlUSE9OICsgIiAtSSAtUyAtQiAiCiAgICAgICAgKyBDT05UQUlORVJfUlVOVElNRSArICIvcnVuX2NsaWVudC5weSIsCiAgICAgICAgIkV4ZWNTdG9wPS91c3IvYmluL2RvY2tlciBleGVjIC0tdXNlciBmcmFwcGUgLS13b3JrZGlyIC9ob21lL2ZyYXBwZS9mcmFwcGUtYmVuY2ggIgogICAgICAgICsgYmFja2VuZF9pZCArICIgIiArIEVYUEVDVEVEX1BZVEhPTiArICIgLUkgLVMgLUIgIgogICAgICAgICsgQ09OVEFJTkVSX1JVTlRJTUUgKyAiL3N0b3BfY2xpZW50LnB5IiwKICAgICAgICAiTm9OZXdQcml2aWxlZ2VzPXRydWUiLCAiUHJvdGVjdFN5c3RlbT1zdHJpY3QiLCAiUHJvdGVjdEhvbWU9dHJ1ZSIsICJQcml2YXRlVG1wPXRydWUiLAogICAgICAgICJLaWxsTW9kZT1jb250cm9sLWdyb3VwIiwgIlVNYXNrPTAwNzciLAogICAgfQogICAgbmVlZChleHBlY3RlZCA8PSBzZXQobGluZXMpCiAgICAgICAgIGFuZCBzdW0oeC5zdGFydHN3aXRoKCJFeGVjU3RhcnQ9IikgZm9yIHggaW4gbGluZXMpID09IDEKICAgICAgICAgYW5kIHN1bSh4LnN0YXJ0c3dpdGgoIkV4ZWNTdGFydFByZT0iKSBmb3IgeCBpbiBsaW5lcykgPT0gMQogICAgICAgICBhbmQgc3VtKHguc3RhcnRzd2l0aCgiRXhlY1N0b3A9IikgZm9yIHggaW4gbGluZXMpID09IDEsCiAgICAgICAgICJWMV9VTklUX1BPTElDWV9DSEFOR0VEIikKICAgIHJlc3VsdCA9IHN1YnByb2Nlc3MucnVuKAogICAgICAgIFsiL3Vzci9iaW4vc3lzdGVtY3RsIiwgInNob3ciLCAiLXAiLCAiRnJhZ21lbnRQYXRoIiwKICAgICAgICAgIi1wIiwgIkRyb3BJblBhdGhzIiwgIi0tbm8tcGFnZXIiLCAiYWJpdC1lcnAtYWdlbnRpYy1jaGFubmVsLnNlcnZpY2UiXSwKICAgICAgICBjYXB0dXJlX291dHB1dD1UcnVlLCB0ZXh0PVRydWUsIHRpbWVvdXQ9NSwgY2hlY2s9RmFsc2UpCiAgICBmaWVsZHMgPSBkaWN0KGxpbmUuc3BsaXQoIj0iLCAxKSBmb3IgbGluZSBpbiByZXN1bHQuc3Rkb3V0LnNwbGl0bGluZXMoKQogICAgICAgICAgICAgICAgICBpZiBsaW5lLmNvdW50KCI9IikgPT0gMSkKICAgIG5lZWQocmVzdWx0LnJldHVybmNvZGUgPT0gMCBhbmQgbm90IHJlc3VsdC5zdGRlcnIKICAgICAgICAgYW5kIGZpZWxkcyA9PSB7IkZyYWdtZW50UGF0aCI6IHN0cihVTklUKSwgIkRyb3BJblBhdGhzIjogIiJ9LAogICAgICAgICAiVjFfRUZGRUNUSVZFX1VOSVRfQ0hBTkdFRCIpCgoKZGVmIHZlcmlmeV9uYXRpdmVfcnVudGltZShiYWNrZW5kX2lkOiBzdHIpIC0+IGRpY3Q6CiAgICBwaW5zID0gewogICAgICAgICJlcnBfY2hhbm5lbF9jbGllbnQucHkiOiBDTElFTlRfU0hBMjU2LAogICAgICAgICJydW5fY2xpZW50LnB5IjogTEFVTkNIRVJfU0hBMjU2LAogICAgICAgICJzdG9wX2NsaWVudC5weSI6IFNUT1BfU0hBMjU2LAogICAgICAgICJuYXRpdmVfZ3VhcmQucHkiOiBOQVRJVkVfR1VBUkRfU0hBMjU2LAogICAgICAgICJydW50aW1lLWZpbGUtbWFuaWZlc3QuanNvbiI6IFJVTlRJTUVfTUFOSUZFU1RfU0hBMjU2LAogICAgfQogICAgZm9yIG5hbWUsIGRpZ2VzdCBpbiBwaW5zLml0ZW1zKCk6CiAgICAgICAgbmVlZChzaGEoUlVOVElNRSAvIG5hbWUsIHVpZD0xMDAwLCBtb2RlPTBvNjAwLCBsaW1pdD0xMDBfMDAwKQogICAgICAgICAgICAgPT0gZGlnZXN0LCAiVjFfTkFUSVZFX1JVTlRJTUVfQ0hBTkdFRCIpCiAgICBjbWQgPSBbIi91c3IvYmluL2RvY2tlciIsICJleGVjIiwgIi0tdXNlciIsICJmcmFwcGUiLAogICAgICAgICAgICItLXdvcmtkaXIiLCAiL2hvbWUvZnJhcHBlL2ZyYXBwZS1iZW5jaCIsIGJhY2tlbmRfaWQsCiAgICAgICAgICAgRVhQRUNURURfUFlUSE9OLCAiLUkiLCAiLVMiLCAiLUIiLAogICAgICAgICAgIENPTlRBSU5FUl9SVU5USU1FICsgIi9uYXRpdmVfZ3VhcmQucHkiLCBSVU5USU1FX01BTklGRVNUX1NIQTI1Nl0KICAgIHJlc3VsdCA9IHN1YnByb2Nlc3MucnVuKGNtZCwgY2FwdHVyZV9vdXRwdXQ9VHJ1ZSwgdGltZW91dD00NSwgY2hlY2s9RmFsc2UpCiAgICBuZWVkKHJlc3VsdC5yZXR1cm5jb2RlID09IDAgYW5kIG5vdCByZXN1bHQuc3RkZXJyCiAgICAgICAgIGFuZCAwIDwgbGVuKHJlc3VsdC5zdGRvdXQpIDw9IDQwOTYsICJWMV9OQVRJVkVfUFJPT0ZfVU5BVkFJTEFCTEUiKQogICAgcHJvb2YgPSBqc29uLmxvYWRzKHJlc3VsdC5zdGRvdXQpCiAgICBuZWVkKHByb29mLmdldCgibmF0aXZlX3J1bnRpbWVfdmVyaWZpZWQiKSBpcyBUcnVlCiAgICAgICAgIGFuZCBwcm9vZi5nZXQoInJ1bnRpbWVfdHJlZV9tYW5pZmVzdF9zaGEyNTYiKSA9PSBSVU5USU1FX01BTklGRVNUX1NIQTI1NgogICAgICAgICBhbmQgcHJvb2YuZ2V0KCJmaXhlZF9jbGllbnRfc2hhMjU2IikgPT0gQ0xJRU5UX1NIQTI1NgogICAgICAgICBhbmQgcHJvb2YuZ2V0KCJwcml2YXRlX2ZpbGVzX3ZlcmlmaWVkIikgPT0gMjA2LAogICAgICAgICAiVjFfTkFUSVZFX1BST09GX0NIQU5HRUQiKQogICAgcmV0dXJuIHByb29mCgoKZGVmIG1haW4oKSAtPiBOb25lOgogICAgbmVlZChvcy5nZXRldWlkKCkgPT0gMCwgIlYxX0dVQVJEX1JPT1RfUkVRVUlSRUQiKQogICAgYmFja2VuZCA9IHJlYWRfYmFja2VuZCgpCiAgICB2ZXJpZnlfdW5pdChiYWNrZW5kWyJpZCJdKQogICAgcHJvb2YgPSB2ZXJpZnlfbmF0aXZlX3J1bnRpbWUoYmFja2VuZFsiaWQiXSkKICAgIHByaW50KGpzb24uZHVtcHMoeyJob3N0X3ZlcmlmaWVkIjogVHJ1ZSwgInJlbGVhc2VfaWQiOiBSRUxFQVNFX0lELAogICAgICAgICAgICAgICAgICAgICAgImJhY2tlbmRfaWQiOiBiYWNrZW5kWyJpZCJdLAogICAgICAgICAgICAgICAgICAgICAgImJhY2tlbmRfaW1hZ2UiOiBiYWNrZW5kWyJpbWFnZSJdLAogICAgICAgICAgICAgICAgICAgICAgIm5hdGl2ZV9ydW50aW1lX3ZlcmlmaWVkIjogVHJ1ZSwKICAgICAgICAgICAgICAgICAgICAgICJwcml2YXRlX2ZpbGVzX3ZlcmlmaWVkIjogcHJvb2ZbInByaXZhdGVfZmlsZXNfdmVyaWZpZWQiXX0sCiAgICAgICAgICAgICAgICAgICAgIHNvcnRfa2V5cz1UcnVlKSkKCgppZiBfX25hbWVfXyA9PSAiX19tYWluX18iOgogICAgdHJ5OgogICAgICAgIG1haW4oKQogICAgZXhjZXB0IEV4Y2VwdGlvbiBhcyBlcnJvcjoKICAgICAgICBwcmludChqc29uLmR1bXBzKHsiY2hhbm5lbF9zZXJ2aWNlX2d1YXJkIjogImhlbGQiLAogICAgICAgICAgICAgICAgICAgICAgICAgICJlcnJvcl90eXBlIjogdHlwZShlcnJvcikuX19uYW1lX199LCBzb3J0X2tleXM9VHJ1ZSkpCiAgICAgICAgcmFpc2UgU3lzdGVtRXhpdCg3OCkK","guard_candidate_sha256":"cdf4476c15cdfa62473b696f815e456e646c70a3870a9c16f8f78d807558fb0e","guard_preimage_sha256":"a22bd9e2852623b43d63ce52d2df1e3c5b3814fd32042999dbdfd73c676459dd","original_command_id":"ORCH21-ERP-STAGE-20261205-03","original_guest_manifest_sha256":"27807c6d2021f140b3cb8625bf08b40c35be4756e4c75ee517dd5e6ee3fd1ce0","original_install_intent_sha256":"f6d536c2eb82c2b57840387063e82b3aadf899716aaeab5c9a7d8c30f3a58ae0","original_operator_sha256":"9c3459c1f923224cc766c28d2ddb8fec0248b5d7156aaecf57f3dbd9ab3cc1b6","original_stage_intent_sha256":"f0bfc57eab404cb86e5409f6a1123d4fd60a4894af5184c5674a45758df7af79","recovery_command_id":"ORCH21-ERP-RECOVER-20261205-04","release_id":"ABIT-ORCH-21-20261205-v2-r3","schema":"abit.orch21.erp-postmigration-recovery-request.v1","terminal_evidence_sha256":"977e5ad47983f1b9b6bdd22f9767aedbbd8abc7a87ae9f25b6e320da56a6da83"},"prior_recovery_request_sha256":"d95e043aefa9c14f2876ac48786c34f593b5c925df0f2fd3dc7057409168457e","recovery_operator_sha256":"01af29acaa34c99b3f1bc1caf3344e4b60479da55f15d6fdec4fe9b1a2f07e5c","release_id":"ABIT-ORCH-21-20261205-v2-r3","schema":"abit.orch21.erp-postmigration-completion.request.v1","terminal_evidence_sha256":"7ef673584b29fa4852a74b6a21ad702b3ba9671d557f9e8ae974396596d80e18"}''')


def completed_request_fixture(stage_release_id=None):
    request = copy.deepcopy(HISTORICAL_COMPLETION_REQUEST_15)
    request.update(
        authorization_sha256="6adddb3a4e3ce570a1f89c1a0d7ae4864647bb15f781465d965a469bb142f871",
        authorization_expires_at_unix=1796490464)
    if stage_release_id is not None:
        request["release_id"] = stage_release_id
        request["prior_recovery_request"]["release_id"] = stage_release_id
        request["prior_recovery_request_sha256"] = release.sha256_bytes(
            release.canonical_json(request["prior_recovery_request"]))
    return request


def completed_liveness_fixture(authority):
    return {
        "authenticated_identity": {
            "ready": True, "status_code": 200, "site": authority["site_id"],
            "service_user": "ai-developer@abitcons.com", "native_uid": 1000,
            "response_sha256": "a" * 64,
        },
        "native_governance": {
            "site_id": authority["site_id"], "deployed_app_commit": authority["deployed_app_commit"],
            "queue_name": "agentic-governance", "queue_timeout_seconds": 600,
            "request_queue_registered": True, "worker_count": 1,
            "worker_subscription_verified": True, "worker_heartbeat_verified": True,
            "worker_observed_at_unix": int(time.time()),
            "queue_config_sha256": "b" * 64, "worker_readback_sha256": "c" * 64,
        },
    }


def completed_erp_baseline_fixture(value):
    """Synthetic isolated evidence; never an operational attestation."""
    plan = value["owner_route_v2"]
    h = lambda item: hashlib.sha256(item.encode()).hexdigest()
    roles = {
        role: {"id": h("completed-" + role), "running": True,
               "image": "sha256:" + item["candidate_image_sha256"],
               "config_sha256": h("config-" + role), "host_sha256": h("host-" + role),
               "mounts": [], "network": "erpnext-abit_default"}
        for role, item in plan["containers"].items()
    }
    baseline = {
        "container_roles": roles,
        "image_roles": {role: {"tag": "fixture-" + role,
            "guest_image_id": "sha256:" + item["candidate_sha256"],
            "config_sha256": h("image-config-" + role), "rootfs_sha256": h("root-" + role)}
            for role, item in plan["images"].items()},
        "retained_original_app_containers": {
            role: {**roles[role], "id": plan["containers"][role]["preimage_id"], "running": False}
            for role in ("backend", "agentic_governance_worker", "scheduler", "frontend")},
        "metadata_preservation": {
            "status": "verified", "protected_row_count": 79,
            **{key: True for key in ("export_files_verified", "temporary_exports_removed",
                "runtime_source_inventory_verified", "sidebar_classification_retained",
                "orphan_scope_verified")}},
        "source_inventory": {
            "source_file_count": 269, "cache_policy": "forbid",
            "role_readbacks": {role: {} for role in
                ("backend", "agentic_governance_worker", "scheduler", "frontend")}},
        "native_runtime": {"native_runtime_verified": True},
        "site_config_sha256": {site: h(site) for site in ("erp.abit.ai", "megabuild.abit.ai")},
        "legacy_unit_files_sha256": {unit: h(unit) for unit in (
            "abit-erp-agentic-channel.service", "erp-abit-queue-default.service",
            "erp-abit-queue-short-long.service", "erp-abit-queue-webhook-a.service",
            "erp-abit-queue-webhook-b.service")},
        "guard_backup": {"fixture": True},
        "lineage_sha256": {
            "operator": plan["guest"]["operator_sha256"],
            "guest_manifest": plan["guest"]["operator_manifest_sha256"],
            **{name: h(name) for name in
               ("stage_intent", "install_intent", "recovery_intent", "completion_intent")}},
    }
    request = completed_request_fixture(plan["guest"]["erp_stage_release_id"])
    return {
        "schema": "abit.orch21.completed-erp-baseline.v1",
        "rollback_policy": "retain_verified_completed_erp",
        "release_id": value["release_id"], "erp_stage_release_id": plan["guest"]["erp_stage_release_id"],
        "site_id": value["native_erp_site_id"],
        "deployed_app_commit": value["native_erp_deployment"]["app_commit"],
        "guest_manifest_sha256": plan["guest"]["operator_manifest_sha256"],
        "guest_operator_sha256": plan["guest"]["operator_sha256"],
        "probe_source_sha256": plan["source_sha256"]["erp_completed_baseline"],
        "completion_operator_sha256": plan["source_sha256"]["erp_completion_operator"],
        "recovery_operator_sha256": plan["source_sha256"]["erp_recovery_operator"],
        "completion_request": request,
        "completion_request_sha256": release.sha256_bytes(release.canonical_json(request)),
        "history": {name: {"name": name + ".fixture.json", "sha256": h(name)} for name in (
            "stage_manifest", "stage_host_journal", "recovery_host_journal",
            "completion_host_journal", "reconciliation_result", "normalization_certificate")},
        "baseline": baseline,
        "baseline_sha256": release.sha256_bytes(release.canonical_json(baseline)),
        "observed_at_unix": int(time.time()),
    }

def v2_manifest():
    value = manifest()
    for legacy_key in ("files", "runtime_root", "preserved_runtime_lineage"):
        value.pop(legacy_key, None)
    value["execution_architecture"]["owner_route_protocol"] = 2
    value["execution_architecture"]["release_signoff_mode"] = "owner_delegated_single_operator"
    value["execution_architecture"]["independent_qa"] = None
    source_hashes = {label: hashlib.sha256(v2_source_bytes(label)).hexdigest()
                     for label in release.V2_SOURCE_PATHS}
    value["release_authorization"]["signoff_policy"] = {
        "mode": "owner_delegated_single_operator",
        "operator_id": release.DELEGATED_V2_OPERATOR_ID,
        "delegation_source_sha256": source_hashes["signoff_delegation"],
        "independent_human_review_claimed": False,
        "runtime_guard_waiver_allowed": False,
    }
    image_roles = release.V2_ERP_IMAGE_ROLES
    images = {}
    for role in image_roles:
        base = hashlib.sha256((role + "-base").encode()).hexdigest()
        images[role] = {
            "base_sha256": base,
            "candidate_sha256": hashlib.sha256((role + "-candidate").encode()).hexdigest(),
            "artifact_path": "/srv/erp/artifacts/" + role + "-candidate.tar",
            "artifact_sha256": hashlib.sha256((role + "-artifact").encode()).hexdigest(),
            "rollback_sha256": base,
            "rollback_artifact_path": "/srv/erp/artifacts/" + role + "-rollback.tar",
            "rollback_artifact_sha256": hashlib.sha256((role + "-rollback").encode()).hexdigest(),
        }
    image_for_role = {"backend": "backend_worker",
                      "agentic_governance_worker": "backend_worker",
                      "scheduler": "scheduler", "frontend": "frontend"}
    containers = {}
    for role in release.V2_ERP_CONTAINER_ROLES:
        image = images.get(image_for_role.get(role))
        ancillary = hashlib.sha256((role + "-image").encode()).hexdigest()
        containers[role] = {
            "preimage_id": hashlib.sha256((role + "-id").encode()).hexdigest(),
            "preimage_image_sha256": image["base_sha256"] if image else ancillary,
            "candidate_image_sha256": image["candidate_sha256"] if image else ancillary,
            "rollback_image_sha256": image["rollback_sha256"] if image else ancillary,
            "preserved": image is None,
        }
    containers["backend"]["preimage_id"] = (
        "43de12d39ca2c84f41553605752b71afbfc6860abe00a6667978d08d83447a06")
    value["owner_route_v2"] = {
        "source_sha256": source_hashes,
        "core": {
            "owner_id": "owner-fixture", "target_id": "target-fixture",
            "connection_hash": hashlib.sha256(b"connection").hexdigest(),
            "route_epoch": 2, "held_route_epoch": 1,
            "startup_profile": "owner_route_only",
            "service": "abit-ai-owner-route-v2.service",
            "operator_helper_path": "/srv/abit-dev-linux/abit-ai/deployment/owner-route-v2-core-operator.py",
            "worker_service": "abit-ai-owner-worker-v2.service",
            "primary_service": release.CORE_SERVICE, "primary_preserved": True,
            "primary_lease_snapshot_sha256": hashlib.sha256(b"leases").hexdigest(),
            "owner_uid": 1000, "ledger_path": release.V2_PRIVATE_CORE_DATA_DIR + "/agentic-governance.sqlite",
            "webui_database_url": "sqlite:///" + release.V2_PRIVATE_CORE_DATA_DIR + "/webui.db",
            "private_webui_db_path": release.V2_PRIVATE_CORE_DATA_DIR + "/webui.db",
            "old_primary_webui_db_path": "/srv/abit/old-data/webui.db",
            "private_webui_db_backup_sha256": hashlib.sha256(
                b"private webui backup").hexdigest(),
            "private_webui_db_restore_probe_sha256": hashlib.sha256(
                b"private webui restore probe").hexdigest(),
            "control_token_path": release.V2_RELAY_CONTROL_FILE,
            "erp_v2_control_token_path": release.V2_WSS_CONTROL_FILE,
            "event_project_id": "PROJ-fixture",
            "event_route_path": "/api/v1/agentic/events/v2",
            "event_secret_path": "/srv/abit/config/erp-event-v2-key",
            "event_secret_sha256": hashlib.sha256(b"event_secret_sha256").hexdigest(),
            "old_ledger_path": "/srv/abit/old-data/agentic-governance.sqlite",
            "old_primary_identity": v2_primary_identity(),
            "erp_config_path": "/srv/abit/config/erp-v2.json",
            "signing_key_path": "/srv/abit/config/owner-signing-key",
            "edge_key_path": "/srv/abit/config/edge-secret",
            "receipt_token_path": "/srv/abit/config/receipt-token",
            "public_trust_path": "/srv/abit/config/owner-public.json",
            "listen_host": "127.0.0.1", "listen_port": 8891,
            "http_loopback_only": True, "dedicated_worker": True,
            "trust": {name: hashlib.sha256(name.encode()).hexdigest() for name in (
                "signing_public_sha256", "edge_secret_sha256",
                "receipt_read_token_sha256", "primary_public_pin_sha256",
                "relay_control_token_sha256")},
        },
        "guest": {
            "host_id": "erp-host-fixture", "site_id": "erp-fixture",
            "protocol_version": 2,
            "service": "abit-erp-agentic-channel-v2.service",
            "legacy_service": value["erp_channel_client"]["remote_unit"],
            "legacy_preserved": True,
            "endpoint": "/api/v1/agentic/erp-channel/v2",
            "module_path": "/srv/erp/channel-v2-separate/erp_channel_client_v2.py",
            "launcher_path": "/srv/erp/channel-v2-separate/run_client_v2.py",
            "stop_path": "/srv/erp/channel-v2-separate/stop_client_v2.py",
            "unit_path": "/etc/systemd/system/abit-erp-agentic-channel-v2.service",
            "config_path": "/srv/erp/channel-v2-separate/config.json",
            "control_token_path": "/srv/erp/channel-v2-separate/control-token",
            "post_journal_path": "/var/lib/abit-erp-agentic-channel-v2/post.sqlite",
            "operator_path": "/root/erp_eight_service_operator.py",
            "operator_sha256": source_hashes["erp_eight_operator"],
            "operator_manifest_path": "/root/orch21-erp-" + value["release_id"] + ".json",
            "erp_stage_release_id": value["release_id"],
            "operator_manifest_sha256": hashlib.sha256(b"fixed guest operator manifest").hexdigest(),
            "service_uid": 1001, "service_gid": 1001,
            "journal_state_dir": "/var/lib/abit-erp-agentic-channel-v2",
            "post_journal_backup_sha256": hashlib.sha256(
                b"backup guest_post_journal").hexdigest(),
            "event_tls_client_ca_sha256": release.V2_EVENT_CLIENT_CA_SHA256,
            "event_tls_client_certificate_sha256": release.V2_EVENT_CLIENT_CERT_SHA256,
            "event_tls_client_key_sha256": release.V2_EVENT_CLIENT_KEY_SHA256,
            "event_tls_client_cert_guest_path": release.V2_EVENT_CLIENT_CERT_GUEST_PATH,
            "event_tls_client_key_guest_path": release.V2_EVENT_CLIENT_KEY_GUEST_PATH,
            "event_tls_client_cert_container_path": release.V2_EVENT_CLIENT_CERT_CONTAINER_PATH,
            "event_tls_client_key_container_path": release.V2_EVENT_CLIENT_KEY_CONTAINER_PATH,
            "ssh_config_sha256": "fc10802b61a46aca46083b870af43d84f98678dc3bfc4ee1e15bdca5a44e5cb9",
            "ssh_known_hosts_sha256": "0941f9e7cb2bf4cb4a93fef2a9acd23f23bede29dab21842cfb4d359b141d38b",
            "proxy_path": "/etc/nginx/sites-enabled/owner-route-v2.conf",
            "proxy_http_denied": True,
            "module_sha256": source_hashes["erp_client"],
            "launcher_sha256": source_hashes["erp_launcher"],
            "stop_sha256": source_hashes["erp_stop"],
            "unit_sha256": source_hashes["erp_unit"],
            "config_sha256": hashlib.sha256(b"config").hexdigest(),
            "control_token_sha256": hashlib.sha256(b"token").hexdigest(),
            "proxy_sha256": source_hashes["proxy"],
            "rollback_action": "retain_verified_completed_erp",
            "rollback_plan_sha256": source_hashes["erp_rollback_plan"],
            "body_limit": 3_000_000, "frame_limit": 4 * 1024 * 1024,
            "concurrency_limit": 8,
        },
        "images": images, "containers": containers,
        "site": {
            "host_id": "erp-host-fixture", "site_id": "erp-fixture",
            "db_volume": "erpnext-abit_db-data", "sites_volume": "erpnext-abit_sites",
            "redis_volume": "erpnext-abit_redis-data",
            "before_snapshot_sha256": hashlib.sha256(b"site-before").hexdigest(),
            "restore_probe_sha256": hashlib.sha256(b"restore-probe").hexdigest(),
        },
    }
    core = value["owner_route_v2"]["core"]
    core["trust"]["signing_public_sha256"] = V2_SIGNING_PUBLIC_SHA256
    core["trust"]["primary_public_pin_sha256"] = V2_SIGNING_PUBLIC_SHA256
    relay_pin = {"owner": core["owner_id"],
                 "connectionHash": core["connection_hash"],
                 "targetId": core["target_id"],
                 "coreUrl": "http://127.0.0.1:8891",
                 "publicKeyRawHex": V2_RAW_PUBLIC_HEX}
    edge_secret_path = "/var/lib/abit-ai-agentic-gateway/owner-route-edge-v2"
    edge_pin = {"connections": {core["connection_hash"]: core["owner_id"]},
                "targets": {core["target_id"]: {
                    "coreUrl": "http://127.0.0.1:8891",
                    "secretFile": edge_secret_path,
                    "publicKeyRawHex": V2_RAW_PUBLIC_HEX}}}
    value["owner_route_v2"]["relay_edge"] = {
        "protocol_version": 2,
        "owner_id": core["owner_id"], "target_id": core["target_id"],
        "connection_hash": core["connection_hash"],
        "route_epoch": core["route_epoch"],
        "core_url": "http://127.0.0.1:8891",
        "public_key_raw_hex": V2_RAW_PUBLIC_HEX,
        "relay_pin_path": "/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json",
        "edge_pin_path": "/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json",
        "relay_pin_sha256": hashlib.sha256(release.canonical_json(relay_pin)).hexdigest(),
        "edge_pin_sha256": hashlib.sha256(release.canonical_json(edge_pin)).hexdigest(),
        "edge_secret_path": edge_secret_path,
        "edge_secret_sha256": core["trust"]["edge_secret_sha256"],
        "relay_runtime_path": "/srv/abit-dev-linux/relay-runtime/service/aibit_relay.cjs",
        "edge_gateway_path": "/opt/abit-dev-linux-mcp/src/gateway.js",
        "relay_candidate_sha256": hashlib.sha256(b"relay-candidate").hexdigest(),
        "edge_gateway_candidate_sha256": hashlib.sha256(b"edge-candidate").hexdigest(),
        "relay_preimage_sha256": "ea69efdd4d4abfcd384b54415b72fd3666fd0532dd54e76de2bd138ce075fe45",
        "edge_gateway_preimage_sha256": "db10fe4c7ee217c2d8a94d8f93678b70547cca9c0fa2c2582d2a6e9f8fffb223",
        "relay_service": "aibit-linux-relay-watchdog.service",
        "edge_service": "abit-dev-linux-mcp-auth.service",
        "relay_uid": 999, "edge_uid": 997,
        "protocol_env": "2",
    }
    value["owner_route_v2"]["guest"]["completed_erp_baseline_sha256"] = completed_erp_baseline_fixture(value)["baseline_sha256"]
    return value


def governance_queue_readback(site_id="erp-fixture", deployed_commit="4" * 40):
    return {
        "site_id": site_id,
        "deployed_app_commit": deployed_commit,
        "queue_name": release.ERP_GOVERNANCE_QUEUE,
        "queue_timeout_seconds": 600,
        "request_queue_registered": True,
        "worker_count": 1,
        "worker_subscription_verified": True,
        "worker_heartbeat_verified": True,
        "worker_observed_at_unix": int(time.time()),
        "queue_config_sha256": "6" * 64,
        "worker_readback_sha256": "7" * 64,
    }


class ReleaseControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def pinned_trust(self):
        trust = self.root / "trust"
        trust.mkdir(mode=0o700, exist_ok=True)
        private = {kind: Ed25519PrivateKey.generate() for kind in release.ALL_RECEIPTS}
        for kind, signer in private.items():
            key = trust / (kind + ".pem")
            key.write_bytes(signer.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            key.chmod(0o600)
        pins = {kind: release.sha256_file(trust / (kind + ".pem"))
                for kind in release.ALL_RECEIPTS}
        return trust, private, pins

    def package(self, value):
        package = self.root / "package"
        package.mkdir(exist_ok=True)
        path = package / "manifest.json"
        path.write_text(json.dumps(value, sort_keys=True))
        return path, release.sha256_file(path)

    def files(self):
        source = self.root / "repo" / "backend" / "open_webui"
        live = self.root / "live"
        package = self.root / "package"
        for root in (source, live, package / "preimages"):
            root.mkdir(parents=True, exist_ok=True)
        (source / "entry.py").write_bytes(b"candidate\n")
        (source / "entry.py").chmod(0o640)
        channel = source.parents[1] / release.CHANNEL_CLIENT_SOURCE
        channel.parent.mkdir(parents=True, exist_ok=True)
        channel.write_bytes(CHANNEL_BYTES)
        (live / "entry.py").write_bytes(b"original\n")
        (live / "entry.py").chmod(0o640)
        (package / "preimages" / "entry.py").write_bytes(b"original\n")
        (package / "preimages" / "entry.py").chmod(0o640)
        value = manifest()
        value["runtime_root"] = str(live)
        value["files"] = [{
            "path": "entry.py", "operation": "replace",
            "before_sha256": hashlib.sha256(b"original\n").hexdigest(),
            "candidate_sha256": hashlib.sha256(b"candidate\n").hexdigest(),
            "candidate_mode": 0o640, "preimage_mode": 0o640,
            "preimage_uid": os.getuid(), "preimage_gid": os.getgid(),
            "candidate_uid": os.getuid(), "candidate_gid": os.getgid(),
        }]
        path, digest = self.package(value)
        return value, source, live, package, path, digest

    def v2_receipts(self, value):
        plan = value["owner_route_v2"]
        core, guest = plan["core"], plan["guest"]
        relay_plan = plan["relay_edge"]
        artifacts = {}
        for name in ("erp_db", "sites", "private_files", "image_rollback",
                     "service_config", "redis_state", "guest_post_journal"):
            path = self.root / ("v2-backup-" + name)
            path.write_bytes(("backup " + name).encode())
            artifacts[name] = {"path": str(path), "sha256": release.sha256_file(path)}
        webui_backup = self.root / "v2-private-webui-backup"
        webui_backup.write_bytes(b"private webui backup")
        return {
            "operator_recovery": {"owner_route_v2_readback": {
                **core, "source_sha256": plan["source_sha256"],
                "lease_preservation_verified": True, "old_primary_running": True,
                "route_held_verified": True,
                "provider_connection_verified": True,
                "private_webui_db_private_verified": True,
                "private_webui_db_owner_user_verified": True,
                "private_webui_db_distinct_inode_verified": True,
                "private_webui_db_dev": 177,
                "private_webui_db_ino": 2000,
                "old_primary_webui_db_dev": 177,
                "old_primary_webui_db_ino": 1000,
                "private_webui_db_backup_readback_sha256":
                    core["private_webui_db_backup_sha256"],
                "operator_helper_installed_sha256":
                    plan["source_sha256"]["core_operator"],
                "held_prepare_ack_sha256": hashlib.sha256(
                    b"held prepare fixture acknowledgement").hexdigest(),
                "held_route_row": {
                    "owner": core["owner_id"],
                    "connection_hash": core["connection_hash"],
                    "target_id": core["target_id"],
                    "key_sha256": core["trust"]["signing_public_sha256"],
                    "epoch": core["held_route_epoch"],
                    "state": "held",
                },
                "erp_v2_control_token_readback_sha256": guest["control_token_sha256"],
                "erp_v2_control_parent_path": release.V2_PRIVATE_CORE_DATA_DIR,
                "erp_v2_control_parent_uid": core["owner_uid"],
                "erp_v2_control_parent_mode": 0o700,
                "erp_v2_control_file_uid": core["owner_uid"],
                "erp_v2_control_file_mode": 0o600,
                "relay_control_token_readback_sha256":
                    core["trust"]["relay_control_token_sha256"],
                "old_project_invisible_verified": True,
                "new_ledger_private_verified": True,
                "event_route_verified": True,
                "event_secret_readback_sha256": core["event_secret_sha256"],
                "old_primary_pid": 4312,
                "old_primary_start_ticks": 987654321,
                "old_primary_cmdline_sha256": hashlib.sha256(
                    b"primary-cmdline").hexdigest(),
                "old_primary_observed_at_unix": int(time.time()),
                "old_primary_data_dir": str(Path(core["old_ledger_path"]).parent),
                "old_primary_launcher_path":
                    "/srv/abit-dev-linux/abit-ai/deployment/run-production.py",
                "old_primary_launcher_sha256":
                    plan["source_sha256"]["core_legacy_launcher"],
                "old_primary_unit_sha256":
                    plan["source_sha256"]["core_legacy_unit"],
                "old_primary_open_ledger_path": core["old_ledger_path"],
                "old_primary_ledger_dev_inode_sha256": hashlib.sha256(
                    release.canonical_json({"dev": core["old_primary_identity"]["ledger_dev"],
                                            "ino": core["old_primary_identity"]["ledger_ino"]})).hexdigest(),
                "old_primary_ledger_dev": core["old_primary_identity"]["ledger_dev"],
                "old_primary_ledger_ino": core["old_primary_identity"]["ledger_ino"],
                "old_primary_service_pid_verified": True,
                "old_primary_pid_stable_during_readback": True,
                "old_primary_open_fd_verified": True,
                "worker_old_project_recheck_verified": True,
                "worker_dormant_held_verified": True},
                "relay_edge_v2_readback": {
                    **relay_plan, "relay_running": True, "edge_running": True,
                    "relay_process_uid": relay_plan["relay_uid"],
                    "edge_process_uid": relay_plan["edge_uid"],
                    "relay_mainpid": 1501, "edge_mainpid": 1502,
                    "relay_env_protocol": "2", "edge_env_protocol": "2",
                    "relay_pin_uid": relay_plan["relay_uid"],
                    "edge_pin_uid": relay_plan["edge_uid"],
                    "relay_pin_mode": 0o600, "edge_pin_mode": 0o600,
                    "edge_secret_uid": relay_plan["edge_uid"],
                    "edge_secret_mode": 0o600,
                    "relay_control_token_uid": relay_plan["relay_uid"],
                    "relay_control_token_mode": 0o600,
                    "relay_control_token_readback_sha256":
                        core["trust"]["relay_control_token_sha256"],
                    "edge_secret_readback_sha256":
                        core["trust"]["edge_secret_sha256"],
                    "installed_files": release._v2_relay_edge_installed_files(plan),
                    "relay_original_preserved": True,
                    "edge_original_preserved": True,
                    "owner_account_binding_verified": True,
                    "v2_original_receipt_observe_probe_sha256":
                        hashlib.sha256(b"original-observe-probe").hexdigest(),
                }},
            "erp_channel_client": {
                "legacy_v1_guard_readback": {
                    "host_guard_path": "/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py",
                    "host_guard_sha256": plan["source_sha256"]["erp_v1_host_guard"],
                    "native_guard_path": "/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance/channel-runtime/pm-pickup-1417dc43-20261117-v1/native_guard.py",
                    "native_guard_sha256": plan["source_sha256"]["erp_v1_native_guard"],
                    "runtime_manifest_path": "/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance/channel-runtime/pm-pickup-1417dc43-20261117-v1/runtime-file-manifest.json",
                    "runtime_manifest_sha256": plan["source_sha256"]["erp_v1_runtime_manifest"],
                    "runtime_file_count": 206,
                    "unit_sha256": value["erp_channel_client"]["unit_sha256"],
                    "backend_container_id": value["erp_channel_client"]["backend_container_id"],
                    "operator_readback_verified": True,
                    "full_native_runtime_verified": True,
                    "no_legacy_fallback_restored": True,
                    "guard_probe_sha256": hashlib.sha256(b"v1-guard-positive-probe").hexdigest(),
                },
                "owner_route_v2_readback": {
                **guest, "channel_connected": True,
                "same_session_binding_verified": True,
                "rollback_readback_verified": True,
                "proxy_http_denial_verified": True,
                "proxy_wss_upgrade_verified": True,
                "proxy_test_readback_sha256": hashlib.sha256(b"proxy-test").hexdigest(),
                "event_http_mtls_verified": True,
                "event_http_hmac_rejection_verified": True,
                "event_http_exact_post_verified": True,
                "event_http_proxy_readback_sha256": hashlib.sha256(
                    b"exact-event-post-mtls-hmac").hexdigest(),
                "event_receipt_get_mtls_verified": True,
                "event_receipt_get_hmac_rejection_verified": True,
                "event_receipt_get_exact_found_verified": True,
                "event_receipt_get_missing_404_verified": True,
                "event_receipt_get_conflict_409_verified": True,
                "event_receipt_get_no_post_replay_verified": True,
                "event_receipt_get_probe_sha256": hashlib.sha256(
                    b"exact-read-only-event-receipt").hexdigest(),
                "event_tls_client_ca_readback_sha256": guest["event_tls_client_ca_sha256"],
                "event_tls_client_certificate_readback_sha256": guest["event_tls_client_certificate_sha256"],
                "event_tls_client_key_readback_sha256": guest["event_tls_client_key_sha256"],
                "event_tls_client_cert_file_uid": 1000,
                "event_tls_client_key_file_uid": 1000,
                "event_tls_client_cert_file_mode": 0o600,
                "event_tls_client_key_file_mode": 0o600,
                "event_tls_client_bind_readonly_verified": True,
                "event_tls_client_cert_key_match_verified": True,
                "event_tls_client_chain_verified": True,
                "event_tls_cert_key_probe_sha256": hashlib.sha256(
                    b"mTLS-cert-key-chain-probe").hexdigest(),
                "ssh_config_readback_sha256": guest["ssh_config_sha256"],
                "ssh_known_hosts_readback_sha256": guest["ssh_known_hosts_sha256"],
                "post_journal_private_verified": True,
                "service_user_exists_verified": True,
                "runtime_source_readback": {
                    name: {"path": path, "sha256": source_sha,
                           "owner_uid": 0, "mode": 0o644}
                    for name, (path, source_sha) in
                    release._v2_guest_runtime_files(plan).items()},
                "operator_installed_sha256": guest["operator_sha256"],
                "operator_file_uid": 0,
                "operator_file_mode": 0o600,
                "operator_manifest_readback_sha256": guest["operator_manifest_sha256"],
                "operator_manifest_file_uid": 0,
                "operator_manifest_file_mode": 0o600,
                "journal_state_dir_owner_uid": guest["service_uid"],
                "journal_state_dir_owner_gid": guest["service_gid"],
                "journal_state_dir_mode": 0o700,
                "post_journal_schema_sha256": release.V2_GUEST_JOURNAL_SCHEMA_SHA256,
                "post_journal_backup_readback_sha256":
                    guest["post_journal_backup_sha256"],
                "post_journal_prepared_count": 0,
                "post_journal_sent_count": 0,
                "post_journal_confirmed_count": 0,
                "post_journal_uncertain_count": 0,
                "owner_id": core["owner_id"], "target_id": core["target_id"],
                "route_epoch": core["route_epoch"],
                "binding_test_sha256": hashlib.sha256(b"binding-test").hexdigest(),
                "uncertain_actions": 0}},
            "erp_dependencies": {"completed_erp_baseline": completed_erp_baseline_fixture(value),
                                 "owner_route_v2_readback": {
                "host_id": guest["host_id"], "site_id": guest["site_id"],
                "images": plan["images"], "containers": plan["containers"],
                "site": plan["site"], "three_image_artifacts_verified": True,
                "eight_container_readback_verified": True,
                "legacy_site_records_preserved": True,
                "event_install": {
                    "project_id": core["event_project_id"],
                    "config_key": "abit_agentic_v2_event_routes",
                    "secret_key": "abit_agentic_v2_event_secret",
                    "route": {
                        "project_id": core["event_project_id"],
                        "owner_id": core["owner_id"],
                        "target_id": core["target_id"],
                        "route_epoch": core["route_epoch"],
                    },
                    "secret_sha256": core["event_secret_sha256"],
                    "route_installed_verified": True,
                    "secret_installed_verified": True,
                    "project_absent_before_install": True,
                    "project_absent_at_readback": True,
                    "v1_outbox_absent": True,
                    "outbox_project_route_absent": True,
                    "route_install_readback_sha256": hashlib.sha256(
                        b"route-installed-before-project").hexdigest(),
                }}},
            "backup": {"core_private_webui_v2": {
                "path": str(webui_backup),
                "sha256": core["private_webui_db_backup_sha256"],
                "restore_probe_sha256":
                    core["private_webui_db_restore_probe_sha256"],
                "private_mode": 0o600, "owner_uid": core["owner_uid"],
                "owner_user_verified": True,
                "distinct_old_inode_verified": True,
            }, "erp_site_v2": {
                "host_id": guest["host_id"], "site_id": guest["site_id"],
                "before_snapshot_sha256": plan["site"]["before_snapshot_sha256"],
                "restore_probe_sha256": plan["site"]["restore_probe_sha256"],
                "artifacts": artifacts, "stopped_writer_consistent": True,
                "restore_test_passed": True, "records_preserved": True}},
        }

    def test_v2_plan_rejects_missing_route_guest_images_and_containers(self):
        value = v2_manifest()
        self.assertEqual(release.verify_v2_release_plan(value), value["owner_route_v2"])
        path, digest = self.package(value)
        self.assertEqual(release.load_manifest(path, digest)[0], value)
        changes = (
            ("protocol", lambda m: m["execution_architecture"].update(owner_route_protocol=True)),
            ("missing", lambda m: m.pop("owner_route_v2")),
            ("source", lambda m: m["owner_route_v2"]["source_sha256"].pop("core_worker_unit")),
            ("owner", lambda m: m["owner_route_v2"]["core"].update(owner_id="")),
            ("epoch", lambda m: m["owner_route_v2"]["core"].update(route_epoch=True)),
            ("held epoch", lambda m: m["owner_route_v2"]["core"].update(held_route_epoch=2)),
            ("old primary", lambda m: m["owner_route_v2"]["core"].update(primary_preserved=False)),
            ("lease", lambda m: m["owner_route_v2"]["core"].update(
                primary_lease_snapshot_sha256="0" * 64)),
            ("Core WSS token path overlap", lambda m: m["owner_route_v2"]["core"].update(
                erp_v2_control_token_path=m["owner_route_v2"]["core"]["control_token_path"])),
            ("Core WSS token public dir", lambda m: m["owner_route_v2"]["core"].update(
                erp_v2_control_token_path="/srv/abit-dev-linux/abit-ai/config/erp-assignment/control-token-v2")),
            ("Core ledger private dir", lambda m: m["owner_route_v2"]["core"].update(
                ledger_path="/srv/abit-dev-linux/abit-ai/data/agentic-governance.sqlite")),
            ("event project", lambda m: m["owner_route_v2"]["core"].update(
                event_project_id="unscoped")),
            ("old ledger", lambda m: m["owner_route_v2"]["core"].update(
                old_ledger_path=m["owner_route_v2"]["core"]["ledger_path"])),
            ("old primary identity", lambda m: m["owner_route_v2"]["core"][
                "old_primary_identity"].update(pid=True)),
            ("old launcher pin", lambda m: m["owner_route_v2"]["core"][
                "old_primary_identity"].update(launcher_sha256="0" * 64)),
            ("event key overlap", lambda m: m["owner_route_v2"]["core"].update(
                event_secret_path=m["owner_route_v2"]["core"]["signing_key_path"])),
            ("listener", lambda m: m["owner_route_v2"]["core"].update(listen_host="0.0.0.0")),
            ("worker", lambda m: m["owner_route_v2"]["core"].update(dedicated_worker=False)),
            ("pin", lambda m: m["owner_route_v2"]["core"]["trust"].update(
                signing_public_sha256="0" * 64)),
            ("guest version", lambda m: m["owner_route_v2"]["guest"].update(protocol_version=1)),
            ("guest path", lambda m: m["owner_route_v2"]["guest"].update(
                endpoint="/api/v1/agentic/erp-channel")),
            ("mTLS client CA", lambda m: m["owner_route_v2"]["guest"].update(
                event_tls_client_ca_sha256="0" * 64)),
            ("mTLS client cert", lambda m: m["owner_route_v2"]["guest"].update(
                event_tls_client_certificate_sha256="0" * 64)),
            ("mTLS client key", lambda m: m["owner_route_v2"]["guest"].update(
                event_tls_client_key_sha256="0" * 64)),
            ("mTLS fixed container key", lambda m: m["owner_route_v2"]["guest"].update(
                event_tls_client_key_container_path="/run/secrets/other.pem")),
            ("guest operator SHA", lambda m: m["owner_route_v2"]["guest"].update(
                operator_sha256="0" * 64)),
            ("guest operator path", lambda m: m["owner_route_v2"]["guest"].update(
                operator_path="/tmp/erp_eight_service_operator.py")),
            ("guest operator manifest", lambda m: m["owner_route_v2"]["guest"].update(
                operator_manifest_path="/tmp/unreviewed.json")),
            ("old unit", lambda m: m["owner_route_v2"]["guest"].update(
                service=m["erp_channel_client"]["remote_unit"])),
            ("proxy", lambda m: m["owner_route_v2"]["guest"].update(proxy_http_denied=False)),
            ("rollback", lambda m: m["owner_route_v2"]["guest"].update(
                rollback_action="replace_old_v1")),
            ("limit", lambda m: m["owner_route_v2"]["guest"].update(body_limit=3_000_001)),
            ("float limit", lambda m: m["owner_route_v2"]["guest"].update(body_limit=3_000_000.0)),
            ("legacy module", lambda m: m["owner_route_v2"]["guest"].update(
                module_path=m["erp_channel_client"]["remote_path"])),
            ("legacy unit", lambda m: m["owner_route_v2"]["guest"].update(
                unit_path=m["erp_channel_client"]["unit_path"])),
            ("large epoch", lambda m: m["owner_route_v2"]["core"].update(route_epoch=2**63)),
            ("trust reuse", lambda m: m["owner_route_v2"]["core"]["trust"].update(
                edge_secret_sha256=m["owner_route_v2"]["core"]["trust"]["signing_public_sha256"])),
            ("public verifier mismatch", lambda m: m["owner_route_v2"]["core"]["trust"].update(
                primary_public_pin_sha256="f" * 64)),
            ("images", lambda m: m["owner_route_v2"]["images"].pop("frontend")),
            ("image rollback", lambda m: m["owner_route_v2"]["images"]["scheduler"].update(
                rollback_sha256="0" * 64)),
            ("image path reuse", lambda m: m["owner_route_v2"]["images"]["scheduler"].update(
                artifact_path=m["owner_route_v2"]["images"]["frontend"]["artifact_path"])),
            ("containers", lambda m: m["owner_route_v2"]["containers"].pop("websocket")),
            ("worker image", lambda m: m["owner_route_v2"]["containers"]["agentic_governance_worker"].update(
                candidate_image_sha256="f" * 64)),
            ("preserve db", lambda m: m["owner_route_v2"]["containers"]["db"].update(
                preserved=False)),
            ("duplicate id", lambda m: m["owner_route_v2"]["containers"]["db"].update(
                preimage_id=m["owner_route_v2"]["containers"]["websocket"]["preimage_id"])),
            ("site", lambda m: m["owner_route_v2"]["site"].update(site_id="other-site")),
        )
        for name, mutate in changes:
            with self.subTest(name=name):
                candidate = copy.deepcopy(value)
                mutate(candidate)
                path, digest = self.package(candidate)
                with self.assertRaises(release.ReleaseBlocked):
                    release.load_manifest(path, digest)

    def test_separate_v2_client_keeps_native_allowlist_and_fails_closed_on_mismatched_pins(self):
        client_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_client"]
        spec = importlib.util.spec_from_file_location("orch21_guest_v2_fixture", client_path)
        client = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = client
        self.addCleanup(sys.modules.pop, spec.name, None)
        with patch.dict(sys.modules, {'httpx': types.ModuleType('httpx'),
                                      'websockets': types.ModuleType('websockets')}):
            spec.loader.exec_module(client)
        self.assertEqual(release.channel_rpc_digests(client_path), CHANNEL_RPC_DIGESTS)
        self.assertEqual((client.MAX_BODY, client.MAX_FRAME, client.MAX_CONCURRENCY),
                         (3_000_000, 4 * 1024 * 1024, 8))
        self.assertEqual(client.V2_WSS, V2_WSS)
        self.assertEqual(client.V2_PATH, V2_PATH)
        self.assertEqual(client.APPROVED_OWNER_ID, '03519eef-e01d-4c45-8e07-266b35d0ac91')
        self.assertEqual(client.APPROVED_TARGET_ID, 'E28408DAF224F95B58BB722955E18119')
        self.assertEqual(client.APPROVED_ROUTE_EPOCH, 2)
        with self.assertRaisesRegex(ValueError, "reviewed fixed native localhost identity"):
            client.ClientConfig(
                bridge_id="bridge-fixture", local_base="http://127.0.0.1:8000",
                native_token_file="/tmp/native", control_token_file="/tmp/control",
                owner_id="owner-fixture", target_id="target-fixture", route_epoch=2)
        with self.assertRaisesRegex(ValueError, "Approved v2 channel config path"):
            asyncio.run(client.main("/tmp/config"))
        with patch.object(client, "APPROVED_OWNER_ID", "owner-fixture"), \
             patch.object(client, "APPROVED_TARGET_ID", "target-fixture"), \
             patch.object(client, "APPROVED_ROUTE_EPOCH", 2), \
             patch.object(client, "APPROVED_CONFIG_PATH", "/tmp/config"), \
             patch.object(client, "APPROVED_CONTROL_TOKEN_PATH", "/tmp/control"), \
             patch.object(client, "APPROVED_POST_JOURNAL_PATH", None):
            fields = dict(
                bridge_id="bridge-fixture", local_base="http://127.0.0.1:8000",
                native_token_file="/tmp/native", control_token_file="/tmp/control",
                owner_id="owner-fixture", target_id="target-fixture", route_epoch=2)
            config = client.ClientConfig(**fields)
            self.assertEqual(client.NativeERPChannelClient(config).channel_url, V2_WSS)
            loopback = "ws://127.0.0.1:8891" + V2_PATH
            self.assertEqual(client.NativeERPChannelClient(
                config, _test_channel_url=loopback).channel_url, loopback)
            for wrong in (
                {**fields, "owner_id": "other-owner"},
                {**fields, "target_id": "other-target"},
                {**fields, "route_epoch": True},
                {**fields, "protocol_version": 1},
                {**fields, "control_token_file": "/tmp/v1-control"},
            ):
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    client.ClientConfig(**wrong)
            for url in ("ws://127.0.0.1:8891/api/v1/agentic/erp-channel",
                        loopback + "?alternate=1", "ws://outside.example" + V2_PATH):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    client.NativeERPChannelClient(config, _test_channel_url=url)

    def test_v2_guest_hello_is_target_bound_and_transport_bounded(self):
        client_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_client"]
        spec = importlib.util.spec_from_file_location("orch21_guest_v2_handshake", client_path)
        client = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = client
        self.addCleanup(sys.modules.pop, spec.name, None)
        with patch.dict(sys.modules, {'httpx': types.ModuleType('httpx'),
                                      'websockets': types.ModuleType('websockets')}):
            spec.loader.exec_module(client)

        class IdentityResponse:
            status_code = 200

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

            async def aiter_bytes(self):
                yield b'{"message":"ai-developer@abitcons.com"}'

        class FakeHTTP:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

            def stream(self, method, path, **_):
                self.identity_request = (method, path)
                return IdentityResponse()

        class FakeChannel:
            def __init__(self):
                self.sent = []

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

            async def send(self, value):
                self.sent.append(json.loads(value))

            async def recv(self):
                return json.dumps({"type": "ready", "protocol_version": 2,
                                   "target_id": "target-fixture"})

            def __aiter__(self):
                async def empty():
                    if False:
                        yield None
                return empty()

        observed = {}
        http = FakeHTTP()
        channel = FakeChannel()

        def connect(url, **kwargs):
            observed["url"] = url
            observed["kwargs"] = kwargs
            return channel

        def secret(path):
            if path == "/tmp/native":
                return json.dumps({
                    "schema_version": 1, "erp_user": client.SERVICE_USER,
                    "api_key": "api_key_12345678", "api_secret": "api_secret_12345678",
                })
            if path == "/tmp/control":
                return "c" * 32
            raise AssertionError("unexpected credential path")

        journal_dir = self.root / "isolated-guest-post-journal"
        journal_dir.mkdir(mode=0o700)
        journal_file = journal_dir / "post.sqlite"
        journal_file.touch(mode=0o600)
        journal_file.chmod(0o600)
        tls_context = object()
        with patch.object(client, "_v2_tls_context", return_value=tls_context), \
             patch.object(client, "APPROVED_OWNER_ID", "owner-fixture"), \
             patch.object(client, "APPROVED_TARGET_ID", "target-fixture"), \
             patch.object(client, "APPROVED_ROUTE_EPOCH", 2), \
             patch.object(client, "APPROVED_CONTROL_TOKEN_PATH", "/tmp/control"), \
             patch.object(client, "APPROVED_POST_JOURNAL_PATH", str(journal_file), create=True), \
             patch.object(client, "private_text", side_effect=secret), \
             patch.object(client.httpx, "AsyncClient", return_value=http, create=True), \
             patch.object(client.websockets, "connect", side_effect=connect, create=True):
            config = client.ClientConfig(
                bridge_id="bridge-fixture", local_base="http://127.0.0.1:8000",
                native_token_file="/tmp/native", control_token_file="/tmp/control",
                owner_id="owner-fixture", target_id="target-fixture", route_epoch=2)
            asyncio.run(client.NativeERPChannelClient(config).run_once())
        self.assertEqual(http.identity_request,
                         ("GET", "/api/method/frappe.auth.get_logged_user"))
        self.assertEqual(observed["url"], V2_WSS)
        self.assertIs(observed["kwargs"]["ssl"], tls_context)
        self.assertEqual(channel.sent, [{
            "type": "hello", "protocol_version": 2, "bridge_id": "bridge-fixture",
            "site": client.SITE, "service_user": client.SERVICE_USER,
            "target_id": "target-fixture",
        }])
        self.assertEqual(observed["kwargs"]["max_size"], 4 * 1024 * 1024)
        self.assertEqual(observed["kwargs"]["max_queue"], 8)
        self.assertIsNone(observed["kwargs"]["proxy"])
        self.assertIsNone(observed["kwargs"]["compression"])

    def test_v2_deployment_sources_are_separate_and_remain_held(self):
        repo = SOURCE.parents[2]
        path = lambda label: repo / release.V2_SOURCE_PATHS[label]
        self.assertNotEqual(path("erp_client"), CHANNEL_SOURCE)
        self.assertNotEqual(release.sha256_file(path("erp_client")),
                            release.sha256_file(CHANNEL_SOURCE))
        config = json.loads(path("erp_config_contract").read_text())
        self.assertEqual(config["properties"]["protocol_version"], {"const": 2})
        self.assertEqual(set(config["required"]), set(config["properties"]))
        self.assertFalse(config["additionalProperties"])
        guest_unit = path("erp_unit").read_text()
        self.assertIn("Environment=PYTHONNOUSERSITE=1", guest_unit)
        self.assertIn(
            "ExecStart=/srv/erp/channel-v2-separate/venv/bin/python "
            "/srv/erp/channel-v2-separate/run_client_v2.py", guest_unit)
        lock = path("erp_python_lock").read_text().splitlines()
        self.assertIn("--require-hashes", lock)
        self.assertEqual(len([line for line in lock if "--hash=sha256:" in line]), 9)
        self.assertTrue(lock[-1].startswith("websockets==16.1.1 --hash=sha256:"))
        for label, launcher in (("core_unit", "run-owner-route-v2.py"),
                                ("core_worker_unit", "run-owner-worker-v2.py"),
                                ("erp_unit", "run_client_v2.py")):
            text = path(label).read_text()
            self.assertIn("ExecStart=", text)
            self.assertIn(launcher, text)
            self.assertIn("Restart=no", text)
            self.assertNotIn("ExecStop=", text)
        proxy = path("proxy").read_text()
        self.assertIn("location = " + V2_PATH, proxy)
        self.assertIn("location = /api/v1/agentic/events/v2 {", proxy)
        self.assertIn('if ($request_method != "POST") { return 405; }', proxy)
        self.assertIn('if ($ssl_client_verify != "SUCCESS") { return 403; }', proxy)
        self.assertIn("location ^~ /api/v1/agentic/events/v2/ {", proxy)
        self.assertIn('if ($http_upgrade != "websocket") { return 403; }', proxy)
        self.assertNotIn("return 503;", proxy)
        self.assertIn("location = /api/v1/agentic/events/v2/receipt {", proxy)
        self.assertIn("proxy_pass_request_body off;", proxy)
        self.assertIn("proxy_set_header X-ABIT-Receipt-Read-Signature $http_x_abit_receipt_read_signature;", proxy)
        self.assertIn("proxy_pass http://127.0.0.1:8891/api/v1/agentic/events/v2/receipt$is_args$args;", proxy)
        self.assertEqual(proxy.count("proxy_pass http://127.0.0.1:8891/"), 3)
        held_proxy = path("proxy_held").read_text()
        self.assertEqual(held_proxy.count("return 503;"), 2)
        self.assertNotIn("proxy_pass", held_proxy)
        rollback = json.loads(path("erp_rollback_plan").read_text())
        self.assertEqual(rollback["action"], "retain_verified_completed_erp")
        self.assertEqual(rollback["restore_erp_image_roles"], [])
        self.assertEqual(set(rollback["preserve_erp_container_roles"]),
                         release.V2_ERP_CONTAINER_ROLES)
        self.assertIn(release.CORE_SERVICE, rollback["preserve_services"])
        self.assertIn("abit-erp-agentic-channel.service", rollback["preserve_services"])
        self.assertFalse(rollback["automatic_replay"])
        self.assertEqual(rollback["uncertain_outcome"],
                         "hold_for_original_receipt_reconciliation")
        for label in ("erp_client", "erp_launcher", "erp_stop"):
            self.assertEqual(release._v2_source_literal(path(label), "APPROVED_OWNER_ID"),
                             '03519eef-e01d-4c45-8e07-266b35d0ac91')
        worker = path("core_worker_launcher").read_text()
        self.assertIn("route.require_private_worker_boundary()", worker)
        self.assertIn("asyncio.run(module.OwnerWorker(FastAPI()).run())", worker)
        self.assertNotIn("subprocess", worker)
        self.assertFalse(release._v2_source_literal(path("core_app"),
                                                    "EMBEDDED_WORKER_ENABLED"))
        self.assertIsNone(release.APPROVED_CORE_ACTIVATION)

    def test_v2_core_launchers_require_private_secret_before_import(self):
        for label in ("core_launcher", "core_worker_launcher"):
            launcher_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS[label]
            spec = importlib.util.spec_from_file_location(
                "v2_secret_fixture_" + label, launcher_path)
            launcher = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(launcher)
            with self.subTest(label=label), patch.dict(
                    os.environ, {"WEBUI_SECRET_KEY": ""}):
                with self.assertRaisesRegex(SystemExit,
                                            "private Core secret is unavailable"):
                    launcher.main()

    def test_v2_dedicated_worker_refuses_changed_or_linked_runtime(self):
        launcher_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS[
            "core_worker_launcher"]
        spec = importlib.util.spec_from_file_location("v2_worker_launcher_fixture",
                                                       launcher_path)
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        runtime = self.root / "worker-runtime"
        worker_path = runtime / "open_webui/utils/agentic_owner_worker.py"
        worker_path.parent.mkdir(parents=True)
        runtime.chmod(0o700)
        worker_path.write_bytes((SOURCE.parents[2] /
                                 release.V2_SOURCE_PATHS["core_worker_runtime"]).read_bytes())
        worker_path.chmod(0o600)
        with patch.object(launcher, "APPROVED_RUNTIME_ROOT", runtime):
            self.assertEqual(launcher._pinned_worker_source(), worker_path)
            worker_path.chmod(0o660)
            with self.assertRaisesRegex(RuntimeError, "custody changed"):
                launcher._pinned_worker_source()
            worker_path.chmod(0o600)
            worker_path.write_bytes(worker_path.read_bytes() + b"\n")
            with self.assertRaisesRegex(RuntimeError, "digest changed"):
                launcher._pinned_worker_source()
            worker_path.unlink()
            other = self.root / "other-worker.py"
            other.write_bytes(b"fixture")
            worker_path.symlink_to(other)
            with self.assertRaisesRegex(RuntimeError, "runtime path changed"):
                launcher._pinned_worker_source()

    def test_v2_source_inventory_requires_exact_reviewed_files(self):
        _, source, _, _, _, _ = self.files()
        value = v2_manifest()
        repo = source.parents[1]
        for label, rel in release.V2_SOURCE_PATHS.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(v2_source_bytes(label))
        release.verify_v2_release_sources(value, source)
        # Re-pinning a changed file hash must not hide an inconsistent v1
        # client or remove the native full-runtime guard from the release.
        manifest_path = repo / release.V2_SOURCE_PATHS["erp_v1_runtime_manifest"]
        original_manifest = manifest_path.read_bytes()
        altered_manifest = original_manifest.replace(
            value["erp_channel_client"]["source_sha256"].encode(), b"0" * 64, 1)
        self.assertNotEqual(original_manifest, altered_manifest)
        manifest_path.write_bytes(altered_manifest)
        bad_v1 = copy.deepcopy(value)
        bad_v1["owner_route_v2"]["source_sha256"]["erp_v1_runtime_manifest"] = (
            hashlib.sha256(altered_manifest).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "legacy v1 candidate full-runtime guard"):
            release.verify_v2_release_sources(bad_v1, source)
        manifest_path.write_bytes(original_manifest)
        transport_path = repo / release.V2_SOURCE_PATHS["operator_transport"]
        transport_original = transport_path.read_bytes()
        transport_changed = transport_original.replace(
            b"runtime/open_webui/owner_route_only.py",
            b"runtime/open_webui/unreviewed.py", 1)
        self.assertNotEqual(transport_original, transport_changed)
        transport_path.write_bytes(transport_changed)
        bad_transport = copy.deepcopy(value)
        bad_transport["owner_route_v2"]["source_sha256"]["operator_transport"] = (
            hashlib.sha256(transport_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "fixed Core installed inventory differs"):
            release.verify_v2_release_sources(bad_transport, source)
        transport_path.write_bytes(transport_original)
        transport_changed = transport_original.replace(
            b'/opt/abit-dev-linux-mcp/src/gateway.js',
            b'/opt/abit-dev-linux-mcp/src/unreviewed.js', 1)
        self.assertNotEqual(transport_original, transport_changed)
        transport_path.write_bytes(transport_changed)
        bad_transport = copy.deepcopy(value)
        bad_transport["owner_route_v2"]["source_sha256"]["operator_transport"] = (
            hashlib.sha256(transport_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "fixed Relay/Edge installed inventory differs"):
            release.verify_v2_release_sources(bad_transport, source)
        transport_path.write_bytes(transport_original)
        listener_path = repo / release.V2_SOURCE_PATHS["private_proxy_listener"]
        listener_original = listener_path.read_bytes()
        listener_changed = listener_original.replace(
            b"listen 127.0.0.1:8892 ssl;", b"listen 0.0.0.0:8892 ssl;", 1)
        self.assertNotEqual(listener_original, listener_changed)
        listener_path.write_bytes(listener_changed)
        bad_listener = copy.deepcopy(value)
        bad_listener["owner_route_v2"]["source_sha256"]["private_proxy_listener"] = (
            hashlib.sha256(listener_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "private TLS listener differs"):
            release.verify_v2_release_sources(bad_listener, source)
        listener_path.write_bytes(listener_original)
        bridge_path = repo / release.V2_SOURCE_PATHS["guest_bridge_forwarder"]
        bridge_original = bridge_path.read_bytes()
        bridge_changed = bridge_original.replace(b'LISTEN_PORT = 18445', b'LISTEN_PORT = 18446', 1)
        self.assertNotEqual(bridge_original, bridge_changed)
        bridge_path.write_bytes(bridge_changed)
        bad_bridge = copy.deepcopy(value)
        bad_bridge["owner_route_v2"]["source_sha256"]["guest_bridge_forwarder"] = (
            hashlib.sha256(bridge_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "guest bridge pin differs: LISTEN_PORT"):
            release.verify_v2_release_sources(bad_bridge, source)
        bridge_path.write_bytes(bridge_original)
        bridge_unit_path = repo / release.V2_SOURCE_PATHS["guest_bridge_forwarder_unit"]
        bridge_unit_original = bridge_unit_path.read_bytes()
        bridge_unit_changed = bridge_unit_original.replace(
            b"User=erp-channel-v2\nGroup=erp-channel-v2\n",
            b"User=codex\nGroup=codex\n", 1)
        self.assertNotEqual(bridge_unit_original, bridge_unit_changed)
        bridge_unit_path.write_bytes(bridge_unit_changed)
        bad_bridge_unit = copy.deepcopy(value)
        bad_bridge_unit["owner_route_v2"]["source_sha256"]["guest_bridge_forwarder_unit"] = (
            hashlib.sha256(bridge_unit_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "guest bridge unit differs"):
            release.verify_v2_release_sources(bad_bridge_unit, source)
        bridge_unit_path.write_bytes(bridge_unit_original)
        tunnel_path = repo / release.V2_SOURCE_PATHS["ssh_tunnel_unit"]
        tunnel_original = tunnel_path.read_bytes()
        tunnel_changed = tunnel_original.replace(
            b"-R 127.0.0.1:18444:127.0.0.1:8892",
            b"-R 0.0.0.0:18444:127.0.0.1:8892", 1)
        self.assertNotEqual(tunnel_original, tunnel_changed)
        tunnel_path.write_bytes(tunnel_changed)
        bad_tunnel = copy.deepcopy(value)
        bad_tunnel["owner_route_v2"]["source_sha256"]["ssh_tunnel_unit"] = (
            hashlib.sha256(tunnel_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "reverse SSH tunnel differs"):
            release.verify_v2_release_sources(bad_tunnel, source)
        tunnel_path.write_bytes(tunnel_original)
        pin_path = repo / release.V2_SOURCE_PATHS["core_app"]
        original = pin_path.read_bytes()
        altered = original.replace(b"APPROVED_OWNER_UID = 1000", b"APPROVED_OWNER_UID = 1001")
        self.assertNotEqual(altered, original)
        pin_path.write_bytes(altered)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_app"] = hashlib.sha256(altered).hexdigest()
        with self.assertRaisesRegex(release.ReleaseBlocked, "source pin differs: core_app.APPROVED_OWNER_UID"):
            release.verify_v2_release_sources(alternate, source)
        pin_path.write_bytes(original)
        altered = original.replace(b"'pid': 4312", b"'pid': 4313", 1)
        self.assertNotEqual(altered, original)
        pin_path.write_bytes(altered)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_app"] = hashlib.sha256(altered).hexdigest()
        with self.assertRaisesRegex(
                release.ReleaseBlocked, "source pin differs: core_app.APPROVED_OLD_PRIMARY_IDENTITY"):
            release.verify_v2_release_sources(alternate, source)
        pin_path.write_bytes(original)
        for flag in ("PRIVATE_WORKER_SCHEMA_ENABLED", "OWNER_WORKER_ENABLED"):
            altered = original.replace((flag + " = True").encode(),
                                       (flag + " = False").encode(), 1)
            self.assertNotEqual(altered, original)
            pin_path.write_bytes(altered)
            alternate = copy.deepcopy(value)
            alternate["owner_route_v2"]["source_sha256"]["core_app"] = (
                hashlib.sha256(altered).hexdigest())
            with self.subTest(flag=flag), self.assertRaisesRegex(
                    release.ReleaseBlocked, "source pin differs: core_app." + flag):
                release.verify_v2_release_sources(alternate, source)
            pin_path.write_bytes(original)
        altered = original.replace(b"EMBEDDED_WORKER_ENABLED = False",
                                   b"EMBEDDED_WORKER_ENABLED = True", 1)
        self.assertNotEqual(altered, original)
        pin_path.write_bytes(altered)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_app"] = (
            hashlib.sha256(altered).hexdigest())
        with self.assertRaisesRegex(
                release.ReleaseBlocked,
                "source pin differs: core_app.EMBEDDED_WORKER_ENABLED"):
            release.verify_v2_release_sources(alternate, source)
        pin_path.write_bytes(original)
        worker_launcher = repo / release.V2_SOURCE_PATHS["core_worker_launcher"]
        worker_original = worker_launcher.read_bytes()
        worker_pin = hashlib.sha256((SOURCE.parents[2] /
                                     release.V2_SOURCE_PATHS["core_worker_runtime"]).read_bytes()).hexdigest()
        altered = worker_original.replace(worker_pin.encode(), b"0" * 64, 1)
        self.assertNotEqual(altered, worker_original)
        worker_launcher.write_bytes(altered)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_worker_launcher"] = (
            hashlib.sha256(altered).hexdigest())
        with self.assertRaisesRegex(
                release.ReleaseBlocked, "dedicated worker runtime or source pin differs"):
            release.verify_v2_release_sources(alternate, source)
        worker_launcher.write_bytes(worker_original)
        journal_client = repo / release.V2_SOURCE_PATHS["erp_client"]
        journal_original = journal_client.read_bytes()
        altered = journal_original.replace(
            b"APPROVED_POST_JOURNAL_PATH = '/var/lib/abit-erp-agentic-channel-v2/post.sqlite'",
            b"APPROVED_POST_JOURNAL_PATH = '/var/lib/abit-erp-agentic-channel-v2/other.sqlite'", 1)
        self.assertNotEqual(altered, journal_original)
        journal_client.write_bytes(altered)
        alternate = copy.deepcopy(value)
        altered_sha = hashlib.sha256(altered).hexdigest()
        alternate["owner_route_v2"]["source_sha256"]["erp_client"] = altered_sha
        alternate["owner_route_v2"]["guest"]["module_sha256"] = altered_sha
        with self.assertRaisesRegex(
                release.ReleaseBlocked, "source pin differs: erp_client.APPROVED_POST_JOURNAL_PATH"):
            release.verify_v2_release_sources(alternate, source)
        journal_client.write_bytes(journal_original)
        relay_scope = repo / release.V2_SOURCE_PATHS["core_relay_scope"]
        relay_original = relay_scope.read_bytes()
        altered = relay_original.replace(b"version != 2", b"version != 1", 1)
        self.assertNotEqual(altered, relay_original)
        relay_scope.write_bytes(altered)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_relay_scope"] = (
            hashlib.sha256(altered).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "Relay scope lacks early protocol 2"):
            release.verify_v2_release_sources(alternate, source)
        relay_scope.write_bytes(relay_original)
        proxy_path = repo / release.V2_SOURCE_PATHS["proxy"]
        proxy_original = proxy_path.read_bytes()
        altered = proxy_original.replace(
            b'if ($ssl_client_verify != "SUCCESS") { return 403; }',
            b'if ($ssl_client_verify != "SUCCESS") { return 200; }', 1)
        self.assertNotEqual(altered, proxy_original)
        proxy_path.write_bytes(altered)
        alternate = copy.deepcopy(value)
        altered_sha = hashlib.sha256(altered).hexdigest()
        alternate["owner_route_v2"]["source_sha256"]["proxy"] = altered_sha
        alternate["owner_route_v2"]["guest"]["proxy_sha256"] = altered_sha
        with self.assertRaisesRegex(release.ReleaseBlocked, "active proxy lacks exact authenticated routes"):
            release.verify_v2_release_sources(alternate, source)
        proxy_path.write_bytes(proxy_original)
        altered = proxy_original.replace(
            b'location = /api/v1/agentic/events/v2/receipt {\n'
            b'    if ($request_method != "GET") { return 405; }\n'
            b'    if ($ssl_client_verify != "SUCCESS") { return 403; }',
            b'location = /api/v1/agentic/events/v2/receipt {\n'
            b'    if ($request_method != "GET") { return 405; }\n'
            b'    if ($ssl_client_verify != "SUCCESS") { return 200; }', 1)
        self.assertNotEqual(altered, proxy_original)
        proxy_path.write_bytes(altered)
        alternate = copy.deepcopy(value)
        altered_sha = hashlib.sha256(altered).hexdigest()
        alternate["owner_route_v2"]["source_sha256"]["proxy"] = altered_sha
        alternate["owner_route_v2"]["guest"]["proxy_sha256"] = altered_sha
        with self.assertRaisesRegex(release.ReleaseBlocked, "active proxy lacks exact authenticated routes"):
            release.verify_v2_release_sources(alternate, source)
        proxy_path.write_bytes(proxy_original)
        v2_client = repo / release.V2_SOURCE_PATHS["erp_client"]
        v2_original = v2_client.read_bytes()
        changed_rpc = v2_original.replace(
            b"frappe.client.get_value", b"frappe.client.get_value_extra", 1)
        self.assertNotEqual(changed_rpc, v2_original)
        v2_client.write_bytes(changed_rpc)
        alternate = copy.deepcopy(value)
        altered_sha = hashlib.sha256(changed_rpc).hexdigest()
        alternate["owner_route_v2"]["source_sha256"]["erp_client"] = altered_sha
        alternate["owner_route_v2"]["guest"]["module_sha256"] = altered_sha
        with self.assertRaisesRegex(release.ReleaseBlocked, "native RPC allowlists differ"):
            release.verify_v2_release_sources(alternate, source)
        v2_client.write_bytes(v2_original)
        operator_contract = repo / release.V2_SOURCE_PATHS["activation_contract"]
        contract_original = operator_contract.read_bytes()
        changed_contract = contract_original.replace(
            b'"old_primary_stop_allowed": false',
            b'"old_primary_stop_allowed": true')
        self.assertNotEqual(changed_contract, contract_original)
        operator_contract.write_bytes(changed_contract)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["activation_contract"] = (
            hashlib.sha256(changed_contract).hexdigest())
        with self.assertRaisesRegex(
                release.ReleaseBlocked, "operator sequence or unknown-outcome hold"):
            release.verify_v2_release_sources(alternate, source)
        operator_contract.write_bytes(contract_original)
        transport_path = repo / release.V2_SOURCE_PATHS["operator_transport"]
        transport_original = transport_path.read_bytes()
        transport_changed = transport_original.replace(
            release.APPROVED_RECEIPT_KEY_SHA256["operator_recovery"].encode(),
            b"f" * 64, 1)
        self.assertNotEqual(transport_changed, transport_original)
        transport_path.write_bytes(transport_changed)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["operator_transport"] = (
            hashlib.sha256(transport_changed).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "CAS signer differs"):
            release.verify_v2_release_sources(alternate, source)
        transport_path.write_bytes(transport_original)
        changed_transport = transport_original.replace(
            release.V2_PRIVATE_CORE_DATA_DIR.encode(),
            b"/srv/abit-dev-linux/abit-ai/data/other-route-v2", 1)
        self.assertNotEqual(changed_transport, transport_original)
        transport_path.write_bytes(changed_transport)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["operator_transport"] = (
            hashlib.sha256(changed_transport).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "Core operator transport points outside staged runtime"):
            release.verify_v2_release_sources(alternate, source)
        transport_path.write_bytes(transport_original)
        core_operator = repo / release.V2_SOURCE_PATHS["core_operator"]
        core_operator_original = core_operator.read_bytes()
        changed_operator = core_operator_original.replace(
            b"/srv/abit/old-data/agentic-governance.sqlite",
            b"/srv/abit/other-data/agentic-governance.sqlite", 1)
        self.assertNotEqual(changed_operator, core_operator_original)
        core_operator.write_bytes(changed_operator)
        alternate = copy.deepcopy(value)
        alternate["owner_route_v2"]["source_sha256"]["core_operator"] = (
            hashlib.sha256(changed_operator).hexdigest())
        with self.assertRaisesRegex(
                release.ReleaseBlocked,
                "source pin differs: core_operator.APPROVED_OLD_LEDGER_PATH"):
            release.verify_v2_release_sources(alternate, source)
        core_operator.write_bytes(core_operator_original)
        for label in ("core_unit", "core_worker_unit",
                      "core_launcher", "core_worker_launcher"):
            staged = repo / release.V2_SOURCE_PATHS[label]
            original = staged.read_bytes()
            self.assertIn(b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL", original)
            altered = original.replace(
                b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2",
                b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=1")
            if altered == original:
                altered = original.replace(
                    b'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL"] = "2"',
                    b'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL"] = "1"')
            if altered == original:
                altered = original.replace(
                    b'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL": "2"',
                    b'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL": "1"')
            self.assertNotEqual(altered, original, label)
            staged.write_bytes(altered)
            alternate = copy.deepcopy(value)
            alternate["owner_route_v2"]["source_sha256"][label] = (
                hashlib.sha256(altered).hexdigest())
            expected_error = ("staged runtime or launcher" if label in
                              ("core_unit", "core_worker_unit") else "source-fixed protocol")
            with self.subTest(label=label), self.assertRaisesRegex(
                    release.ReleaseBlocked, expected_error):
                release.verify_v2_release_sources(alternate, source)
            staged.write_bytes(original)
        for label in ("core_unit", "core_worker_unit"):
            staged = repo / release.V2_SOURCE_PATHS[label]
            original = staged.read_bytes()
            altered = original.replace(
                b"EnvironmentFile=/etc/abit-ai/orch21-owner-route-v2.env\n",
                b"", 1)
            self.assertNotEqual(altered, original)
            staged.write_bytes(altered)
            alternate = copy.deepcopy(value)
            alternate["owner_route_v2"]["source_sha256"][label] = (
                hashlib.sha256(altered).hexdigest())
            with self.subTest(label=label), self.assertRaisesRegex(
                    release.ReleaseBlocked, "staged runtime or launcher"):
                release.verify_v2_release_sources(alternate, source)
            staged.write_bytes(original)
        route_unit = repo / release.V2_SOURCE_PATHS["core_unit"]
        original = route_unit.read_bytes()
        for directive in (b"Delegate=yes", b"DelegateSubgroup=controller",
                          b"AppArmorProfile=chatgpt"):
            altered = original.replace(directive + b"\n", b"", 1)
            self.assertNotEqual(altered, original, directive)
            route_unit.write_bytes(altered)
            alternate = copy.deepcopy(value)
            alternate["owner_route_v2"]["source_sha256"]["core_unit"] = (
                hashlib.sha256(altered).hexdigest())
            with self.subTest(directive=directive), self.assertRaisesRegex(
                    release.ReleaseBlocked, "delegated namespace sandbox"):
                release.verify_v2_release_sources(alternate, source)
            route_unit.write_bytes(original)
        changed = repo / release.V2_SOURCE_PATHS["core_unit"]
        changed.write_bytes(b"changed unit")
        with self.assertRaisesRegex(release.ReleaseBlocked, "hash changed: core_unit"):
            release.verify_v2_release_sources(value, source)
        changed.unlink()
        with self.assertRaisesRegex(release.ReleaseBlocked, "missing: core_unit"):
            release.verify_v2_release_sources(value, source)

    def test_v1_candidate_guard_loads_and_rejects_wrong_live_backend(self):
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_v1_host_guard"]
        self.assertNotIn("/root/", path.read_text())
        spec = importlib.util.spec_from_file_location("orch21_v1_candidate_guard", path)
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        current = {
            "Id": "a" * 64, "Name": "/" + guard.BACKEND_NAME,
            "Image": "sha256:" + guard.CANDIDATE_BACKEND_IMAGE_SHA256,
            "State": {"Running": True}, "Config": {"Labels": {
                "org.abit.orch21.erp.release_id": guard.RELEASE_ID,
                "org.abit.orch21.erp.source_commit": guard.ERP_SOURCE_COMMIT,
                "org.abit.orch21.erp.source_tree": guard.ERP_SOURCE_TREE,
                "org.abit.orch21.erp.role": "backend-worker",
            }},
        }
        original = {
            "Id": guard.OLD_BACKEND_ID, "Name": "/orch21-retained-backend",
            "Image": "sha256:" + guard.OLD_BACKEND_IMAGE_SHA256,
            "State": {"Running": False},
        }
        with patch.object(guard.socket, "gethostname", return_value="UBUNTU-CODEX"):
            with patch.object(guard, "inspect_container", side_effect=[current, original]):
                self.assertEqual(guard.read_backend(),
                                 {"id": "a" * 64, "image": current["Image"]})
            changed = copy.deepcopy(current)
            changed["Image"] = "sha256:" + "f" * 64
            with patch.object(guard, "inspect_container", side_effect=[changed, original]):
                with self.assertRaisesRegex(RuntimeError, "GUEST_BACKEND_IDENTITY_CHANGED"):
                    guard.read_backend()
            # Reissued signed releases label their replacement containers with
            # the new release identity. A stale guard must not accept them by
            # dropping the label check or accepting an arbitrary release.
            for wrong_release in (
                    "ABIT-ORCH-21-20261204-v2",
                    "ABIT-ORCH-21-20261205-v2-r2",
                    "ABIT-ORCH-21-20261205-v2-r3-extra", "", None):
                changed = copy.deepcopy(current)
                changed["Config"]["Labels"]["org.abit.orch21.erp.release_id"] = wrong_release
                with self.subTest(release_id=wrong_release), patch.object(
                        guard, "inspect_container", side_effect=[changed, original]):
                    with self.assertRaisesRegex(RuntimeError, "GUEST_BACKEND_IDENTITY_CHANGED"):
                        guard.read_backend()
            changed_original = copy.deepcopy(original)
            changed_original["State"]["Running"] = True
            with patch.object(guard, "inspect_container",
                              side_effect=[current, changed_original]):
                with self.assertRaisesRegex(RuntimeError, "PRESERVED_BACKEND_IDENTITY_CHANGED"):
                    guard.read_backend()

    def test_v2_legacy_channel_requires_full_runtime_guard_readback(self):
        value = v2_manifest()
        receipts = self.v2_receipts(value)
        release.verify_v2_release_readbacks(receipts, value)
        for key, wrong in (
                ("host_guard_sha256", "0" * 64),
                ("runtime_manifest_sha256", "0" * 64),
                ("runtime_file_count", 205),
                ("backend_container_id", "0" * 64),
                ("unit_sha256", "0" * 64),
                ("operator_readback_verified", False),
                ("full_native_runtime_verified", False),
                ("no_legacy_fallback_restored", False),
                ("guard_probe_sha256", "invalid")):
            changed = copy.deepcopy(receipts)
            changed["erp_channel_client"]["legacy_v1_guard_readback"][key] = wrong
            with self.subTest(key=key), self.assertRaisesRegex(
                    release.ReleaseBlocked, "legacy v1 candidate runtime guard"):
                release.verify_v2_release_readbacks(changed, value)

    def test_v2_readbacks_require_exact_route_topology_and_restorable_erp_site(self):
        value = v2_manifest()
        receipts = self.v2_receipts(value)
        release.verify_v2_release_readbacks(receipts, value)
        changes = (
            ("owner", "operator_recovery", "owner_route_v2_readback", "owner_id", "other"),
            ("epoch", "operator_recovery", "owner_route_v2_readback", "route_epoch", 3),
            ("lease", "operator_recovery", "owner_route_v2_readback",
             "primary_lease_snapshot_sha256", "0" * 64),
            ("Core WSS parent UID", "operator_recovery", "owner_route_v2_readback",
             "erp_v2_control_parent_uid", 0),
            ("Core WSS parent mode", "operator_recovery", "owner_route_v2_readback",
             "erp_v2_control_parent_mode", 0o750),
            ("Core WSS token mode", "operator_recovery", "owner_route_v2_readback",
             "erp_v2_control_file_mode", 0o644),
            ("Core WSS token byte hash", "operator_recovery", "owner_route_v2_readback",
             "erp_v2_control_token_readback_sha256", "0" * 64),
            ("connection proof", "operator_recovery", "owner_route_v2_readback",
             "provider_connection_verified", False),
            ("private DB inode", "operator_recovery", "owner_route_v2_readback",
             "private_webui_db_ino", 1000),
            ("private DB owner", "operator_recovery", "owner_route_v2_readback",
             "private_webui_db_owner_user_verified", False),
            ("route held", "operator_recovery", "owner_route_v2_readback",
             "route_held_verified", False),
            ("old project", "operator_recovery", "owner_route_v2_readback",
             "old_project_invisible_verified", False),
            ("private new ledger", "operator_recovery", "owner_route_v2_readback",
             "new_ledger_private_verified", False),
            ("ERP event route", "operator_recovery", "owner_route_v2_readback",
             "event_route_verified", False),
            ("ERP event key bytes", "operator_recovery", "owner_route_v2_readback",
             "event_secret_readback_sha256", "0" * 64),
            ("primary PID", "operator_recovery", "owner_route_v2_readback",
             "old_primary_pid", True),
            ("primary start ticks", "operator_recovery", "owner_route_v2_readback",
             "old_primary_start_ticks", 0),
            ("primary stale PID", "operator_recovery", "owner_route_v2_readback",
             "old_primary_observed_at_unix", int(time.time()) - 301),
            ("primary launcher SHA", "operator_recovery", "owner_route_v2_readback",
             "old_primary_launcher_sha256", "0" * 64),
            ("primary cmdline SHA", "operator_recovery", "owner_route_v2_readback",
             "old_primary_cmdline_sha256", "bad"),
            ("primary ledger dev drift", "operator_recovery", "owner_route_v2_readback",
             "old_primary_ledger_dev", 178),
            ("primary ledger inode drift", "operator_recovery", "owner_route_v2_readback",
             "old_primary_ledger_ino", 1843),
            ("primary PID drift", "operator_recovery", "owner_route_v2_readback",
             "old_primary_pid_stable_during_readback", False),
            ("primary open ledger", "operator_recovery", "owner_route_v2_readback",
             "old_primary_open_ledger_path", "/other/agentic-governance.sqlite"),
            ("primary FD proof", "operator_recovery", "owner_route_v2_readback",
             "old_primary_open_fd_verified", False),
            ("worker old-project fence", "operator_recovery", "owner_route_v2_readback",
             "worker_old_project_recheck_verified", False),
            ("worker held dormancy", "operator_recovery", "owner_route_v2_readback",
             "worker_dormant_held_verified", False),
            ("binding", "erp_channel_client", "owner_route_v2_readback",
             "same_session_binding_verified", False),
            ("legacy", "erp_channel_client", "owner_route_v2_readback",
             "legacy_preserved", False),
            ("proxy", "erp_channel_client", "owner_route_v2_readback",
             "proxy_sha256", "0" * 64),
            ("http denial", "erp_channel_client", "owner_route_v2_readback",
             "proxy_http_denial_verified", False),
            ("wss upgrade", "erp_channel_client", "owner_route_v2_readback",
             "proxy_wss_upgrade_verified", False),
            ("event mTLS", "erp_channel_client", "owner_route_v2_readback",
             "event_http_mtls_verified", False),
            ("event HMAC rejection", "erp_channel_client", "owner_route_v2_readback",
             "event_http_hmac_rejection_verified", False),
            ("exact event POST", "erp_channel_client", "owner_route_v2_readback",
             "event_http_exact_post_verified", False),
            ("receipt GET mTLS", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_mtls_verified", False),
            ("receipt GET HMAC", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_hmac_rejection_verified", False),
            ("receipt GET original", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_exact_found_verified", False),
            ("receipt GET missing", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_missing_404_verified", False),
            ("receipt GET conflict", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_conflict_409_verified", False),
            ("receipt no replay", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_no_post_replay_verified", False),
            ("receipt probe", "erp_channel_client", "owner_route_v2_readback",
             "event_receipt_get_probe_sha256", "0" * 64),
            ("mTLS key digest", "erp_channel_client", "owner_route_v2_readback",
             "event_tls_client_key_readback_sha256", "0" * 64),
            ("mTLS key owner", "erp_channel_client", "owner_route_v2_readback",
             "event_tls_client_key_file_uid", 0),
            ("mTLS key mode", "erp_channel_client", "owner_route_v2_readback",
             "event_tls_client_key_file_mode", 0o644),
            ("mTLS bind", "erp_channel_client", "owner_route_v2_readback",
             "event_tls_client_bind_readonly_verified", False),
            ("mTLS chain", "erp_channel_client", "owner_route_v2_readback",
             "event_tls_client_chain_verified", False),
            ("guest operator installed hash", "erp_channel_client", "owner_route_v2_readback",
             "operator_installed_sha256", "0" * 64),
            ("guest operator owner", "erp_channel_client", "owner_route_v2_readback",
             "operator_file_uid", 1000),
            ("guest operator manifest", "erp_channel_client", "owner_route_v2_readback",
             "operator_manifest_readback_sha256", "0" * 64),
            ("guest journal private", "erp_channel_client", "owner_route_v2_readback",
             "post_journal_private_verified", False),
            ("guest journal uncertain", "erp_channel_client", "owner_route_v2_readback",
             "post_journal_uncertain_count", 1),
            ("proxy test digest", "erp_channel_client", "owner_route_v2_readback",
             "proxy_test_readback_sha256", "0" * 64),
            ("binding owner", "erp_channel_client", "owner_route_v2_readback",
             "owner_id", "other"),
            ("binding target", "erp_channel_client", "owner_route_v2_readback",
             "target_id", "other"),
            ("binding epoch", "erp_channel_client", "owner_route_v2_readback",
             "route_epoch", 3),
            ("binding digest", "erp_channel_client", "owner_route_v2_readback",
             "binding_test_sha256", "0" * 64),
            ("uncertain", "erp_channel_client", "owner_route_v2_readback",
             "uncertain_actions", 1),
            ("frontend", "erp_dependencies", "owner_route_v2_readback",
             "three_image_artifacts_verified", False),
            ("site", "erp_dependencies", "owner_route_v2_readback",
             "site_id", "other"),
            ("restore", "backup", "erp_site_v2", "restore_test_passed", False),
            ("records", "backup", "erp_site_v2", "records_preserved", False),
        )
        for name, kind, section, key, wrong in changes:
            with self.subTest(name=name):
                candidate = copy.deepcopy(receipts)
                candidate[kind][section][key] = wrong
                with self.assertRaises(release.ReleaseBlocked):
                    release.verify_v2_release_readbacks(candidate, value)
        for name, mutation in (
                ("source bytes", {"sha256": "0" * 64}),
                ("file owner", {"owner_uid": 1000}),
                ("writable file", {"mode": 0o666}),
                ("wrong path", {"path": "/tmp/unreviewed"})):
            with self.subTest(name="guest runtime " + name):
                candidate = copy.deepcopy(receipts)
                candidate["erp_channel_client"]["owner_route_v2_readback"][
                    "runtime_source_readback"]["module"].update(mutation)
                with self.assertRaises(release.ReleaseBlocked):
                    release.verify_v2_release_readbacks(candidate, value)
        for key, wrong in (
            ("route_installed_verified", False),
            ("secret_installed_verified", False),
            ("project_absent_before_install", False),
            ("project_absent_at_readback", False),
            ("v1_outbox_absent", False),
            ("outbox_project_route_absent", False),
            ("secret_sha256", "0" * 64),
            ("route_install_readback_sha256", "bad"),
        ):
            with self.subTest(event_install=key):
                candidate = copy.deepcopy(receipts)
                candidate["erp_dependencies"]["owner_route_v2_readback"][
                    "event_install"][key] = wrong
                with self.assertRaisesRegex(
                        release.ReleaseBlocked, "event route or inert Project proof is missing"):
                    release.verify_v2_release_readbacks(candidate, value)
        bool_container = copy.deepcopy(receipts)
        bool_container["erp_dependencies"]["owner_route_v2_readback"]["containers"]["db"]["preserved"] = 1
        with self.assertRaisesRegex(release.ReleaseBlocked, "image/container/site"):
            release.verify_v2_release_readbacks(bool_container, value)
        artifact = Path(receipts["backup"]["erp_site_v2"]["artifacts"]["erp_db"]["path"])
        linked = self.root / "v2-backup-linked"
        linked.symlink_to(artifact)
        linked_receipt = copy.deepcopy(receipts)
        linked_receipt["backup"]["erp_site_v2"]["artifacts"]["erp_db"]["path"] = str(linked)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            release.verify_v2_release_readbacks(linked_receipt, value)
        artifact.write_bytes(b"changed backup")
        with self.assertRaisesRegex(release.ReleaseBlocked, "backup artifact"):
            release.verify_v2_release_readbacks(receipts, value)

    def test_v2_preexisting_project_requires_signed_inert_before_after_readbacks(self):
        value = v2_manifest()
        receipts = self.v2_receipts(value)
        event = receipts["erp_dependencies"]["owner_route_v2_readback"]["event_install"]
        event["project_absent_before_install"] = False
        event["project_absent_at_readback"] = False
        event["preexisting_inert_project"] = {
            "governance_enabled_before_install": False,
            "governance_enabled_at_readback": False,
            "task_automation_enabled_before_install": False,
            "task_automation_enabled_at_readback": False,
            "task_count_before_install": 0,
            "task_count_at_readback": 0,
            "old_core_rows_before_install": 0,
            "old_core_rows_at_readback": 0,
            "v1_outbox_rows_before_install": 0,
            "v1_outbox_rows_at_readback": 0,
            "scheduler_disabled_before_install": True,
            "scheduler_disabled_at_readback": True,
            "before_readback_sha256": hashlib.sha256(b"inert-project-before").hexdigest(),
            "at_readback_sha256": hashlib.sha256(b"inert-project-after").hexdigest(),
        }
        release.verify_v2_release_readbacks(receipts, value)
        for name, key, wrong in (
            ("enabled governance", "governance_enabled_at_readback", True),
            ("enabled automation", "task_automation_enabled_before_install", True),
            ("existing task", "task_count_at_readback", 1),
            ("old Core work", "old_core_rows_before_install", 1),
            ("v1 outbox work", "v1_outbox_rows_at_readback", 1),
            ("boolean count", "task_count_at_readback", False),
            ("scheduler enabled", "scheduler_disabled_at_readback", False),
            ("invalid before digest", "before_readback_sha256", "0" * 64),
            ("invalid after digest", "at_readback_sha256", "bad"),
        ):
            with self.subTest(name=name):
                changed = copy.deepcopy(receipts)
                changed["erp_dependencies"]["owner_route_v2_readback"][
                    "event_install"]["preexisting_inert_project"][key] = wrong
                with self.assertRaisesRegex(
                        release.ReleaseBlocked, "inert Project proof is missing"):
                    release.verify_v2_release_readbacks(changed, value)
        for name, mutation in (
            ("missing proof", lambda e: e.pop("preexisting_inert_project")),
            ("mixed absence", lambda e: e.update(project_absent_at_readback=True)),
            ("bad outbox", lambda e: e.update(v1_outbox_absent=False)),
            ("extra field", lambda e: e.update(unreviewed=True)),
        ):
            with self.subTest(name=name):
                changed = copy.deepcopy(receipts)
                mutation(changed["erp_dependencies"]["owner_route_v2_readback"][
                    "event_install"])
                with self.assertRaisesRegex(
                        release.ReleaseBlocked, "inert Project proof is missing"):
                    release.verify_v2_release_readbacks(changed, value)

    def test_v2_canary_binds_saved_original_digests_and_one_erp_result(self):
        value = v2_manifest()
        required = {
            "dot_scope": {"job_id": "job-fixture", "invocation_id": "inv-fixture",
                          "account_id": hashlib.sha256(b"owner-account").hexdigest()},
            "erp_dependencies": self.v2_receipts(value)["erp_dependencies"],
        }
        core = value["owner_route_v2"]["core"]
        receipt = {
            "owner_id": core["owner_id"], "target_id": core["target_id"],
            "project_id": core["event_project_id"],
            "reply_account_id": required["dot_scope"]["account_id"],
            "reply_root_id": "reply-root-fixture",
            "reply_message_id": "reply-message-fixture",
            "model_reply_sha256": hashlib.sha256(b"model-reply").hexdigest(),
            "relay_observation_sha256": hashlib.sha256(b"relay-observation").hexdigest(),
            "owner_account_authenticated_verified": True,
            "relay_v2_original_observation_verified": True,
            "edge_v2_original_call_verified": True,
            "same_original_reply_root_verified": True,
            "model_reply_count": 1, "additional_send_count": 0,
            "event_route_install_readback_sha256": required["erp_dependencies"][
                "owner_route_v2_readback"]["event_install"]["route_install_readback_sha256"],
            "event_id": "erp-" + hashlib.sha256(b"first-event").hexdigest(),
            "project_route_pin_sha256": hashlib.sha256(b"project-route").hexdigest(),
            "outbox_route_sha256": hashlib.sha256(b"outbox-route").hexdigest(),
            "outbox_sha256": hashlib.sha256(b"outbox").hexdigest(),
            "first_event_project_pin_created": True,
            "outbox_route_choice_pinned": True,
            "legacy_v1_event_absent": True,
            "v2_event_ack_verified": True,
            "route_epoch": core["route_epoch"], "session_id": "session-fixture",
            "action_key": "action-fixture", "operation": "record_result",
            "job_id": "job-fixture",
            "invocation_id": "inv-fixture", "site_id": value["native_erp_site_id"],
            "deployed_app_commit": value["native_erp_deployment"]["app_commit"],
            "session_binding_sha256": hashlib.sha256(b"binding").hexdigest(),
            "packet_sha256": hashlib.sha256(b"packet").hexdigest(),
            "handoff_sha256": hashlib.sha256(b"handoff").hexdigest(),
            "result_sha256": hashlib.sha256(b"result").hexdigest(),
            "original_receipt_sha256": hashlib.sha256(b"original").hexdigest(),
            "signed_receipt_verified": True,
            "original_receipt_verified": True, "readback_verified": True,
            "result_count": 1, "duplicate_count": 0,
        }
        release.verify_v2_canary(receipt, value, required)
        for key, wrong in (
            ("owner_id", "other"), ("target_id", "other"), ("route_epoch", 3),
            ("route_epoch", 2.0),
            ("session_id", ""), ("action_key", ""), ("operation", ""),
            ("job_id", "other"),
            ("invocation_id", "other"), ("site_id", "other"),
            ("deployed_app_commit", "f" * 40),
            ("project_id", "PROJ-other"),
            ("event_route_install_readback_sha256", "0" * 64),
            ("event_id", "erp-invalid"),
            ("project_route_pin_sha256", "0" * 64),
            ("outbox_route_sha256", "0" * 64),
            ("outbox_sha256", "0" * 64),
            ("first_event_project_pin_created", False),
            ("outbox_route_choice_pinned", False),
            ("legacy_v1_event_absent", False),
            ("v2_event_ack_verified", False),
            ("session_binding_sha256", "0" * 64),
            ("packet_sha256", "0" * 64), ("handoff_sha256", "0" * 64),
            ("result_sha256", "0" * 64), ("original_receipt_sha256", "0" * 64),
            ("signed_receipt_verified", False),
            ("original_receipt_verified", False), ("readback_verified", False),
            ("result_count", True), ("result_count", 2),
            ("duplicate_count", 1),
        ):
            with self.subTest(key=key, wrong=wrong), self.assertRaises(release.ReleaseBlocked):
                release.verify_v2_canary({**receipt, key: wrong}, value, required)
        with self.assertRaises(release.ReleaseBlocked):
            release.verify_v2_canary({key: item for key, item in receipt.items()
                                      if key != "original_receipt_sha256"}, value, required)

    def test_v2_preflight_holds_before_receipts_when_source_units_are_absent(self):
        _, source, _, _, _, _ = self.files()
        value = v2_manifest()
        staged_client = source.parents[1] / release.CHANNEL_CLIENT_SOURCE
        self.assertEqual(staged_client.read_bytes(), CHANNEL_BYTES)
        path, digest = self.package(value)
        with patch.object(release, "verify_source_identity", return_value=value["worktree"]["head"]):
            result = release.preflight(path, digest, self.root, self.root, source,
                                       check_services=False)
        self.assertFalse(result["ready"])
        self.assertTrue(any("v2 staged source is missing: core_app" in item
                            for item in result["blockers"]))

    def test_v2_preflight_cannot_use_old_core_adapter_even_with_all_source_staged(self):
        _, source, _, _, _, _ = self.files()
        value = v2_manifest()
        repo = source.parents[1]
        for label, rel in release.V2_SOURCE_PATHS.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(v2_source_bytes(label))
        path, digest = self.package(value)
        with patch.object(release, "verify_source_identity",
                          return_value=value["worktree"]["head"]), \
             patch.object(release, "APPROVED_CORE_ACTIVATION", object()), \
             patch.object(release.ManifestFileApplier, "validate_plan",
                          side_effect=AssertionError("legacy file plan used")):
            result = release.preflight(path, digest, self.root, self.root, source,
                                       check_services=False)
        self.assertFalse(result["ready"])
        self.assertNotIn("legacy file plan used", result["blockers"])
        self.assertIn("approved separate owner-route v2 activation/rollback adapter is unavailable",
                      result["blockers"])

    def v2_activation_fixture(self):
        _, source, _, _, _, _ = self.files()
        value = v2_manifest()
        repo = source.parents[1]
        for label, rel in release.V2_SOURCE_PATHS.items():
            staged = repo / rel
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_bytes(v2_source_bytes(label))
        path, digest = self.package(value)
        receipts_dir = self.root / "v2-receipts"
        receipts_dir.mkdir()
        receipts = self.v2_receipts(value)
        receipts["operator_recovery"].update({
            "release_id": value["release_id"],
            "owner_id": "operator-fixture",
            "maintenance_epoch": 7,
            "original_request_replayed": False,
        })
        trust, private, _ = self.pinned_trust()
        core = value["owner_route_v2"]["core"]
        guest = value["owner_route_v2"]["guest"]
        prepare = release._v2_prepare_command(
            value, digest, value["worktree"]["head"], "operator-fixture", 7)
        prepare_ack = {
            "schema": "abit.dot-only.release-receipt.v1",
            "kind": "operator_recovery", "status": "accepted",
            "manifest_sha256": digest, "commit": value["worktree"]["head"],
            "release_id": value["release_id"],
            "attestation_type": "v2_owner_route_prepare_ack",
            "command_sha256": hashlib.sha256(
                release.canonical_json(prepare)).hexdigest(),
            "command_id": prepare["route"]["command_id"],
            "resulting_route": receipts["operator_recovery"][
                "owner_route_v2_readback"]["held_route_row"],
            "original_request_replayed": False,
        }
        prepare_envelope = {
            "receipt": prepare_ack,
            "signature": base64.b64encode(
                private["operator_recovery"].sign(
                    release.canonical_json(prepare_ack))).decode(),
        }
        prepare_bytes = release.canonical_json(prepare_envelope) + b"\n"
        (receipts_dir / (value["release_id"] + ".v2-prepare.json")).write_bytes(
            prepare_bytes)
        receipts["operator_recovery"]["owner_route_v2_readback"][
            "held_prepare_ack_sha256"] = hashlib.sha256(prepare_bytes).hexdigest()
        expected_journal = release._v2_guest_journal_baseline(
            guest, receipts["erp_channel_client"]["owner_route_v2_readback"])

        class Actions:
            def __init__(self, *, lose_ack=False):
                self.route = receipts["operator_recovery"]["owner_route_v2_readback"][
                    "held_route_row"].copy()
                self.enable_count = 0
                self.lose_ack = lose_ack
                self.commands = []
                self.services = {
                    core["service"]: "active",
                    core["worker_service"]: "active",
                    "abit-ai-owner-route-v2-ssh-tunnel.service": "active",
                    guest["service"]: "active",
                    "abit-erp-owner-route-v2-forwarder.service": "active",
                }

            def read_completed_erp_baseline(self, *, v2_state):
                return receipts["erp_dependencies"]["completed_erp_baseline"]["baseline_sha256"]

            def read_new_v2_services(self):
                return self.services.copy()

            def read_old_primary_identity(self):
                return copy.deepcopy(core["old_primary_identity"])

            def read_private_webui_db(self):
                return release._v2_private_webui_db_state(
                    core, receipts["operator_recovery"]["owner_route_v2_readback"])

            def read_owner_route(self):
                return self.route.copy()

            def read_guest_post_journal(self):
                return copy.deepcopy(expected_journal)

            def enable_owner_route(self, command):
                self.enable_count += 1
                self.commands.append(copy.deepcopy(command))
                self.route = {
                    "owner": core["owner_id"],
                    "connection_hash": core["connection_hash"],
                    "target_id": core["target_id"],
                    "key_sha256": core["trust"]["signing_public_sha256"],
                    "epoch": core["route_epoch"], "state": "enabled",
                }
                if self.lose_ack:
                    raise TimeoutError("CAS committed, acknowledgement lost")
                ack = {
                    "schema": "abit.dot-only.release-receipt.v1",
                    "kind": "operator_recovery", "status": "accepted",
                    "manifest_sha256": digest,
                    "commit": value["worktree"]["head"],
                    "release_id": value["release_id"],
                    "attestation_type": "v2_owner_route_enable_ack",
                    "command_sha256": hashlib.sha256(
                        release.canonical_json(command)).hexdigest(),
                    "command_id": command["route"]["command_id"],
                    "resulting_route": self.route.copy(),
                    "original_request_replayed": False,
                }
                envelope = {
                    "receipt": ack,
                    "signature": base64.b64encode(
                        private["operator_recovery"].sign(
                            release.canonical_json(ack))).decode(),
                }
                (receipts_dir / (value["release_id"] + ".v2-enable.json")).write_text(
                    json.dumps(envelope))
                return True

            def read_deployed_v2_identity(self):
                return release._v2_deployed_identity(
                    value, digest, value["worktree"]["head"])

        return value, path, digest, source, receipts_dir, trust, private, receipts, Actions

    def test_v2_activation_rejects_inactive_guest_before_any_cas(self):
        value, path, digest, source, receipts_dir, trust, private, receipts, Actions = (
            self.v2_activation_fixture())
        actions = Actions()
        guest_service = value["owner_route_v2"]["guest"]["service"]
        actions.services[guest_service] = "inactive"
        with patch.object(release, "APPROVED_V2_ACTIVATION", actions), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": value["worktree"]["head"], "blockers": []}), \
             patch.object(release, "verify_source_identity",
                          return_value=value["worktree"]["head"]), \
             patch.object(release, "_verify_required_receipts",
                          return_value=(receipts, [])), \
             patch.object(release, "_trusted_key",
                          return_value=trust / "operator_recovery.pem"):
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "services are not all active before CAS"):
                release.apply_v2_release(
                    path, digest, receipts_dir, trust, source,
                    actions=actions, check_services=False)
        self.assertEqual(actions.enable_count, 0)
        self.assertFalse((receipts_dir / (
            value["release_id"] + ".v2-activation.journal.jsonl")).exists())

    def test_v2_activation_requires_signed_original_cas_and_live_readback(self):
        value, path, digest, source, receipts_dir, trust, private, receipts, Actions = (
            self.v2_activation_fixture())
        actions = Actions()
        with patch.object(release, "APPROVED_V2_ACTIVATION", actions), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": value["worktree"]["head"], "blockers": []}), \
             patch.object(release, "verify_source_identity",
                          return_value=value["worktree"]["head"]), \
             patch.object(release, "_verify_required_receipts",
                          return_value=(receipts, [])), \
             patch.object(release, "_trusted_key",
                          return_value=trust / "operator_recovery.pem"):
            result = release.apply_v2_release(
                path, digest, receipts_dir, trust, source,
                actions=actions, check_services=False)
        self.assertTrue(result["acceptance_pending"])
        self.assertEqual(result["route_epoch"], 2)
        self.assertEqual(actions.enable_count, 1)
        self.assertEqual(actions.commands[0]["route"]["expected_epoch"], 1)
        self.assertEqual(actions.commands[0]["route"]["state"], "enabled")
        phases = [json.loads(line)["phase"] for line in Path(result["journal"]).read_text().splitlines()]
        self.assertEqual(phases, [
            "opened", "v2_prepared_verified", "v2_enable_intent",
            "v2_enable_ack_verified", "v2_deployment_verified",
            "v2_deployed_pending_canary",
        ])

    def test_v2_acceptance_requires_signed_journal_and_one_original_result(self):
        value, path, digest, source, receipts_dir, trust, private, receipts, Actions = (
            self.v2_activation_fixture())
        actions = Actions()
        commit = value["worktree"]["head"]
        core = value["owner_route_v2"]["core"]
        receipts["dot_scope"] = {
            "job_id": "job-fixture", "invocation_id": "inv-fixture",
            "account_id": hashlib.sha256(b"owner-account").hexdigest(),
        }
        rows = {"rows_sha256": hashlib.sha256(b"guest-rows").hexdigest(),
                "row_counts": {"prepared": 0, "sent": 0,
                               "confirmed": 1, "uncertain": 0}}
        actions.read_guest_post_journal_rows = lambda: copy.deepcopy(rows)

        def sign(kind, receipt, filename):
            envelope = {"receipt": receipt, "signature": base64.b64encode(
                private[kind].sign(release.canonical_json(receipt))).decode()}
            (receipts_dir / filename).write_text(json.dumps(envelope))

        with patch.object(release, "APPROVED_V2_ACTIVATION", actions), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": commit, "blockers": []}), \
             patch.object(release, "verify_source_identity", return_value=commit), \
             patch.object(release, "_verify_required_receipts",
                          return_value=(receipts, [])), \
             patch.object(release, "_trusted_key",
                          side_effect=lambda _root, kind: trust / (kind + ".pem")):
            result = release.apply_v2_release(
                path, digest, receipts_dir, trust, source,
                actions=actions, check_services=False)
            self.assertTrue(result["acceptance_pending"])
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "deployment journal receipt is unavailable"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)
            activation_sha = release.verify_v2_activation_journal(
                Path(result["journal"]), receipts_dir, trust,
                value, digest, commit, receipts["operator_recovery"])
            operator_id, epoch = release.operator_binding(receipts["operator_recovery"])
            deployment = {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "operator_recovery", "status": "accepted",
                "manifest_sha256": digest, "commit": commit,
                "release_id": value["release_id"], "owner_id": operator_id,
                "maintenance_epoch": epoch,
                "attestation_type": "v2_activation_journal",
                "deployed_commit": commit,
                "activation_journal_sha256": activation_sha,
                "original_request_replayed": False,
            }
            sign("operator_recovery", deployment, "operator_deployment.json")
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "post-release evidence is unavailable"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)
            event_sha = receipts["erp_dependencies"]["owner_route_v2_readback"][
                "event_install"]["route_install_readback_sha256"]
            erp = {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "erp_readback", "status": "accepted",
                "manifest_sha256": digest, "commit": commit,
                "release_id": value["release_id"], "deployed_commit": commit,
                "activation_journal_sha256": activation_sha,
                "original_request_replayed": False,
                "owner_id": core["owner_id"], "target_id": core["target_id"],
                "project_id": core["event_project_id"],
                "reply_account_id": receipts["dot_scope"]["account_id"],
                "reply_root_id": "reply-root-fixture",
                "reply_message_id": "reply-message-fixture",
                "model_reply_sha256": hashlib.sha256(b"model-reply").hexdigest(),
                "relay_observation_sha256": hashlib.sha256(b"relay-observation").hexdigest(),
                "owner_account_authenticated_verified": True,
                "relay_v2_original_observation_verified": True,
                "edge_v2_original_call_verified": True,
                "same_original_reply_root_verified": True,
                "model_reply_count": 1, "additional_send_count": 0,
                "event_route_install_readback_sha256": event_sha,
                "event_id": "erp-" + hashlib.sha256(b"first-event").hexdigest(),
                "project_route_pin_sha256": hashlib.sha256(b"project-route").hexdigest(),
                "outbox_route_sha256": hashlib.sha256(b"outbox-route").hexdigest(),
                "outbox_sha256": hashlib.sha256(b"outbox").hexdigest(),
                "first_event_project_pin_created": True,
                "outbox_route_choice_pinned": True,
                "legacy_v1_event_absent": True,
                "v2_event_ack_verified": True,
                "route_epoch": core["route_epoch"],
                "session_id": "session-fixture", "action_key": "action-fixture",
                "operation": "record_result", "job_id": "job-fixture",
                "invocation_id": "inv-fixture", "site_id": value["native_erp_site_id"],
                "deployed_app_commit": value["native_erp_deployment"]["app_commit"],
                "session_binding_sha256": hashlib.sha256(b"binding").hexdigest(),
                "packet_sha256": hashlib.sha256(b"packet").hexdigest(),
                "handoff_sha256": hashlib.sha256(b"handoff").hexdigest(),
                "result_sha256": hashlib.sha256(b"result").hexdigest(),
                "original_receipt_sha256": hashlib.sha256(b"original").hexdigest(),
                "signed_receipt_verified": True,
                "original_receipt_verified": True, "readback_verified": True,
                "result_count": 1, "duplicate_count": 0,
                "guest_post_journal_rows": copy.deepcopy(rows),
            }
            successor = {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "successor", "status": "idle_verified",
                "manifest_sha256": digest, "commit": commit,
                "release_id": value["release_id"], "deployed_commit": commit,
                "activation_journal_sha256": activation_sha,
                "original_request_replayed": False,
                "idle_reason": "no eligible successor at canary readback",
            }
            sign("erp_readback", erp, "erp_readback.json")
            sign("successor", successor, "successor.json")
            accepted = release.verify_v2_acceptance(
                path, digest, receipts_dir, trust, source, actions=actions)
            self.assertEqual((accepted["accepted"], accepted["result_count"],
                              accepted["duplicate_count"]), (True, 1, 0))
            prepare_path = receipts_dir / (
                value["release_id"] + ".v2-prepare.json")
            prepare_bytes = prepare_path.read_bytes()
            prepare_path.write_bytes(prepare_bytes + b" ")
            with self.assertRaisesRegex(
                    release.ReleaseBlocked, "held prepare acknowledgement"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)
            prepare_path.write_bytes(prepare_bytes)
            canary_path = receipts_dir / "erp_readback.json"
            signed_canary = json.loads(canary_path.read_text())
            canary_path.write_text(json.dumps({**signed_canary, "signature": "A" * 88}))
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "post-release evidence is unavailable"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)
            sign("erp_readback", erp, "erp_readback.json")
            sign("erp_readback", {**erp, "duplicate_count": 1}, "erp_readback.json")
            with self.assertRaisesRegex(release.ReleaseBlocked, "one result"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)
            sign("erp_readback", erp, "erp_readback.json")
            rows["row_counts"]["uncertain"] = 1
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "uncertain or changed rows"):
                release.verify_v2_acceptance(
                    path, digest, receipts_dir, trust, source, actions=actions)

    def test_v2_unknown_cas_holds_without_replay_or_legacy_action(self):
        value, path, digest, source, receipts_dir, trust, private, receipts, Actions = (
            self.v2_activation_fixture())
        actions = Actions(lose_ack=True)
        with self.assertRaisesRegex(release.ReleaseBlocked, "activation/rollback adapter"):
            release.apply_v2_release(
                path, digest, receipts_dir, trust, source,
                actions=actions, check_services=False)
        with patch.object(release, "APPROVED_V2_ACTIVATION", actions), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": value["worktree"]["head"], "blockers": []}), \
             patch.object(release, "verify_source_identity",
                          return_value=value["worktree"]["head"]), \
             patch.object(release, "_verify_required_receipts",
                          return_value=(receipts, [])), \
             patch.object(release, "_trusted_key",
                          return_value=trust / "operator_recovery.pem"):
            with self.assertRaisesRegex(
                    release.ReleaseBlocked, "no command or native request was replayed"):
                release.apply_v2_release(
                    path, digest, receipts_dir, trust, source,
                    actions=actions, check_services=False)
            with self.assertRaisesRegex(
                    release.ReleaseBlocked, "prepared primary/route/guest journal drift"):
                release.apply_v2_release(
                    path, digest, receipts_dir, trust, source,
                    actions=actions, check_services=False)
        self.assertEqual(actions.enable_count, 1)
        journal = receipts_dir / (value["release_id"] + ".v2-activation.journal.jsonl")
        phases = [json.loads(line)["phase"] for line in journal.read_text().splitlines()]
        self.assertEqual(phases[-1], "held_for_operator_reconciliation")

    def test_v2_manual_rollback_needs_signed_approval_and_holds_unknown_cas(self):
        value, path, digest, source, receipts_dir, trust, private, receipts, Actions = (
            self.v2_activation_fixture())
        actions = Actions()
        with patch.object(release, "APPROVED_V2_ACTIVATION", actions), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": value["worktree"]["head"], "blockers": []}), \
             patch.object(release, "verify_source_identity",
                          return_value=value["worktree"]["head"]), \
             patch.object(release, "_verify_required_receipts",
                          return_value=(receipts, [])), \
             patch.object(release, "_trusted_key",
                          side_effect=lambda _root, kind: trust / (kind + ".pem")):
            release.apply_v2_release(
                path, digest, receipts_dir, trust, source,
                actions=actions, check_services=False)
            def sign(kind, receipt, filename):
                envelope = {
                    "receipt": receipt,
                    "signature": base64.b64encode(
                        private[kind].sign(release.canonical_json(receipt))).decode(),
                }
                (receipts_dir / filename).write_text(json.dumps(envelope))
            operator = {
                **receipts["operator_recovery"],
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "operator_recovery", "status": "accepted",
                "manifest_sha256": digest, "commit": value["worktree"]["head"],
            }
            sign("operator_recovery", operator, "operator_recovery.json")
            sign("erp_dependencies", {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "erp_dependencies", "status": "verified",
                "manifest_sha256": digest, "commit": value["worktree"]["head"],
                **receipts["erp_dependencies"],
            }, "erp_dependencies.json")
            with self.assertRaisesRegex(
                    release.ReleaseBlocked, "signed rollback evidence is incomplete"):
                release.rollback_v2_release(
                    path, digest, receipts_dir, trust, source, actions=actions)
            activation_sha = release.verify_v2_activation_journal(
                receipts_dir / (value["release_id"] + ".v2-activation.journal.jsonl"),
                receipts_dir, trust, value, digest, value["worktree"]["head"], operator)
            core = value["owner_route_v2"]["core"]
            approval = {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "release_approval", "status": "approved",
                "manifest_sha256": digest, "commit": value["worktree"]["head"],
                "release_id": value["release_id"],
                "approved_by": value["release_authorization"]["signoff_policy"]["operator_id"],
                "approved_at": "2026-12-04T12:00:00Z",
                "signoff_mode": "owner_delegated_single_operator",
                "delegation_source_sha256": value["release_authorization"]["signoff_policy"]["delegation_source_sha256"],
                "independent_human_review_claimed": False,
                "attestation_type": "v2_manual_rollback",
                "rollback_policy": "retain_verified_completed_erp",
                "completed_erp_baseline_sha256": receipts["erp_dependencies"]["completed_erp_baseline"]["baseline_sha256"],
                "erp_stage_rollback_permitted": False,
                "activation_journal_sha256": activation_sha,
                "owner_id": core["owner_id"], "target_id": core["target_id"],
                "expected_epoch": core["route_epoch"],
                "original_request_replayed": False,
            }
            sign("release_approval", approval,
                 value["release_id"] + ".v2-rollback-approval.json")
            counts = {"hold": 0, "stop": 0, "restore": 0}
            def unknown_hold(_command):
                counts["hold"] += 1
                raise TimeoutError("hold committed, acknowledgement lost")
            actions.hold_owner_route = unknown_hold
            actions.stop_new_v2_services = lambda _services: counts.__setitem__(
                "stop", counts["stop"] + 1)
            actions.restore_erp_images = lambda _images: counts.__setitem__(
                "restore", counts["restore"] + 1)
            with self.assertRaisesRegex(
                    release.ReleaseBlocked, "no command or native request was replayed"):
                release.rollback_v2_release(
                    path, digest, receipts_dir, trust, source, actions=actions)
        self.assertEqual(counts, {"hold": 1, "stop": 0, "restore": 0})
        journal = receipts_dir / (value["release_id"] + ".v2-rollback.journal.jsonl")
        phases = [json.loads(line)["phase"] for line in journal.read_text().splitlines()]
        self.assertEqual(phases[-1], "held_for_operator_reconciliation")

    def test_v2_fixed_core_operator_fences_unknown_cas(self):
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["core_operator"]
        spec = importlib.util.spec_from_file_location("v2_core_operator_fixture", path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        private_dir = self.root / "private-ledger"
        private_dir.mkdir(mode=0o700)
        ledger = private_dir / "agentic-governance.sqlite"
        ledger.write_bytes(b"private fixture")
        ledger.chmod(0o600)
        value = v2_manifest()
        core = value["owner_route_v2"]["core"]
        command = release._v2_enable_command(
            value, "b" * 64, value["worktree"]["head"], "operator-fixture", 1)
        prepare = release._v2_prepare_command(
            value, "b" * 64, value["worktree"]["head"], "operator-fixture", 1)
        pins = {
            "APPROVED_LEDGER_PATH": str(ledger), "APPROVED_OWNER_UID": os.geteuid(),
            "APPROVED_OWNER_ID": core["owner_id"],
            "APPROVED_TARGET_ID": core["target_id"],
            "APPROVED_CONNECTION_HASH": core["connection_hash"],
            "APPROVED_KEY_SHA256": core["trust"]["signing_public_sha256"],
            "APPROVED_HELD_EPOCH": core["held_route_epoch"],
            "APPROVED_FINAL_EPOCH": core["route_epoch"],
            "APPROVED_RELEASE_ID": value["release_id"],
        }
        before = {"owner": core["owner_id"],
                  "connection_hash": core["connection_hash"],
                  "target_id": core["target_id"],
                  "key_sha256": core["trust"]["signing_public_sha256"],
                  "epoch": core["held_route_epoch"], "state": "held"}
        class FailingRegistry:
            calls = 0
            def __init__(self, _ledger):
                self.ledger = _ledger
            def get(self, _owner):
                return before
            def operator_cas(self, **_route):
                FailingRegistry.calls += 1
                raise TimeoutError("unknown CAS outcome")
        class PreparingRegistry:
            calls = 0
            def __init__(self, _ledger):
                self.ledger = _ledger
            def get(self, _owner):
                return None
            def operator_cas(self, **route):
                PreparingRegistry.calls += 1
                return {key: route[key] for key in
                        ("owner", "connection_hash", "target_id", "key_sha256")} | {
                            "epoch": 1, "state": "held"}
        with patch.multiple(helper, **pins):
            self.assertIsNone(helper.read_route(
                registry_factory=PreparingRegistry, allow_absent=True))
            with self.assertRaisesRegex(ValueError, "route readback differs"):
                helper.read_route(registry_factory=PreparingRegistry)
            self.assertEqual(helper.execute(
                prepare, registry_factory=PreparingRegistry), {
                    **{key: prepare["route"][key] for key in
                       ("owner", "connection_hash", "target_id", "key_sha256")},
                    "epoch": 1, "state": "held"})
            with self.assertRaises(FileExistsError):
                helper.execute(prepare, registry_factory=PreparingRegistry)
            wrong = copy.deepcopy(command)
            wrong["route"]["target_id"] = "other"
            with self.assertRaisesRegex(ValueError, "identity or epoch differs"):
                helper.execute(wrong, registry_factory=FailingRegistry)
            with self.assertRaises(TimeoutError):
                helper.execute(command, registry_factory=FailingRegistry)
            with self.assertRaises(FileExistsError):
                helper.execute(command, registry_factory=FailingRegistry)
        self.assertEqual(FailingRegistry.calls, 1)
        self.assertEqual(PreparingRegistry.calls, 1)
        prepare_intent = private_dir / (
            "operator-" + prepare["route"]["command_id"] + ".intent")
        self.assertEqual(prepare_intent.read_text().strip(),
                         hashlib.sha256(release.canonical_json(prepare)).hexdigest())
        intent = private_dir / ("operator-" + command["route"]["command_id"] + ".intent")
        self.assertEqual(intent.read_text().strip(),
                         hashlib.sha256(release.canonical_json(command)).hexdigest())

    def test_v2_guest_snapshot_counts_all_phases_and_matches_rollback_contract(self):
        """The guest's stopped-writer snapshot must be accepted with zero rows."""
        source = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_eight_operator"]
        spec = importlib.util.spec_from_file_location("v2_guest_operator_snapshot", source)
        guest_operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest_operator)
        private = self.root / "guest-journal"
        private.mkdir(mode=0o700)
        proc_fixture = self.root / "empty-proc"
        proc_fixture.mkdir()
        journal = private / "post.sqlite"
        with sqlite3.connect(journal) as db:
            db.execute("""CREATE TABLE guest_post_v2 (
                request_id TEXT PRIMARY KEY, target_id TEXT, route_epoch INTEGER,
                owner_id TEXT, fingerprint TEXT, body_sha256 TEXT, phase TEXT,
                status INTEGER, response_headers TEXT, response_body BLOB)""")
        journal.chmod(0o600)
        manifest = {"release_id": "ABIT-ORCH-21-fixture-12345678",
                    "journal_writer_unit": "abit-erp-agentic-channel-v2.service",
                    "journal_owner_uid": os.geteuid(), "containers": {}}
        original_path = Path

        def fixture_path(value):
            return proc_fixture if str(value) == "/proc" else original_path(value)

        def capture():
            output = types.SimpleNamespace(buffer=io.BytesIO())
            error = io.StringIO()
            with patch.object(guest_operator, "JOURNAL", journal), \
                 patch.object(guest_operator, "Path", side_effect=fixture_path), \
                 patch.object(guest_operator.subprocess, "check_output",
                              return_value="LoadState=loaded\nActiveState=inactive\n"), \
                 patch.object(guest_operator.sys, "stdout", output), \
                 patch.object(guest_operator.sys, "stderr", error):
                guest_operator.snapshot_journal(manifest, "a" * 64, "b" * 64)
            self.assertTrue(error.getvalue().startswith("ORCH21_SNAPSHOT_RECEIPT="))
            receipt = json.loads(error.getvalue().split("=", 1)[1])
            artifact = self.root / "snapshot.sqlite"
            artifact.write_bytes(output.buffer.getvalue())
            self.assertEqual(receipt["journal"]["artifact_sha256"],
                             hashlib.sha256(artifact.read_bytes()).hexdigest())
            self.assertTrue(release._v2_journal_snapshot(
                {**receipt["journal"], "artifact_path": str(artifact)},
                {"post_journal_path": str(journal)}))
            return receipt["journal"]["row_counts"]

        self.assertEqual(capture(), {"prepared": 0, "sent": 0,
                                     "confirmed": 0, "uncertain": 0})
        with sqlite3.connect(journal) as db:
            db.execute("""INSERT INTO guest_post_v2
                (request_id, target_id, route_epoch, owner_id, fingerprint,
                 body_sha256, phase) VALUES (?,?,?,?,?,?,'confirmed')""",
                       ("request-1", "target-1", 1, "owner-1", "fingerprint", "hash"))
        self.assertEqual(capture(), {"prepared": 0, "sent": 0,
                                     "confirmed": 1, "uncertain": 0})

    def test_v2_core_operator_reads_private_and_old_identity_without_live_state(self):
        helper_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["core_operator"]
        spec = importlib.util.spec_from_file_location("v2_core_read_fixture", helper_path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        owner = os.geteuid()
        private = self.root / "private"
        old = self.root / "old"
        private.mkdir(mode=0o700)
        old.mkdir(mode=0o700)
        private.chmod(0o700)
        ledger = private / "agentic-governance.sqlite"
        ledger.write_bytes(b"private-ledger")
        ledger.chmod(0o600)
        old_ledger = old / "agentic-governance.sqlite"
        old_ledger.write_bytes(b"old-ledger")
        old_ledger.chmod(0o600)
        private_db = private / "webui.db"
        private_db.write_bytes(b"private-db")
        private_db.chmod(0o600)
        old_db = old / "webui.db"
        old_db.write_bytes(b"old-db")
        backup = private / "webui.db.backup"
        backup.write_bytes(b"private-backup")
        backup.chmod(0o600)
        launcher = self.root / "run-production.py"
        launcher.write_bytes(b"reviewed launcher")
        launcher.chmod(0o644)
        proc_root = self.root / "proc"
        proc = proc_root / "123"
        proc.mkdir(parents=True)
        (proc / "status").write_text("Uid:\t" + " ".join([str(owner)] * 4) + "\n")
        python_path = self.root / "python"
        cmdline = (str(python_path) + "\0" + str(launcher) + "\0").encode()
        (proc / "cmdline").write_bytes(cmdline)
        (proc / "stat").write_text(
            "123 (python) " + " ".join(["S"] + ["1"] * 18 + ["456"]) + "\n")
        old_mount = proc / "root" / old.relative_to("/")
        old_mount.mkdir(parents=True)
        os.link(old_ledger, old_mount / old_ledger.name)
        os.link(old_db, old_mount / old_db.name)
        pins = {
            "APPROVED_LEDGER_PATH": str(ledger),
            "APPROVED_OWNER_UID": owner,
            "APPROVED_OWNER_ID": "owner-fixture",
            "APPROVED_TARGET_ID": "target-fixture",
            "APPROVED_CONNECTION_HASH": "a" * 64,
            "APPROVED_KEY_SHA256": "b" * 64,
            "APPROVED_HELD_EPOCH": 1,
            "APPROVED_FINAL_EPOCH": 2,
            "APPROVED_RELEASE_ID": "ABIT-ORCH-21-fixture-12345678",
            "APPROVED_OLD_LEDGER_PATH": str(old_ledger),
            "OLD_PRIMARY_LAUNCHER": launcher,
            "OLD_PRIMARY_PYTHON": python_path,
            "PROC_ROOT": proc_root,
        }
        stack = []
        try:
            for name, value in pins.items():
                patcher = patch.object(helper, name, value)
                patcher.start()
                stack.append(patcher)
            with patch.object(helper.subprocess, "run", return_value=types.SimpleNamespace(
                    stdout="MainPID=123\nActiveState=active\n", stderr="")):
                primary = helper.read_old_primary_identity()
                self.assertEqual(primary["pid"], 123)
                self.assertEqual(primary["start_ticks"], 456)
                self.assertEqual(primary["ledger_ino"], old_ledger.stat().st_ino)
                observed = helper.read_private_webui_db()
                self.assertEqual(observed["backup_sha256"],
                                 hashlib.sha256(b"private-backup").hexdigest())
                self.assertTrue(observed["distinct_inode_verified"])
                backup.unlink()
                os.link(private_db, backup)
                with self.assertRaisesRegex(ValueError, "identity differs"):
                    helper.read_private_webui_db()
        finally:
            for patcher in reversed(stack):
                patcher.stop()

    def test_v2_fixed_operator_transport_uses_only_pinned_argv(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_transport_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        helper = self.root / "fixed-core-helper.py"
        helper.write_bytes(b"fixed helper")
        ssh_config = self.root / "ssh_config"
        ssh_config.write_bytes(b"fixed ssh config")
        ssh_config.chmod(0o600)
        known_hosts = self.root / "known_hosts"
        known_hosts.write_bytes(b"fixed host key")
        known_hosts.chmod(0o600)
        known_hosts_sha = hashlib.sha256(known_hosts.read_bytes()).hexdigest()
        helper_sha = hashlib.sha256(helper.read_bytes()).hexdigest()
        ssh_sha = hashlib.sha256(ssh_config.read_bytes()).hexdigest()
        calls = []
        release_id = "ABIT-ORCH-21-fixture-12345678"
        manifest_sha = "c" * 64
        operator_sha = "d" * 64
        guest_receipt = {
            "schema": "abit.orch21.erp-eight-service-operator.v1",
            "mode": "preflight", "release_id": release_id,
            "manifest_sha256": manifest_sha, "command_sha256": operator_sha,
            "preimage_sha256": "e" * 64, "result_sha256": "",
            "original_request_replayed": False,
            "image_roles": {role: {} for role in
                            ("backend_worker", "scheduler", "frontend")},
            "container_roles": {role: {} for role in (
                "backend", "agentic_governance_worker", "scheduler", "frontend",
                "db", "redis_cache", "redis_queue", "websocket")},
            "journal": {},
        }
        guest_receipt["result_sha256"] = hashlib.sha256(
            transport._canonical(guest_receipt["container_roles"])).hexdigest()
        primary_identity = {
            "pid": 123, "start_ticks": 456,
            "cmdline_sha256": "1" * 64, "launcher_sha256": "2" * 64,
            "ledger_dev": 7, "ledger_ino": 8,
        }
        private_db = {
            "path": transport.CORE_PRIVATE_DATA_DIR + "/webui.db",
            "old_primary_path": "/srv/abit/old-data/webui.db",
            "owner_uid": transport.CORE_OWNER_UID, "mode": 0o600,
            "private_dev": 9, "private_ino": 10,
            "old_primary_dev": 7, "old_primary_ino": 11,
            "owner_user_verified": True, "distinct_inode_verified": True,
            "backup_sha256": "3" * 64,
        }
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            if argv[0] == "/usr/bin/ssh":
                if transport.GUEST_OPERATOR_PATH in argv[-1]:
                    return types.SimpleNamespace(returncode=0, stderr=b"",
                        stdout=json.dumps(guest_receipt).encode())
                return types.SimpleNamespace(returncode=0, stderr=b"",
                    stdout=b"MainPID=3719241\nActiveState=active\n")
            if argv[-1] == "primary-read":
                return types.SimpleNamespace(returncode=0, stderr=b"",
                    stdout=json.dumps(primary_identity).encode())
            if argv[-1] == "private-db-read":
                return types.SimpleNamespace(returncode=0, stderr=b"",
                    stdout=json.dumps(private_db).encode())
            return types.SimpleNamespace(returncode=0, stderr=b"",
                stdout=b'{"owner":"owner-fixture","connection_hash":"' +
                       b'a' * 64 + b'","target_id":"target-fixture","key_sha256":"' +
                       b'b' * 64 + b'","epoch":1,"state":"held"}\n')
        with patch.object(transport, "CORE_HELPER", helper), \
             patch.object(transport, "SSH_CONFIG", ssh_config), \
             patch.object(transport, "SSH_KNOWN_HOSTS", known_hosts), \
             patch.object(transport, "APPROVED_SSH_CONFIG_SHA256", ssh_sha), \
             patch.object(transport, "APPROVED_SSH_KNOWN_HOSTS_SHA256", known_hosts_sha), \
             patch.object(transport, "_core_webui_secret",
                          return_value="test-only-owner-route-secret"), \
             patch.object(transport.subprocess, "run", side_effect=run):
            fixed = transport.FixedV2OperatorCommandRoute(
                core_helper_sha256=helper_sha, ssh_config_sha256=ssh_sha)
            self.assertEqual(fixed.read_owner_route()["state"], "held")
            self.assertEqual(fixed.guest_legacy_channel_status(), "active")
            self.assertEqual(fixed.guest_operator(
                "preflight", release_id=release_id,
                manifest_sha256=manifest_sha,
                operator_sha256=operator_sha), guest_receipt)
            original_result_sha256 = guest_receipt["result_sha256"]
            guest_receipt["result_sha256"] = "f" * 64
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "result digest differs"):
                fixed.guest_operator(
                    "preflight", release_id=release_id,
                    manifest_sha256=manifest_sha, operator_sha256=operator_sha)
            guest_receipt["result_sha256"] = original_result_sha256
            self.assertEqual(fixed.read_old_primary_identity(), primary_identity)
            self.assertEqual(fixed.read_private_webui_db(), private_db)
            primary_identity["pid"] = 0
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "old primary identity differs"):
                fixed.read_old_primary_identity()
            primary_identity["pid"] = 123
            private_db["distinct_inode_verified"] = False
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "private WebUI readback differs"):
                fixed.read_private_webui_db()
            private_db["distinct_inode_verified"] = True
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "identity"):
                fixed.guest_operator("install;touch /tmp/x", release_id=release_id,
                                     manifest_sha256=manifest_sha,
                                     operator_sha256=operator_sha)
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "identity"):
                fixed.guest_operator("preflight", release_id=release_id + ";id",
                                     manifest_sha256=manifest_sha,
                                     operator_sha256=operator_sha)
            guest_receipt["original_request_replayed"] = True
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "receipt identity"):
                fixed.guest_operator("preflight", release_id=release_id,
                                     manifest_sha256=manifest_sha,
                                     operator_sha256=operator_sha)
            guest_receipt["original_request_replayed"] = False
            guest_receipt["mode"] = "journal-read"
            guest_receipt["image_roles"] = {}
            guest_receipt["container_roles"] = {}
            guest_receipt["result_sha256"] = hashlib.sha256(b"{}").hexdigest()
            guest_receipt["journal"] = {
                "path": transport.GUEST_JOURNAL_PATH,
                "rows_sha256": "a" * 64,
                "row_counts": {"prepared": 0, "sent": 0,
                               "confirmed": 0, "uncertain": 0},
                "private_verified": True,
                "schema_sha256": transport.GUEST_JOURNAL_SCHEMA_SHA256,
            }
            self.assertEqual(fixed.guest_operator(
                "journal-read", release_id=release_id,
                manifest_sha256=manifest_sha,
                operator_sha256=operator_sha)["journal"], guest_receipt["journal"])
            guest_receipt["journal"]["schema_sha256"] = "0" * 64
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "journal readback"):
                fixed.guest_operator("journal-read", release_id=release_id,
                                     manifest_sha256=manifest_sha,
                                     operator_sha256=operator_sha)
        self.assertEqual(calls[0][0][:6],
                         ["/usr/bin/sudo", "-n", "--preserve-env=WEBUI_SECRET_KEY",
                          "-u", "mcpdev", "/usr/bin/env"])
        self.assertEqual(calls[0][1]["env"]["WEBUI_SECRET_KEY"],
                         "test-only-owner-route-secret")
        self.assertFalse(any("test-only-owner-route-secret" in arg
                             for arg in calls[0][0]))
        self.assertEqual(calls[0][0][-2:], [str(helper), "route-read"])
        self.assertEqual(calls[1][0][0], "/usr/bin/ssh")
        self.assertEqual(calls[1][0][-2], transport.SSH_HOST)
        self.assertNotIn("/bin/sh", calls[0][0])
        self.assertNotIn("/bin/sh", calls[1][0])
        self.assertEqual(calls[2][0][-2], transport.SSH_HOST)
        self.assertEqual(calls[2][0][-1],
            "sudo -n python3 -B /root/erp_eight_service_operator.py preflight "
            "--manifest /root/orch21-erp-" + release_id + ".json "
            "--manifest-sha256 " + manifest_sha)
        self.assertEqual(calls[2][1]["timeout"], 90)
        self.assertEqual(calls[4][0][-2:], [str(helper), "primary-read"])
        self.assertEqual(calls[5][0][-2:], [str(helper), "private-db-read"])
        self.assertEqual(calls[-2][0][-1],
            "sudo -n python3 -B /root/erp_eight_service_operator.py journal-read "
            "--manifest /root/orch21-erp-" + release_id + ".json "
            "--manifest-sha256 " + manifest_sha)
        self.assertEqual(len(calls), 11)

    def test_v2_guest_installed_receipt_is_bound_to_exact_manifest(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_guest_image_boundary", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        names = sorted(transport.GUEST_CONTAINER_ROLES)
        preimage = {
            role: {
                "id": f"{index + 1:064x}",
                "image": "sha256:" + f"{index + 20:064x}",
                "running": True,
                "config_sha256": f"{index + 40:064x}",
                "host_sha256": f"{index + 60:064x}",
                "mounts": [],
                "network": "erpnext-abit_default",
            }
            for index, role in enumerate(names)
        }
        preimage["agentic_governance_worker"]["image"] = preimage["backend"]["image"]
        images = {
            role: {
                "tag": "orch21-" + role,
                "guest_image_id": "sha256:" + f"{index + 100:064x}",
                "config_sha256": f"{index + 120:064x}",
                "rootfs_sha256": f"{index + 140:064x}",
            }
            for index, role in enumerate(sorted(transport.GUEST_IMAGE_ROLES))
        }
        app_roles = transport.FixedV2GuestContainerReadback._APP_IMAGE_ROLE
        release_images = {
            role: {
                "base_sha256": preimage[next(
                    name for name, image_role in app_roles.items()
                    if image_role == role)]["image"][7:],
                "candidate_sha256": images[role]["guest_image_id"][7:],
                "rollback_sha256": preimage[next(
                    name for name, image_role in app_roles.items()
                    if image_role == role)]["image"][7:],
            }
            for role in transport.GUEST_IMAGE_ROLES
        }
        release_containers = {
            role: {
                "preimage_id": item["id"],
                "preimage_image_sha256": item["image"][7:],
                "candidate_image_sha256": (
                    release_images[app_roles[role]]["candidate_sha256"]
                    if role in app_roles else item["image"][7:]),
                "rollback_image_sha256": (
                    release_images[app_roles[role]]["rollback_sha256"]
                    if role in app_roles else item["image"][7:]),
                "preserved": role not in app_roles,
            }
            for role, item in preimage.items()
        }
        current = copy.deepcopy(preimage)
        for index, (role, image_role) in enumerate(app_roles.items()):
            current[role]["id"] = f"{index + 200:064x}"
            current[role]["image"] = images[image_role]["guest_image_id"]
        receipt = {
            "preimage_sha256": hashlib.sha256(
                transport._canonical(preimage)).hexdigest(),
            "image_roles": images,
            "container_roles": current,
            "result_sha256": hashlib.sha256(
                transport._canonical(current)).hexdigest(),
        }
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        with patch.object(route, "guest_operator", return_value=receipt) as call:
            reader = transport.FixedV2GuestContainerReadback(
                route=route,
                release_id="ABIT-ORCH-21-fixture-12345678",
                manifest_sha256="a" * 64,
                operator_sha256="b" * 64,
                preimage=preimage,
                candidate_images=images,
                release_images=release_images,
                release_containers=release_containers,
            )
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "release candidate differs"):
                wrong = copy.deepcopy(release_containers)
                wrong["backend"]["candidate_image_sha256"] = "f" * 64
                transport.FixedV2GuestContainerReadback(
                    route=route,
                    release_id="ABIT-ORCH-21-fixture-12345678",
                    manifest_sha256="a" * 64,
                    operator_sha256="b" * 64,
                    preimage=preimage,
                    candidate_images=images,
                    release_images=release_images,
                    release_containers=wrong)
            self.assertEqual(reader.read_installed()["result_sha256"],
                             receipt["result_sha256"])
            call.assert_called_once_with(
                "readback", release_id="ABIT-ORCH-21-fixture-12345678",
                manifest_sha256="a" * 64, operator_sha256="b" * 64)
            for field, mutation in (
                    ("preimage_sha256", "0" * 64),
                    ("image_roles", {**images, "frontend": {
                        **images["frontend"], "guest_image_id": "sha256:" + "f" * 64}}),
                    ("container_roles", {**current, "db": {
                        **current["db"], "id": "f" * 64}})):
                changed = {**receipt, field: mutation}
                with patch.object(route, "guest_operator", return_value=changed):
                    with self.assertRaises(transport.OperatorRouteDenied):
                        reader.read_installed()
            same_old = copy.deepcopy(current)
            same_old["backend"]["id"] = preimage["backend"]["id"]
            with patch.object(route, "guest_operator",
                              return_value={**receipt, "container_roles": same_old}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "replacement differs"):
                    reader.read_installed()
            rollback = transport.FixedV2GuestImageRollback(
                route=route, installed=reader)
            original_receipt = {
                **receipt,
                "container_roles": preimage,
                "result_sha256": reader.preimage_sha256,
            }
            with patch.object(route, "guest_operator",
                              return_value=original_receipt) as rollback_call:
                self.assertTrue(rollback.restore_erp_images(release_images))
                self.assertEqual(rollback.read_restored()["container_roles"],
                                 preimage)
                self.assertEqual(rollback_call.call_args_list[0].args,
                                 ("rollback",))
                self.assertEqual(rollback_call.call_args_list[1].args,
                                 ("preflight",))
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "image plan differs"):
                    rollback.restore_erp_images({
                        **release_images, "frontend": {
                            **release_images["frontend"],
                            "candidate_sha256": "f" * 64}})
            with patch.object(route, "guest_operator",
                              return_value={**original_receipt,
                                            "result_sha256": "f" * 64}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "result differs"):
                    rollback.read_restored()

    def test_v2_core_installed_runtime_readback_requires_exact_bytes_and_custody(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_core_runtime_boundary", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        installed = self.root / "installed-core.py"
        installed.write_bytes(b"approved core bytes\n")
        installed.chmod(0o600)
        digest = hashlib.sha256(installed.read_bytes()).hexdigest()
        with patch.object(transport, "CORE_INSTALLED_FILES",
                          {"core_app": (str(installed), os.geteuid())}):
            reader = transport.FixedV2CoreRuntimeReadback(
                source_sha256={"core_app": digest})
            self.assertEqual(reader.read_installed_files()["core_app"]["sha256"],
                             digest)
            installed.write_bytes(b"changed core bytes\n")
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "source differs"):
                reader.read_installed_files()
            installed.write_bytes(b"approved core bytes\n")
            installed.chmod(0o622)
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "custody differs"):
                reader.read_installed_files()
            installed.chmod(0o600)
            link = self.root / "linked-core.py"
            link.symlink_to(installed)
            with patch.object(transport, "CORE_INSTALLED_FILES",
                              {"core_app": (str(link), os.geteuid())}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "symlink"):
                    reader.read_installed_files()

    def test_v2_deployed_identity_requires_live_core_guest_and_relay_boundaries(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_deployed_boundary", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        core_reader = object.__new__(transport.FixedV2CoreRuntimeReadback)
        guest_reader = object.__new__(transport.FixedV2GuestRuntimeReadback)
        image_reader = object.__new__(transport.FixedV2GuestContainerReadback)
        journal_reader = object.__new__(transport.FixedV2GuestJournalReadback)
        owner_route = {"owner": "owner-fixture", "state": "enabled",
                       "epoch": 2}
        primary = {"pid": 123, "start_ticks": 456}
        private_db = {"path": "/srv/private/webui.db", "owner_uid": 999}
        source_hashes = {label: "a" * 64 for label in
                         transport.CORE_INSTALLED_FILES}
        expected = {
            "owner_route": owner_route,
            "old_primary_identity": primary,
            "core_service": transport.CORE_V2_SERVICES[0],
            "core_worker_service": transport.CORE_V2_SERVICES[1],
            "guest_service": transport.GUEST_V2_SERVICE,
            "source_sha256": source_hashes,
        }
        pins = {
            "relay_candidate_sha256": "b" * 64,
            "edge_gateway_candidate_sha256": "c" * 64,
            "relay_pin_sha256": "d" * 64,
            "edge_pin_sha256": "e" * 64,
            "relay_uid": 999, "edge_uid": 997,
            "installed_files": {
                path: "1" * 64 for path in
                transport.RELAY_EDGE_INSTALLED_FILES.values()},
        }
        pins["installed_files"][str(transport.RELAY_RUNTIME_FILE)] = pins[
            "relay_candidate_sha256"]
        pins["installed_files"][str(transport.EDGE_RUNTIME_FILE)] = pins[
            "edge_gateway_candidate_sha256"]
        statuses = {name: "active" for name in
                    (*transport.CORE_V2_SERVICES, transport.CORE_TUNNEL_SERVICE,
                     transport.GUEST_V2_SERVICE, transport.GUEST_BRIDGE_SERVICE)}
        file_hashes = {Path(path): digest for path, digest in
                       pins["installed_files"].items()}
        private_hashes = {
            transport.RELAY_PIN_FILE: pins["relay_pin_sha256"],
            transport.EDGE_PIN_FILE: pins["edge_pin_sha256"],
        }
        with patch.object(route, "read_owner_route", return_value=owner_route), \
             patch.object(route, "read_old_primary_identity", return_value=primary), \
             patch.object(route, "read_private_webui_db", return_value=private_db), \
             patch.object(route, "guest_legacy_channel_status", return_value="active"), \
             patch.object(route, "read_new_v2_services", return_value=statuses), \
             patch.object(route, "_unit_status", return_value="active"), \
             patch.object(route, "_ssh_argv", side_effect=lambda command: [
                 "ssh-fixture", command]), \
             patch.object(core_reader, "read_installed_files", return_value={
                 label: {"sha256": source_hashes[label]} for label in source_hashes}), \
             patch.object(guest_reader, "read_installed_files", return_value={
                 label: {} for label in transport.GUEST_RUNTIME_FILES}), \
             patch.object(image_reader, "read_installed", return_value={
                 "image_roles": {}, "container_roles": {}, "result_sha256": "f" * 64}), \
             patch.object(journal_reader, "read_guest_post_journal_rows",
                          return_value={"row_counts": {"uncertain": 0}}), \
             patch.object(transport, "_sha", side_effect=file_hashes.get), \
             patch.object(transport.FixedV2DeploymentReadback, "_owned_sha",
                          side_effect=lambda path, uid, mode: private_hashes[path]):
            reader = transport.FixedV2DeploymentReadback(
                route=route, core_runtime=core_reader, guest_runtime=guest_reader,
                guest_containers=image_reader, guest_journal=journal_reader,
                expected_identity=expected, expected_private_db=private_db,
                relay_edge=pins)
            self.assertEqual(reader.read_deployed_v2_identity(), expected)
            with patch.object(route, "read_new_v2_services", return_value={
                    **statuses, transport.GUEST_V2_SERVICE: "inactive"}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "services are not all active"):
                    reader.read_deployed_v2_identity()
            with patch.object(journal_reader, "read_guest_post_journal_rows",
                              return_value={"row_counts": {"uncertain": 1}}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "guest inventory differs"):
                    reader.read_deployed_v2_identity()
            with patch.object(route, "read_owner_route",
                              return_value={**owner_route, "epoch": 3}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "Core/legacy identity differs"):
                    reader.read_deployed_v2_identity()

    def test_v2_root_signed_operator_uses_pinned_unprivileged_guest_ssh(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_root_ssh_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        config = self.root / "root-ssh-config"
        hosts = self.root / "root-known-hosts"
        for item in (config, hosts):
            item.write_bytes(b"pinned")
            item.chmod(0o600)
        owner_uid = os.geteuid()
        with patch.object(transport, "SSH_CONFIG", config), \
             patch.object(transport, "SSH_KNOWN_HOSTS", hosts), \
             patch.object(transport, "SSH_OPERATOR_UID", owner_uid), \
             patch.object(transport.os, "geteuid", return_value=0):
            argv = transport.FixedV2OperatorCommandRoute._ssh_argv("true")
            self.assertEqual(argv[:4], ["/usr/bin/sudo", "-n", "-u",
                                        transport.SSH_OPERATOR_USER])
            self.assertEqual(argv[4:7], ["/usr/bin/ssh", "-F", str(config)])
            self.assertEqual(argv[-2:], [transport.SSH_HOST, "true"])
            with patch.object(transport, "SSH_OPERATOR_UID", owner_uid + 1):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "trust file"):
                    transport.FixedV2OperatorCommandRoute._ssh_argv("true")

    def test_v2_guest_post_install_readback_binds_original_intent_and_containers(self):
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_eight_operator"]
        spec = importlib.util.spec_from_file_location("v2_guest_install_read_fixture", path)
        guest = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        originals = {}
        expected = {}
        current = {}
        for role in guest.NAMES:
            old = {
                "Id": "old-" + role, "Image": "image-" + role,
                "State": {"Running": False}, "Config": {}, "HostConfig": {},
                "Mounts": [],
                "NetworkSettings": {"Networks": {guest.NETWORK: {}}},
            }
            originals[old["Id"]] = old
            expected[role] = {**guest.container_identity(old), "running": True}
            current[role] = expected[role].copy()
            if role in guest.APP_ROLES:
                current[role]["id"] = "new-" + role
        manifest = {"release_id": "ABIT-ORCH-21-fixture-12345678",
                    "containers": expected}
        self.assertEqual(guest.check_preimage(manifest, copy.deepcopy(expected)),
                         guest.digest(expected))
        malformed = copy.deepcopy(expected)
        malformed["backend"]["running"] = 1
        with self.assertRaisesRegex(RuntimeError, "preimage shape changed"):
            guest.check_preimage(manifest, malformed)
        malformed = copy.deepcopy(expected)
        malformed["backend"]["unreviewed"] = True
        with self.assertRaisesRegex(RuntimeError, "preimage shape changed"):
            guest.check_preimage(manifest, malformed)
        manifest_sha = "a" * 64
        command_sha = "b" * 64
        intent = {
            "schema": guest.SCHEMA, "mode": "install",
            "release_id": manifest["release_id"],
            "manifest_sha256": manifest_sha,
            "command_sha256": command_sha,
            "preimage_sha256": guest.digest(expected),
            "phase": "confirmed",
            "old_ids": {role: expected[role]["id"] for role in guest.APP_ROLES},
            "new_ids": {role: current[role]["id"] for role in guest.APP_ROLES},
            "result_sha256": guest.digest(current),
        }
        api = types.SimpleNamespace(inspect_container=lambda key: originals[key])
        with patch.object(guest, "load_install_intent",
                          return_value=(intent, "c" * 64)), \
             patch.object(guest, "inventory", return_value=current), \
             patch.object(guest, "check_images", return_value={}), \
             patch.object(guest, "check_mtls_files", return_value=[]), \
             patch.object(guest, "verify_replacements") as replacement:
            receipt = guest.readback(api, manifest, manifest_sha, command_sha)
            self.assertEqual(receipt["mode"], "readback")
            replacement.assert_called_once()
            intent["result_sha256"] = "0" * 64
            with self.assertRaisesRegex(RuntimeError, "result differs"):
                guest.readback(api, manifest, manifest_sha, command_sha)
            intent["result_sha256"] = guest.digest(current)
            intent["phase"] = "before:start:frontend"
            with self.assertRaisesRegex(RuntimeError, "intent differs"):
                guest.readback(api, manifest, manifest_sha, command_sha)
            intent["phase"] = "confirmed"
            originals[expected["backend"]["id"]]["Config"]["drift"] = True
            with self.assertRaisesRegex(RuntimeError, "original container differs"):
                guest.readback(api, manifest, manifest_sha, command_sha)

    def test_v2_guest_runtime_readback_proves_installed_bytes_without_docker(self):
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_eight_operator"]
        spec = importlib.util.spec_from_file_location("v2_guest_runtime_fixture", path)
        guest = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        files = {}
        pins = {}
        for name in guest.RUNTIME_FILES:
            item = self.root / (name + ".py")
            item.write_bytes(("reviewed-" + name).encode())
            item.chmod(0o644)
            files[name] = str(item)
            pins[name] = hashlib.sha256(item.read_bytes()).hexdigest()
        manifest = {"release_id": "ABIT-ORCH-21-fixture-12345678",
                    "containers": {}, "runtime_files": pins}
        with patch.object(guest, "RUNTIME_FILES", files), \
             patch.object(guest, "RUNTIME_OWNER_UID", os.geteuid()):
            self.assertEqual(guest.require_runtime_pins(manifest), pins)
            with self.assertRaisesRegex(RuntimeError, "inventory incomplete"):
                guest.require_runtime_pins({**manifest, "runtime_files": {}})
            with self.assertRaisesRegex(RuntimeError, "inventory incomplete"):
                guest.require_runtime_pins({
                    **manifest, "runtime_files": {**pins, "module": "bad"}})
            receipt = guest.runtime_read(manifest, "a" * 64, "b" * 64)
            self.assertEqual(receipt["mode"], "runtime-read")
            self.assertEqual(set(receipt["journal"]["runtime_files"]), set(files))
            item = Path(files["module"])
            item.write_bytes(b"drifted")
            with self.assertRaisesRegex(RuntimeError, "digest changed"):
                guest.runtime_read(manifest, "a" * 64, "b" * 64)
            item.write_bytes(b"reviewed-module")
            target = self.root / "other-runtime.py"
            target.write_bytes(b"changed")
            item.unlink()
            item.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "path changed"):
                guest.runtime_read(manifest, "a" * 64, "b" * 64)

    def test_v2_service_readback_uses_fixed_core_and_guest_units(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_unit_read_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        config = self.root / "unit-ssh-config"
        hosts = self.root / "unit-known-hosts"
        for item in (config, hosts):
            item.write_bytes(b"pinned")
            item.chmod(0o600)
        config_sha = hashlib.sha256(config.read_bytes()).hexdigest()
        hosts_sha = hashlib.sha256(hosts.read_bytes()).hexdigest()
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        route.ssh_config_sha256 = config_sha
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            state = b"ActiveState=inactive\nMainPID=0\n" if len(calls) == 4 else (
                b"ActiveState=active\nMainPID=123\n")
            return types.SimpleNamespace(returncode=0, stderr=b"", stdout=state)
        with patch.object(transport, "SSH_CONFIG", config), \
             patch.object(transport, "SSH_KNOWN_HOSTS", hosts), \
             patch.object(transport, "APPROVED_SSH_KNOWN_HOSTS_SHA256", hosts_sha), \
             patch.object(transport.subprocess, "run", side_effect=run):
            observed = route.read_new_v2_services()
            self.assertEqual(observed, {
                transport.CORE_V2_SERVICES[0]: "active",
                transport.CORE_V2_SERVICES[1]: "active",
                transport.CORE_TUNNEL_SERVICE: "active",
                transport.GUEST_V2_SERVICE: "inactive",
                transport.GUEST_BRIDGE_SERVICE: "active",
            })
            self.assertEqual([item[-1] for item in calls[:3]],
                             [*transport.CORE_V2_SERVICES,
                              transport.CORE_TUNNEL_SERVICE])
            self.assertEqual(calls[3][-2], transport.SSH_HOST)
            self.assertIn(transport.GUEST_V2_SERVICE, calls[3][-1])
            self.assertIn(transport.GUEST_BRIDGE_SERVICE, calls[4][-1])
            bad = types.SimpleNamespace(returncode=0, stderr=b"",
                                        stdout=b"ActiveState=active\nMainPID=0\n")
            with patch.object(transport.subprocess, "run", return_value=bad):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "status differs"):
                    route.read_new_v2_services()

    def test_v2_new_service_stop_is_one_shot_and_preserves_old_services(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_stop_boundary", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        cas = object.__new__(transport.SignedV2RouteCas)
        cas.route = route
        cas.release_id = "ABIT-ORCH-21-fixture-12345678"
        cas.manifest_sha256 = "a" * 64
        cas.commit = "b" * 40
        cas.receipts_dir = self.root
        held = {"owner": "owner-fixture", "state": "held", "epoch": 3}
        primary = {"pid": 123, "start_ticks": 456}
        stopper = transport.FixedV2NewServiceStopper(
            cas=cas, held_route=held, old_primary=primary)
        active = {service: "active" for service in stopper.STOP_ORDER}
        inactive = {service: "inactive" for service in stopper.STOP_ORDER}
        commands = []
        def original_stop(argv, **kwargs):
            commands.append(argv)
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        with patch.object(transport.os, "geteuid", return_value=0), \
             patch.object(route, "read_owner_route", return_value=held), \
             patch.object(route, "read_old_primary_identity", return_value=primary), \
             patch.object(route, "guest_legacy_channel_status", return_value="active"), \
             patch.object(route, "read_new_v2_services",
                          side_effect=[active, inactive]), \
             patch.object(route, "_ssh_argv",
                          side_effect=lambda remote: ["ssh-fixture", remote]), \
             patch.object(transport.subprocess, "run", side_effect=original_stop):
            self.assertTrue(stopper.stop_new_v2_services(stopper.STOP_ORDER))
        self.assertEqual(len(commands), 5)
        self.assertEqual(commands[0][-1], transport.CORE_V2_SERVICES[1])
        self.assertIn(transport.GUEST_V2_SERVICE, commands[1][-1])
        self.assertIn(transport.GUEST_BRIDGE_SERVICE, commands[2][-1])
        self.assertEqual(commands[3][-1], transport.CORE_TUNNEL_SERVICE)
        self.assertEqual(commands[4][-1], transport.CORE_V2_SERVICES[0])
        intent = self.root / (cas.release_id + ".v2-service-stop.intent.json")
        self.assertEqual(json.loads(intent.read_text())["services"],
                         list(stopper.STOP_ORDER))
        with patch.object(transport.os, "geteuid", return_value=0), \
             patch.object(route, "read_owner_route", return_value=held), \
             patch.object(route, "read_old_primary_identity", return_value=primary), \
             patch.object(route, "guest_legacy_channel_status", return_value="active"), \
             patch.object(route, "read_new_v2_services", return_value=active), \
             patch.object(transport.subprocess, "run") as no_replay:
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "intent already exists"):
                stopper.stop_new_v2_services(stopper.STOP_ORDER)
            no_replay.assert_not_called()
        cas2 = object.__new__(transport.SignedV2RouteCas)
        cas2.route = route
        cas2.release_id = "ABIT-ORCH-21-fixture-lost-ack"
        cas2.manifest_sha256 = cas.manifest_sha256
        cas2.commit = cas.commit
        cas2.receipts_dir = self.root
        unknown = transport.FixedV2NewServiceStopper(
            cas=cas2, held_route=held, old_primary=primary)
        with patch.object(transport.os, "geteuid", return_value=0), \
             patch.object(route, "read_owner_route", return_value=held), \
             patch.object(route, "read_old_primary_identity", return_value=primary), \
             patch.object(route, "guest_legacy_channel_status", return_value="active"), \
             patch.object(route, "read_new_v2_services", return_value=active), \
             patch.object(transport.subprocess, "run",
                          side_effect=transport.subprocess.TimeoutExpired(
                              "systemctl", 60)) as timed_out:
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "outcome is unknown"):
                unknown.stop_new_v2_services(unknown.STOP_ORDER)
            self.assertEqual(timed_out.call_count, 1)
        unknown_intent = self.root / (
            cas2.release_id + ".v2-service-stop.intent.json")
        self.assertTrue(unknown_intent.is_file())
        with patch.object(transport.os, "geteuid", return_value=0), \
             patch.object(route, "read_owner_route", return_value=held), \
             patch.object(route, "read_old_primary_identity", return_value=primary), \
             patch.object(route, "guest_legacy_channel_status", return_value="active"), \
             patch.object(route, "read_new_v2_services", return_value=active), \
             patch.object(transport.subprocess, "run") as no_replay:
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "intent already exists"):
                unknown.stop_new_v2_services(unknown.STOP_ORDER)
            no_replay.assert_not_called()

    def test_v2_adapter_guest_manifest_cross_binds_full_preimage(self):
        value = v2_manifest()
        plan = value["owner_route_v2"]
        guest = plan["guest"]
        full = {
            role: {
                "id": compact["preimage_id"],
                "image": "sha256:" + compact["preimage_image_sha256"],
                "running": True, "config_sha256": "a" * 64,
                "host_sha256": "b" * 64, "mounts": [],
                "network": "erpnext-abit_default",
            }
            for role, compact in plan["containers"].items()
        }
        images = {
            role: {
                "tag": "orch21-" + role, "config_sha256": "c" * 64,
                "rootfs_sha256": "d" * 64,
                "label_role": ("backend-worker" if role == "backend_worker"
                               else role),
            }
            for role in plan["images"]
        }
        operator = {
            "schema": "abit.orch21.erp-eight-service-operator.v1",
            "release_id": value["release_id"],
            "source_commit": value["native_erp_deployment"]["app_commit"],
            "source_tree": value["native_erp_deployment"]["app_tree"],
            "command_sha256": guest["operator_sha256"],
            "journal_path": guest["post_journal_path"],
            "journal_owner_uid": guest["service_uid"],
            "containers": full, "images": images,
            "runtime_files": {
                name: digest for name, (_, digest) in
                release._v2_guest_runtime_files(plan).items()},
        }
        observed, candidates, digest = release._v2_guest_operator_inputs(
            value, plan, operator)
        self.assertEqual(observed, full)
        self.assertEqual(digest, hashlib.sha256(
            release.canonical_json(full)).hexdigest())
        self.assertEqual(candidates["frontend"]["guest_image_id"],
                         "sha256:" + plan["images"]["frontend"]["candidate_sha256"])
        wrong = copy.deepcopy(operator)
        wrong["containers"]["db"]["id"] = "f" * 64
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "full container preimage differs"):
            release._v2_guest_operator_inputs(value, plan, wrong)
        wrong = copy.deepcopy(operator)
        wrong["images"]["frontend"]["label_role"] = "scheduler"
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "candidate image pin differs"):
            release._v2_guest_operator_inputs(value, plan, wrong)
        wrong = copy.deepcopy(operator)
        wrong["runtime_files"]["module"] = "f" * 64
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "manifest differs from signed plan"):
            release._v2_guest_operator_inputs(value, plan, wrong)
        with patch.object(release.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "fresh root custody"):
                release.bind_v2_release_actions(
                    Path("/missing"), "f" * 64, Path("/missing"),
                    Path("/missing"), Path("/missing"),
                    guest_manifest_copy=Path("/missing"),
                    guest_journal_backup=Path("/missing"))

    def test_v2_release_actions_preserve_snapshot_and_read_restored_state(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_release_actions_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        cas = object.__new__(transport.SignedV2RouteCas)
        cas.route = route
        journal = object.__new__(transport.FixedV2GuestJournalReadback)
        journal.route = route
        deployed = object.__new__(transport.FixedV2DeploymentReadback)
        deployed.route = route
        installed = object.__new__(transport.FixedV2CompletedERPReadback)
        installed.route = route
        installed.release_id = "ABIT-ORCH-21-fixture-12345678"
        installed.manifest_sha256 = "a" * 64
        installed.operator_sha256 = "b" * 64
        installed.preimage_sha256 = "c" * 64
        installed.release_images = {
            "backend_worker": {"candidate_sha256": "d" * 64}}
        installed.release_containers = {
            "backend": {"candidate_image_sha256": "e" * 64}}
        deployed.guest_containers = installed
        rollback = object.__new__(transport.FixedV2CompletedERPRetention)
        rollback.route = route
        rollback.installed = installed
        stopper = object.__new__(transport.FixedV2NewServiceStopper)
        stopper.route = route
        stopper.cas = cas
        stopper.held_route = {"owner": "owner-fixture",
                              "state": "held", "epoch": 3}
        stopper.old_primary = {"pid": 123, "start_ticks": 456}
        actions = transport.FixedV2ReleaseActions(
            cas=cas, journal=journal, deployed=deployed,
            guest_rollback=rollback, stopper=stopper,
            snapshot_dir=self.root)
        snapshot = {
            "rows_sha256": "f" * 64,
            "row_counts": {"prepared": 0, "sent": 0,
                           "confirmed": 1, "uncertain": 0}}
        with patch.object(route, "snapshot_guest_journal",
                          return_value=snapshot) as original:
            self.assertEqual(actions.snapshot_latest_guest_post_journal(),
                             snapshot)
            original.assert_called_once_with(
                release_id=installed.release_id,
                manifest_sha256=installed.manifest_sha256,
                operator_sha256=installed.operator_sha256,
                preimage_sha256=installed.preimage_sha256,
                artifact_dir=self.root)
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "already attempted"):
                actions.snapshot_latest_guest_post_journal()
            original.assert_called_once()
        statuses = {service: "inactive" for service in
                    transport.FixedV2NewServiceStopper.STOP_ORDER}
        with patch.object(route, "read_owner_route",
                          return_value=stopper.held_route), \
             patch.object(route, "read_old_primary_identity",
                          return_value=stopper.old_primary), \
             patch.object(route, "guest_legacy_channel_status",
                          return_value="active"), \
             patch.object(route, "read_new_v2_services", return_value=statuses), \
             patch.object(journal, "read_guest_post_journal_rows",
                          return_value={"rows_sha256": "f" * 64,
                                        "row_counts": snapshot["row_counts"]}), \
             patch.object(rollback, "read_retained", return_value={
                 "baseline_sha256": "c" * 64}) as restored, \
             patch.object(rollback, "verify_retained_erp_baseline",
                          return_value=True) as restore:
            self.assertTrue(actions.verify_retained_erp_baseline(
                installed.release_images))
            restore.assert_called_once_with(installed.release_images)
            observed = actions.read_v2_rollback_state()
            self.assertTrue(observed["site_records_preserved"])
            self.assertEqual(observed["guest_post_journal_rows_sha256"],
                             "f" * 64)
            restored.assert_called_once()
            with patch.object(journal, "read_guest_post_journal_rows",
                              return_value={"rows_sha256": "0" * 64,
                                            "row_counts": snapshot["row_counts"]}):
                with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                            "post journal changed"):
                    actions.read_v2_rollback_state()

    def test_v2_transport_rejects_unpinned_guest_runtime_receipt(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_runtime_transport_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        config = self.root / "runtime-ssh-config"
        hosts = self.root / "runtime-known-hosts"
        for item in (config, hosts):
            item.write_bytes(b"pinned")
            item.chmod(0o600)
        config_sha = hashlib.sha256(config.read_bytes()).hexdigest()
        hosts_sha = hashlib.sha256(hosts.read_bytes()).hexdigest()
        helper = self.root / "runtime-helper.py"
        helper.write_bytes(b"helper")
        release_id = "ABIT-ORCH-21-fixture-12345678"
        receipt = {
            "schema": transport.GUEST_OPERATOR_SCHEMA,
            "mode": "runtime-read", "release_id": release_id,
            "manifest_sha256": "a" * 64,
            "command_sha256": "b" * 64,
            "preimage_sha256": "c" * 64,
            "result_sha256": hashlib.sha256(b"{}").hexdigest(),
            "original_request_replayed": False,
            "image_roles": {}, "container_roles": {},
            "journal": {"runtime_files": {
                name: {"path": path, "sha256": "d" * 64,
                       "owner_uid": 0, "mode": 0o644}
                for name, path in transport.GUEST_RUNTIME_FILES.items()}},
        }
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        route.ssh_config_sha256 = config_sha
        def run(argv, **kwargs):
            return types.SimpleNamespace(returncode=0, stderr=b"",
                                         stdout=json.dumps(receipt).encode())
        with patch.object(transport, "SSH_CONFIG", config), \
             patch.object(transport, "SSH_KNOWN_HOSTS", hosts), \
             patch.object(transport, "APPROVED_SSH_KNOWN_HOSTS_SHA256", hosts_sha), \
             patch.object(transport.subprocess, "run", side_effect=run):
            self.assertEqual(route.guest_operator(
                "runtime-read", release_id=release_id,
                manifest_sha256="a" * 64, operator_sha256="b" * 64), receipt)
            source_hashes = {label: "d" * 64
                             for label in transport.FixedV2GuestRuntimeReadback._SOURCE_LABELS.values()}
            reader = transport.FixedV2GuestRuntimeReadback(
                route=route, release_id=release_id,
                manifest_sha256="a" * 64, operator_sha256="b" * 64,
                preimage_sha256="c" * 64, source_sha256=source_hashes)
            self.assertEqual(set(reader.read_installed_files()),
                             set(transport.GUEST_RUNTIME_FILES))
            receipt["journal"]["runtime_files"]["module"]["sha256"] = "e" * 64
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "runtime source differs: module"):
                reader.read_installed_files()
            receipt["journal"]["runtime_files"]["module"]["sha256"] = "d" * 64
            receipt["journal"]["runtime_files"]["module"]["mode"] = 0o666
            with self.assertRaisesRegex(transport.OperatorRouteDenied,
                                        "runtime source readback differs"):
                route.guest_operator(
                    "runtime-read", release_id=release_id,
                    manifest_sha256="a" * 64, operator_sha256="b" * 64)

    def test_v2_guest_journal_readback_checks_rows_and_private_backup_bytes(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_journal_read_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        backup = self.root / "guest-post-backup.sqlite"
        backup.write_bytes(b"stopped-writer-journal")
        backup.chmod(0o600)
        backup_sha = hashlib.sha256(backup.read_bytes()).hexdigest()
        receipt = {
            "preimage_sha256": "a" * 64,
            "result_sha256": hashlib.sha256(b"{}").hexdigest(),
            "journal": {
                "path": transport.GUEST_JOURNAL_PATH,
                "rows_sha256": "b" * 64,
                "row_counts": {"prepared": 0, "sent": 0,
                               "confirmed": 0, "uncertain": 0},
                "private_verified": True,
                "schema_sha256": transport.GUEST_JOURNAL_SCHEMA_SHA256,
            },
        }
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        route.guest_operator = lambda mode, **kwargs: receipt
        reader = transport.FixedV2GuestJournalReadback(
            route=route, release_id="ABIT-ORCH-21-fixture-12345678",
            manifest_sha256="c" * 64, operator_sha256="d" * 64,
            preimage_sha256="a" * 64, backup_path=backup,
            backup_sha256=backup_sha)
        self.assertEqual(reader.read_guest_post_journal()["confirmed_count"], 0)
        self.assertEqual(reader.read_guest_post_journal_rows()["row_counts"],
                         receipt["journal"]["row_counts"])
        receipt["journal"]["row_counts"]["confirmed"] = 1
        self.assertEqual(reader.read_guest_post_journal_rows()["row_counts"]["confirmed"], 1)
        with self.assertRaisesRegex(transport.OperatorRouteDenied, "not empty"):
            reader.read_guest_post_journal()
        receipt["preimage_sha256"] = "0" * 64
        with self.assertRaisesRegex(transport.OperatorRouteDenied, "readback differs"):
            reader.read_guest_post_journal_rows()
        receipt["preimage_sha256"] = "a" * 64
        backup.write_bytes(b"changed")
        with self.assertRaisesRegex(transport.OperatorRouteDenied, "readback differs"):
            reader.read_guest_post_journal_rows()

    def test_v2_signed_route_cas_is_one_shot_and_role_signed(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_signed_cas_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        signer_dir = self.root / "signers"
        signer_dir.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        signer_path = signer_dir / "operator_recovery.key"
        signer_path.write_bytes(key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        signer_path.chmod(0o600)
        public = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        public_path = self.root / "operator_recovery.pem"
        public_path.write_bytes(public)
        release_id = "ABIT-ORCH-21-fixture-12345678"
        digest, commit = "c" * 64, "a" * 40
        base = {"owner": "owner-fixture", "connection_hash": "d" * 64,
                "target_id": "target-fixture", "key_sha256": "e" * 64}
        def command(phase, epoch):
            route = {**base, "state": "enabled" if phase == "enable" else "held",
                     "expected_epoch": epoch}
            identity = {"release_id": release_id, "manifest_sha256": digest,
                        "commit": commit, "operator_id": "operator-fixture",
                        "maintenance_epoch": 7, "route": route}
            if phase == "hold":
                identity["activation_journal_sha256"] = "9" * 64
            prefix = ("orch21-v2-prepare-" if phase == "prepare"
                      else "orch21-v2-hold-" if phase == "hold" else "orch21-v2-")
            route["command_id"] = prefix + hashlib.sha256(
                transport._canonical(identity)).hexdigest()
            return {"schema": "abit.orch21.owner-route-v2.operator-command.v1", **identity}
        class Route:
            def __init__(self, *, lose_ack=False):
                self.row = {**base, "epoch": 1, "state": "held"}
                self.calls = 0
                self.lose_ack = lose_ack
            def read_owner_route(self):
                return self.row.copy()
            def read_owner_route_optional(self):
                return None if self.row is None else self.row.copy()
            def original_cas(self, value):
                self.calls += 1
                item = value["route"]
                self.row = {**base, "epoch": item["expected_epoch"] + 1,
                            "state": item["state"]}
                if self.lose_ack:
                    raise TimeoutError("original CAS committed; acknowledgement lost")
                return self.row.copy()
        with patch.object(transport, "OPERATOR_SIGNER_PATH", signer_path), \
             patch.object(transport, "OPERATOR_SIGNER_OWNER_UID", os.getuid()), \
             patch.object(transport, "OPERATOR_SIGNER_PUBLIC_SHA256",
                          hashlib.sha256(public).hexdigest()):
            receipts = self.root / "cas-receipts"
            receipts.mkdir(mode=0o700)
            route = Route()
            actor = transport.SignedV2RouteCas(
                route=route, release_id=release_id, manifest_sha256=digest,
                commit=commit, receipts_dir=receipts)
            prepare_dir = self.root / "prepare-cas-receipts"
            prepare_dir.mkdir(mode=0o700)
            fresh_route = Route()
            fresh_route.row = None
            prepare_actor = transport.SignedV2RouteCas(
                route=fresh_route, release_id=release_id, manifest_sha256=digest,
                commit=commit, receipts_dir=prepare_dir)
            prepare = command("prepare", 0)
            wrong_prepare = copy.deepcopy(prepare)
            wrong_prepare["route"]["expected_epoch"] = 1
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "command identity differs"):
                prepare_actor.prepare_owner_route(wrong_prepare)
            self.assertEqual(fresh_route.calls, 0)
            self.assertTrue(prepare_actor.prepare_owner_route(prepare))
            self.assertEqual(fresh_route.row, {**base, "epoch": 1, "state": "held"})
            self.assertEqual(fresh_route.calls, 1)
            with patch.object(release, "_trusted_key", return_value=public_path):
                release._v2_verify_command_ack(
                    prepare_dir, self.root, {"release_id": release_id},
                    digest, commit, prepare,
                    {**base, "epoch": 1, "state": "held"}, phase="prepare")
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "intent already exists"):
                prepare_actor.prepare_owner_route(prepare)
            self.assertEqual(fresh_route.calls, 1)
            unknown_prepare_dir = self.root / "unknown-prepare-cas-receipts"
            unknown_prepare_dir.mkdir(mode=0o700)
            unknown_prepare_route = Route(lose_ack=True)
            unknown_prepare_route.row = None
            unknown_prepare_actor = transport.SignedV2RouteCas(
                route=unknown_prepare_route, release_id=release_id,
                manifest_sha256=digest, commit=commit,
                receipts_dir=unknown_prepare_dir)
            with self.assertRaisesRegex(TimeoutError, "acknowledgement lost"):
                unknown_prepare_actor.prepare_owner_route(prepare)
            self.assertTrue((unknown_prepare_dir / (
                release_id + ".v2-prepare.intent.json")).is_file())
            self.assertFalse((unknown_prepare_dir / (
                release_id + ".v2-prepare.json")).exists())
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "intent already exists"):
                unknown_prepare_actor.prepare_owner_route(prepare)
            self.assertEqual(unknown_prepare_route.calls, 1)
            enable = command("enable", 1)
            wrong_id = copy.deepcopy(enable)
            wrong_id["route"]["command_id"] = "orch21-v2-" + "0" * 64
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "command ID differs"):
                actor.enable_owner_route(wrong_id)
            self.assertEqual(route.calls, 0)
            self.assertTrue(actor.enable_owner_route(enable))
            self.assertEqual(route.calls, 1)
            with patch.object(release, "_trusted_key", return_value=public_path):
                release._v2_verify_command_ack(
                    receipts, self.root,
                    {"release_id": release_id}, digest, commit, enable,
                    {**base, "epoch": 2, "state": "enabled"}, phase="enable")
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "intent already exists"):
                actor.enable_owner_route(enable)
            self.assertEqual(route.calls, 1)
            hold = command("hold", 2)
            self.assertTrue(actor.hold_owner_route(hold))
            self.assertEqual(route.calls, 2)
            with patch.object(release, "_trusted_key", return_value=public_path):
                release._v2_verify_command_ack(
                    receipts, self.root,
                    {"release_id": release_id}, digest, commit, hold,
                    {**base, "epoch": 3, "state": "held"}, phase="hold")
            unknown_dir = self.root / "unknown-cas-receipts"
            unknown_dir.mkdir(mode=0o700)
            unknown_route = Route(lose_ack=True)
            unknown = transport.SignedV2RouteCas(
                route=unknown_route, release_id=release_id,
                manifest_sha256=digest, commit=commit, receipts_dir=unknown_dir)
            with self.assertRaisesRegex(TimeoutError, "acknowledgement lost"):
                unknown.enable_owner_route(enable)
            self.assertTrue((unknown_dir / (release_id + ".v2-enable.intent.json")).is_file())
            self.assertFalse((unknown_dir / (release_id + ".v2-enable.json")).exists())
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "intent already exists"):
                unknown.enable_owner_route(enable)
            self.assertEqual(unknown_route.calls, 1)

    def test_v2_guest_snapshot_transport_preserves_binary_and_fails_closed(self):
        path = SOURCE.with_name("v2_operator_transport.py")
        spec = importlib.util.spec_from_file_location("v2_snapshot_transport_fixture", path)
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        helper = self.root / "snapshot-core-helper.py"
        helper.write_bytes(b"fixed helper")
        ssh_config = self.root / "snapshot-ssh-config"
        ssh_config.write_bytes(b"fixed ssh config")
        ssh_config.chmod(0o600)
        known_hosts = self.root / "snapshot-known-hosts"
        known_hosts.write_bytes(b"fixed host key")
        known_hosts.chmod(0o600)
        artifact_dir = self.root / "private-snapshot-artifacts"
        artifact_dir.mkdir(mode=0o700)
        db_path = self.root / "source-post.sqlite"
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE guest_post_v2 (request_id TEXT PRIMARY KEY)")
        binary = db_path.read_bytes()
        artifact_sha = hashlib.sha256(binary).hexdigest()
        manifest_sha, operator_sha, preimage_sha = "a" * 64, "b" * 64, "c" * 64
        release_id = "ABIT-ORCH-21-snapshot-12345678"
        receipt = {
            "schema": transport.GUEST_OPERATOR_SCHEMA,
            "mode": "snapshot-journal",
            "release_id": release_id,
            "manifest_sha256": manifest_sha,
            "command_sha256": operator_sha,
            "preimage_sha256": preimage_sha,
            "result_sha256": hashlib.sha256(b"{}").hexdigest(),
            "original_request_replayed": False,
            "image_roles": {}, "container_roles": {},
            "journal": {
                "path": transport.GUEST_JOURNAL_PATH,
                "artifact_sha256": artifact_sha,
                "rows_sha256": "d" * 64,
                "row_counts": {"prepared": 0, "sent": 0, "confirmed": 0,
                               "uncertain": 0},
                "private_verified": True, "stopped_writer_verified": True,
            },
        }
        state = {"receipt": receipt}
        calls = []
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            self.assertEqual(argv[0], "/usr/bin/ssh")
            self.assertIn(" snapshot-journal ", argv[-1])
            self.assertEqual(kwargs["timeout"], 90)
            self.assertEqual(kwargs["input"], b"")
            self.assertTrue(callable(kwargs["preexec_fn"]))
            os.write(kwargs["stdout"], binary)
            value = state["receipt"]
            stderr = (b"ORCH21_SNAPSHOT_RECEIPT=" +
                      json.dumps(value, sort_keys=True).encode() + b"\n") if value else b""
            os.write(kwargs["stderr"], stderr)
            return types.SimpleNamespace(returncode=0)
        with patch.object(transport, "CORE_HELPER", helper), \
             patch.object(transport, "SSH_CONFIG", ssh_config), \
             patch.object(transport, "SSH_KNOWN_HOSTS", known_hosts), \
             patch.object(transport, "APPROVED_SSH_CONFIG_SHA256",
                          hashlib.sha256(ssh_config.read_bytes()).hexdigest()), \
             patch.object(transport, "APPROVED_SSH_KNOWN_HOSTS_SHA256",
                          hashlib.sha256(known_hosts.read_bytes()).hexdigest()), \
             patch.object(transport.subprocess, "run", side_effect=run):
            fixed = transport.FixedV2OperatorCommandRoute(
                core_helper_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(),
                ssh_config_sha256=hashlib.sha256(ssh_config.read_bytes()).hexdigest())
            kwargs = {"release_id": release_id, "manifest_sha256": manifest_sha,
                      "operator_sha256": operator_sha,
                      "preimage_sha256": preimage_sha, "artifact_dir": artifact_dir}
            snapshot = fixed.snapshot_guest_journal(**kwargs)
            self.assertEqual(snapshot["artifact_sha256"], artifact_sha)
            self.assertEqual(Path(snapshot["artifact_path"]).read_bytes(), binary)
            self.assertTrue(release._v2_journal_snapshot(
                snapshot, {"post_journal_path": transport.GUEST_JOURNAL_PATH}))
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "already exists"):
                fixed.snapshot_guest_journal(**kwargs)
            self.assertEqual(len(calls), 1)
            bad = dict(receipt)
            bad["release_id"] = "ABIT-ORCH-21-snapshot-invalid"
            bad["journal"] = {**receipt["journal"], "row_counts": {"confirmed": 0}}
            state["receipt"] = bad
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "receipt identity"):
                fixed.snapshot_guest_journal(
                    **{**kwargs, "release_id": bad["release_id"]})
            self.assertEqual(len(calls), 2)
            altered = {**receipt, "release_id": "ABIT-ORCH-21-snapshot-tampered",
                       "journal": {**receipt["journal"], "artifact_sha256": "e" * 64}}
            state["receipt"] = altered
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "artifact digest"):
                fixed.snapshot_guest_journal(
                    **{**kwargs, "release_id": altered["release_id"]})
            self.assertEqual(len(calls), 3)
            state["receipt"] = None
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "receipt is invalid"):
                fixed.snapshot_guest_journal(
                    **{**kwargs, "release_id": "ABIT-ORCH-21-snapshot-missing"})
            self.assertEqual(len(calls), 4)

    def test_v2_never_enters_legacy_stop_start_controller(self):
        value, source, _, _, _, _ = self.files()
        value = v2_manifest()
        path, digest = self.package(value)
        adapter = object()
        with patch.object(release, "APPROVED_CORE_ACTIVATION", adapter), \
             patch.object(release, "preflight", return_value={
                 "ready": True, "commit": value["worktree"]["head"], "blockers": []}):
            with self.assertRaisesRegex(release.ReleaseBlocked, "legacy Core stop/start"):
                release.apply_release(path, digest, self.root, self.root, source,
                                      actions=adapter, check_services=False)
            with self.assertRaisesRegex(release.ReleaseBlocked, "side-by-side"):
                release.verify_acceptance(path, digest, self.root, self.root, source,
                                          actions=adapter)

    def test_detached_signature_binds_kind_digest_and_commit(self):
        private = Ed25519PrivateKey.generate()
        key = self.root / "release_approval.pem"
        key.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        receipt = {"schema": "abit.dot-only.release-receipt.v1", "kind": "release_approval",
                   "status": "approved", "release_id": manifest()["release_id"],
                   "manifest_sha256": "b" * 64, "commit": "a" * 40}
        envelope = {"receipt": receipt,
                    "signature": base64.b64encode(private.sign(release.canonical_json(receipt))).decode()}
        path = self.root / "release_approval.json"
        path.write_text(json.dumps(envelope))
        self.assertEqual(release.verify_signed_receipt(path, key, kind="release_approval",
                         manifest_sha256="b" * 64, commit="a" * 40), receipt)
        with self.assertRaises(ValueError):
            release.verify_signed_receipt(path, key, kind="release_approval",
                                          manifest_sha256="c" * 64, commit="a" * 40)
        envelope["receipt"]["status"] = "rejected"
        path.write_text(json.dumps(envelope))
        with self.assertRaises(ValueError):
            release.verify_signed_receipt(path, key, kind="release_approval",
                                          manifest_sha256="b" * 64, commit="a" * 40)

    def test_release_trust_requires_exact_pinned_protected_role_keys(self):
        trust, _, pins = self.pinned_trust()
        with patch.object(release, "APPROVED_TRUST_DIR", None), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, {}, clear=True):
            with self.assertRaisesRegex(release.ReleaseBlocked, "not pinned"):
                release._trusted_key(trust, "release_approval")
        with (
            patch.object(release, "APPROVED_TRUST_DIR", trust),
            patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()),
            patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True),
        ):
            self.assertEqual(release._trusted_key(trust, "release_approval"),
                             trust / "release_approval.pem")
            with self.assertRaisesRegex(release.ReleaseBlocked, "caller-selected"):
                release._trusted_key(self.root, "release_approval")
            key = trust / "release_approval.pem"
            original = key.read_bytes()
            key.write_bytes(b"different public key")
            with self.assertRaisesRegex(release.ReleaseBlocked, "pinned fingerprint"):
                release._trusted_key(trust, "release_approval")
            key.write_bytes(original)
            key.chmod(0o666)
            with self.assertRaisesRegex(release.ReleaseBlocked, "operator-protected"):
                release._trusted_key(trust, "release_approval")
            key.chmod(0o600)
            trust.chmod(0o777)
            with self.assertRaisesRegex(release.ReleaseBlocked, "operator-protected"):
                release._trusted_key(trust, "release_approval")
            trust.chmod(0o700)
            with patch.object(release, "APPROVED_TRUST_OWNER_UID", -1):
                with self.assertRaisesRegex(release.ReleaseBlocked, "operator-protected"):
                    release._trusted_key(trust, "release_approval")

    def test_manifest_refuses_embedded_self_approval_and_dirty_source(self):
        value = manifest()
        path, digest = self.package(value)
        self.assertEqual(release.load_manifest(path, digest)[0], value)
        value["release_authorization"]["manifest_sha256"] = digest
        path, digest = self.package(value)
        with self.assertRaises(release.ReleaseBlocked):
            release.load_manifest(path, digest)
        del value["release_authorization"]["manifest_sha256"]
        value["worktree"]["dirty"] = True
        path, digest = self.package(value)
        with self.assertRaises(release.ReleaseBlocked):
            release.load_manifest(path, digest)

    def test_manifest_pins_canonical_erp_prs_and_exact_deployment_provenance(self):
        value = manifest()
        path, digest = self.package(value)
        self.assertEqual(release.load_manifest(path, digest)[0], value)
        source = value["native_erp_source"]
        bad_sources = (
            None, {}, {**source, "repository": "ABiT-Consulting/AI_ERPNEXT"},
            {**source, "repository_id": 1288563299},
            {**source, "repository_id": True},
            {**source, "merged_main": {"commit": "0" * 40,
                                       "tree": release.CANONICAL_ERP_MERGED_MAIN_TREE}},
            {**source, "pull_requests": {
                **source["pull_requests"],
                "pm_autonomous_pickup": {
                    **source["pull_requests"]["pm_autonomous_pickup"], "number": 20}}},
            {**source, "pull_requests": {
                **source["pull_requests"],
                "governance_runtime_truth": {
                    **source["pull_requests"]["governance_runtime_truth"],
                    "head_ref": "fix/other",}}},
            {**source, "pull_requests": {
                **source["pull_requests"],
                "governance_runtime_truth": {
                    **source["pull_requests"]["governance_runtime_truth"],
                    "head_sha": "7" * 40,}}},
            {**source, "extra": "unreviewed"},
        )
        for bad in bad_sources:
            with self.subTest(source=bad):
                altered = copy.deepcopy(value)
                altered["native_erp_source"] = bad
                candidate, candidate_sha = self.package(altered)
                with self.assertRaisesRegex(release.ReleaseBlocked, "canonical ABIT-LLC"):
                    release.load_manifest(candidate, candidate_sha)
        for head in (None, True, int("2" * 40), "bad"):
            with self.subTest(head=head):
                altered = copy.deepcopy(value)
                altered["native_governance_pr20_head"] = head
                candidate, candidate_sha = self.package(altered)
                with self.assertRaisesRegex(release.ReleaseBlocked, "dependency head"):
                    release.load_manifest(candidate, candidate_sha)
        deployment = value["native_erp_deployment"]
        bad_deployments = (
            None, {}, {**deployment, "repository": "ABiT-Consulting/AI_ERPNEXT"},
            {**deployment, "repository_id": 1288563299},
            {**deployment, "repository_id": True},
            {**deployment, "app_commit": "bad"},
            {**deployment, "app_tree": "bad"},
            {**deployment, "merged_main_commit": "0" * 40},
            {**deployment, "merged_main_tree": "0" * 40},
            {**deployment, "merged_main_ancestor": False},
            {**deployment, "source_readback_sha256": "bad"},
            {**deployment, "artifact_sha256": None},
            {**deployment, "ancestry_readback_sha256": "bad"},
            {**deployment, "pm_autonomous_pickup_ancestor": False},
            {**deployment, "governance_runtime_truth_ancestor": False},
            {**deployment, "extra": "unreviewed"},
        )
        for bad in bad_deployments:
            with self.subTest(deployment=bad):
                altered = copy.deepcopy(value)
                altered["native_erp_deployment"] = bad
                candidate, candidate_sha = self.package(altered)
                with self.assertRaisesRegex(release.ReleaseBlocked, "deployment source"):
                    release.load_manifest(candidate, candidate_sha)
        # A later reviewed merge commit can differ from PR #19, but must be
        # pinned in the manifest and attested with both ancestry readbacks.
        integrated = copy.deepcopy(value)
        integrated["native_erp_deployment"]["app_commit"] = "6" * 40
        candidate, candidate_sha = self.package(integrated)
        self.assertEqual(release.load_manifest(candidate, candidate_sha)[0], integrated)
        receipt = {
            "pr20_head": integrated["native_governance_pr20_head"],
            "pr22_head": integrated["native_governance_pr22_head"],
            "native_erp_source": integrated["native_erp_source"],
            "deployment_provenance": integrated["native_erp_deployment"],
            "pr20_deployed": True, "pr22_deployed": True,
            "migration_readback_verified": True, "site_id": "erp-fixture",
            "deployed_app_commit": "6" * 40,
            "deployment_readback_sha256": "5" * 64,
            "governance_queue_readback": governance_queue_readback(
                deployed_commit="6" * 40),
        }
        release.verify_erp_dependency_readback(receipt, integrated)

    def test_operator_binding_requires_typed_epoch_and_no_original_replay(self):
        receipt = {"owner_id": "operator@example.invalid", "maintenance_epoch": 1,
                   "original_request_replayed": False}
        self.assertEqual(release.operator_binding(receipt), ("operator@example.invalid", 1))
        for change in (
            {"owner_id": ""}, {"owner_id": "bad/owner"},
            {"maintenance_epoch": True}, {"maintenance_epoch": "0"},
            {"maintenance_epoch": 0}, {"maintenance_epoch": -1},
            {"original_request_replayed": True},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.operator_binding({**receipt, **change})

    def test_azure_ci_receipt_requires_canonical_erp_repository_and_pr_heads(self):
        value = manifest()
        receipt = {
            "pipeline_run_id": "fixture-azure-run", "agent_id": "fixture-agent",
            "artifact_sha256": "a" * 64, "tests_passed": True,
            "native_erp_source": value["native_erp_source"],
            "erp_repository_id": 1480614709,
            "erp_repository": "ABIT-LLC/AI_ERPNEXT",
            "erp_pr17_head": value["native_governance_pr20_head"],
            "erp_pr19_head": value["native_governance_pr22_head"],
            "source_route_readback_sha256": "b" * 64,
            "tested_pm_autonomous_pickup_head": value["native_governance_pr20_head"],
            "tested_governance_runtime_truth_head": value["native_governance_pr22_head"],
        }
        release.verify_azure_ci_source_readback(receipt, value)
        bad_receipts = (
            {"native_erp_source": None},
            {"native_erp_source": []},
            {"native_erp_source": {**value["native_erp_source"],
                                   "repository_id": 1288563299}},
            {"native_erp_source": {**value["native_erp_source"],
                                   "repository": "ABiT-Consulting/AI_ERPNEXT"}},
            {"native_erp_source": {**value["native_erp_source"],
                                   "pull_requests": {
                                       **value["native_erp_source"]["pull_requests"],
                                       "pm_autonomous_pickup": {
                                           **value["native_erp_source"]["pull_requests"]["pm_autonomous_pickup"],
                                           "number": 20}}}},
            {"tested_pm_autonomous_pickup_head": "7" * 40},
            {"tested_governance_runtime_truth_head": "8" * 40},
            {"erp_repository_id": 1288563299},
            {"erp_repository_id": True},
            {"erp_repository": "ABiT-Consulting/AI_ERPNEXT"},
            {"erp_pr17_head": "7" * 40},
            {"erp_pr19_head": "8" * 40},
            {"source_route_readback_sha256": "bad"},
            {"source_route_readback_sha256": 42},
            {"artifact_sha256": 123},
            {"tests_passed": False},
        )
        for change in bad_receipts:
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.verify_azure_ci_source_readback({**receipt, **change}, value)
        missing_source = copy.deepcopy(value)
        del missing_source["native_erp_source"]
        with self.assertRaisesRegex(ValueError, "canonical ERP"):
            release.verify_azure_ci_source_readback(
                {key: item for key, item in receipt.items() if key != "native_erp_source"},
                missing_source)

    def test_native_erp_dependency_receipt_requires_exact_deployment_readback(self):
        value = manifest()
        self.assertIn("erp_dependencies", release.REQUIRED_RECEIPTS)
        receipt = {
            "pr20_head": value["native_governance_pr20_head"],
            "pr22_head": value["native_governance_pr22_head"],
            "native_erp_source": value["native_erp_source"],
            "deployment_provenance": value["native_erp_deployment"],
            "pr20_deployed": True, "pr22_deployed": True,
            "migration_readback_verified": True, "site_id": "erp-fixture",
            "deployed_app_commit": "4" * 40,
            "deployment_readback_sha256": "5" * 64,
            "governance_queue_readback": governance_queue_readback(),
        }
        release.verify_erp_dependency_readback(receipt, value)
        for absent in ("native_erp_source", "deployment_provenance"):
            without = {key: item for key, item in receipt.items() if key != absent}
            with self.subTest(absent=absent), self.assertRaises(ValueError):
                release.verify_erp_dependency_readback(without, value)
        missing_source = copy.deepcopy(value)
        del missing_source["native_erp_source"]
        with self.assertRaisesRegex(ValueError, "canonical ABIT-LLC"):
            release.verify_erp_dependency_readback(
                {key: item for key, item in receipt.items() if key != "native_erp_source"},
                missing_source)
        for change in (
            {"pr20_head": "6" * 40},
            {"native_erp_source": None},
            {"native_erp_source": []},
            {"native_erp_source": {**value["native_erp_source"],
                                   "repository_id": 1288563299}},
            {"deployment_provenance": None},
            {"deployment_provenance": {**value["native_erp_deployment"],
                                       "repository_id": 1288563299}},
            {"deployment_provenance": {**value["native_erp_deployment"],
                                       "repository_id": True}},
            {"deployment_provenance": {**value["native_erp_deployment"],
                                       "app_commit": "6" * 40}},
            {"deployment_provenance": {**value["native_erp_deployment"],
                                       "artifact_sha256": "0" * 64}},
            {"deployment_provenance": {**value["native_erp_deployment"],
                                       "governance_runtime_truth_ancestor": False}},
            {"deployed_app_commit": "6" * 40},
            {"pr22_head": "7" * 40},
            {"pr20_deployed": False},
            {"pr22_deployed": False},
            {"migration_readback_verified": False},
            {"site_id": ""},
            {"site_id": "another-erp-site"},
            {"deployed_app_commit": "bad"},
            {"deployed_app_commit": int("4" * 40)},
            {"deployment_readback_sha256": "bad"},
            {"deployment_readback_sha256": int("5" * 64)},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.verify_erp_dependency_readback({**receipt, **change}, value)
        with self.assertRaisesRegex(ValueError, "governance request queue"):
            release.verify_erp_dependency_readback(
                {key: item for key, item in receipt.items()
                 if key != "governance_queue_readback"}, value)
        queue = receipt["governance_queue_readback"]
        for change in (
            {"site_id": "other-site"},
            {"deployed_app_commit": "8" * 40},
            {"queue_name": "default"},
            {"queue_timeout_seconds": True},
            {"queue_timeout_seconds": 0},
            {"queue_timeout_seconds": 1},
            {"queue_timeout_seconds": 599},
            {"request_queue_registered": False},
            {"worker_count": True},
            {"worker_count": 0},
            {"worker_subscription_verified": False},
            {"worker_heartbeat_verified": False},
            {"worker_observed_at_unix": True},
            {"worker_observed_at_unix": 0},
            {"worker_observed_at_unix": "2026-12-01"},
            {"queue_config_sha256": "bad"},
            {"queue_config_sha256": int("1" * 64)},
            {"worker_readback_sha256": "bad"},
            {"worker_readback_sha256": int("2" * 64)},
            {"unexpected": "extra"},
        ):
            with self.subTest(queue_change=change), self.assertRaisesRegex(
                    ValueError, "governance request queue"):
                release.verify_erp_dependency_readback(
                    {**receipt, "governance_queue_readback": {**queue, **change}}, value)
        observed = queue["worker_observed_at_unix"]
        release.verify_erp_governance_worker_freshness(
            receipt, now_unix=observed + 300)
        release.verify_erp_governance_worker_freshness(
            receipt, now_unix=observed - 30)
        for now in (observed + 301, observed - 31):
            with self.subTest(now=now), self.assertRaisesRegex(ValueError, "stale"):
                release.verify_erp_governance_worker_freshness(receipt, now_unix=now)
        del value["native_governance_pr20_head"]
        path, digest = self.package(value)
        with self.assertRaisesRegex(release.ReleaseBlocked, "dependency head"):
            release.load_manifest(path, digest)
        value = manifest()
        value["native_erp_site_id"] = None
        path, digest = self.package(value)
        with self.assertRaisesRegex(release.ReleaseBlocked, "site ID"):
            release.load_manifest(path, digest)

    def test_remote_channel_manifest_pins_route_owner_preimage_and_source(self):
        value, source, _, _, path, digest = self.files()
        self.assertEqual(release.load_manifest(path, digest)[0], value)
        release.verify_erp_channel_client_source(value, source)
        client = value["erp_channel_client"]
        for change in (
            {"remote_host_id": ""}, {"remote_unit": "bad/unit"},
            {"remote_path": "/srv/erp/../client.py"},
            {"rollback_artifact_path": client["remote_path"]},
            {"remote_owner_uid": True}, {"preimage_sha256": "bad"},
            {"rollback_artifact_sha256": "7" * 64},
            {"launcher_path": "/srv/erp/other/run_client.py"},
            {"stop_script_path": client["launcher_path"]},
            {"unit_path": "/etc/systemd/system/other.service"},
            {"backend_container_id": "not-a-container-id"},
            {"backend_image_sha256": "not-an-image-id"},
            {"protocol_version": 2},
            {"channel_endpoint": "/api/v2/agentic/erp-channel"},
            {"get_rpcs_sha256": "bad"},
            {"rollback_launcher_path": client["rollback_artifact_path"]},
            {"rollback_unit_sha256": "bad"},
        ):
            with self.subTest(change=change):
                altered = {**value, "erp_channel_client": {**client, **change}}
                candidate, candidate_sha = self.package(altered)
                with self.assertRaisesRegex(release.ReleaseBlocked, "remote ERP channel client"):
                    release.load_manifest(candidate, candidate_sha)
        missing = {key: item for key, item in value.items() if key != "erp_channel_client"}
        candidate, candidate_sha = self.package(missing)
        with self.assertRaisesRegex(release.ReleaseBlocked, "remote ERP channel client plan is missing"):
            release.load_manifest(candidate, candidate_sha)
        altered = {**value, "erp_channel_client": {**client, "source_sha256": "0" * 64}}
        with self.assertRaisesRegex(release.ReleaseBlocked, "staged ERP channel client"):
            release.verify_erp_channel_client_source(altered, source)
        altered = {**value, "erp_channel_client": {**client, "get_rpcs_sha256": "0" * 64}}
        with self.assertRaisesRegex(release.ReleaseBlocked, "RPC sets differ"):
            release.verify_erp_channel_client_source(altered, source)
        staged = source.parents[1] / release.CHANNEL_CLIENT_SOURCE
        changed = CHANNEL_BYTES.replace(b"get_project_backlog_page_v2", b"get_project_backlog_page_v1")
        self.assertNotEqual(changed, CHANNEL_BYTES)
        staged.write_bytes(changed)
        altered = {**value, "erp_channel_client": {
            **client, "source_sha256": hashlib.sha256(changed).hexdigest()}}
        with self.assertRaisesRegex(release.ReleaseBlocked, "RPC-v2 parity"):
            release.verify_erp_channel_client_source(altered, source)

    def test_remote_channel_signed_receipt_requires_exact_readback_and_no_uncertain_action(self):
        value = manifest()
        client = value["erp_channel_client"]
        receipt = channel_receipt(value)
        self.assertIn("erp_channel_client", release.REQUIRED_RECEIPTS)
        release.verify_erp_channel_client_readback(receipt, value)
        for change in (
            {"host_id": "other-host"}, {"deployed_sha256": "0" * 64},
            {"preimage_sha256": "0" * 64}, {"rollback_artifact_sha256": "0" * 64},
            {"deployment_readback_verified": False},
            {"rollback_readback_verified": False},
            {"channel_connected": False}, {"v2_rpc_parity_verified": False},
            {"v2_rpc_parity_verified": None}, {"uncertain_actions": 1},
            {"uncertain_actions": False}, {"owner_uid": True},
            {"active_module_sha256": "0" * 64},
            {"active_launcher_sha256": "0" * 64},
            {"stop_script_sha256": "0" * 64},
            {"effective_unit_sha256": "0" * 64},
            {"unit_execstart_container_id": "0" * 64},
            {"running_backend_container_id": "0" * 64},
            {"running_backend_image_sha256": "0" * 64},
            {"active_protocol_version": 2},
            {"active_protocol_version": True},
            {"active_channel_endpoint": "/api/v2/agentic/erp-channel"},
            {"active_get_rpcs_sha256": "0" * 64},
            {"active_post_rpcs_sha256": "0" * 64},
            {"rollback_launcher_sha256": "0" * 64},
            {"rollback_stop_script_sha256": "0" * 64},
            {"rollback_unit_sha256": "0" * 64},
            {"rollback_backend_image_sha256": "0" * 64},
            {"runtime_files_regular_no_symlink": False},
        ):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "client install/readback"):
                release.verify_erp_channel_client_readback({**receipt, **change}, value)
        without_v2_parity = {key: item for key, item in receipt.items()
                             if key != "v2_rpc_parity_verified"}
        with self.assertRaisesRegex(ValueError, "client install/readback"):
            release.verify_erp_channel_client_readback(without_v2_parity, value)
        for missing in ("active_module_sha256", "active_launcher_sha256",
                        "effective_unit_sha256", "running_backend_container_id",
                        "running_backend_image_sha256", "active_get_rpcs_sha256",
                        "active_post_rpcs_sha256", "rollback_unit_sha256"):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "client install/readback"):
                release.verify_erp_channel_client_readback(
                    {key: item for key, item in receipt.items() if key != missing}, value)
        signer = Ed25519PrivateKey.generate()
        key = self.root / "erp_channel_client.pem"
        key.write_bytes(signer.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        body = {"schema": "abit.dot-only.release-receipt.v1", "kind": "erp_channel_client",
                "status": "verified", "release_id": value["release_id"],
                "manifest_sha256": "a" * 64, "commit": "b" * 40, **receipt}
        envelope = {"receipt": body,
                    "signature": base64.b64encode(signer.sign(release.canonical_json(body))).decode()}
        path = self.root / "erp_channel_client.json"
        path.write_text(json.dumps(envelope))
        release.verify_signed_receipt(path, key, kind="erp_channel_client",
                                      manifest_sha256="a" * 64, commit="b" * 40)
        with self.assertRaisesRegex(ValueError, "not bound"):
            release.verify_signed_receipt(path, key, kind="erp_channel_client",
                                          manifest_sha256="0" * 64, commit="b" * 40)
        with self.assertRaisesRegex(ValueError, "not bound"):
            release.verify_signed_receipt(path, key, kind="erp_channel_client",
                                          manifest_sha256="a" * 64, commit="c" * 40)

    def test_preflight_missing_remote_client_receipt_is_a_named_hold(self):
        _, source, _, _, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        trust, _, pins = self.pinned_trust()
        with patch.object(release, "verify_source_identity", return_value="a" * 40), \
             patch.object(release, "APPROVED_TRUST_DIR", trust), \
             patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True), \
             patch.object(release, "APPROVED_CORE_ACTIVATION", object()):
            result = release.preflight(path, digest, receipts, trust, source,
                                       check_services=False)
        self.assertFalse(result["ready"])
        self.assertTrue(any("erp_channel_client.json" in blocker for blocker in result["blockers"]))

    def signed_pre_release_receipts(self, value, digest, receipts, private):
        client = value["erp_channel_client"]
        artifacts = {}
        for name in ("webui_db", "webui_db_wal", "webui_db_shm", "uploads",
                     "vector_db", "configuration", "code_preimages"):
            artifact = self.root / ("backup-" + name)
            artifact.write_bytes(name.encode())
            artifacts[name] = {"path": str(artifact), "sha256": release.sha256_file(artifact)}
        fields_by_kind = {
            "operator_recovery": {"owner_id": "operator@example.invalid",
                                  "maintenance_epoch": 1, "original_request_replayed": False},
            "backup": {"artifacts": artifacts},
            "independent_review": {"reviewer_id": "reviewer", "implementer_id": "implementer"},
            "azure_ci": {"pipeline_run_id": "fixture-azure-run", "agent_id": "fixture-agent",
                         "artifact_sha256": "a" * 64, "tests_passed": True,
                         "native_erp_source": value["native_erp_source"],
                         "erp_repository_id": 1480614709,
                         "erp_repository": "ABIT-LLC/AI_ERPNEXT",
                         "erp_pr17_head": value["native_governance_pr20_head"],
                         "erp_pr19_head": value["native_governance_pr22_head"],
                         "source_route_readback_sha256": "b" * 64,
                         "tested_pm_autonomous_pickup_head": value["native_governance_pr20_head"],
                         "tested_governance_runtime_truth_head": value["native_governance_pr22_head"]},
            "dot_scope": {"job_id": "job-fixture", "invocation_id": "inv-fixture",
                          "receipt_id": "dot-fixture"},
            "mcp_action": {"job_id": "job-fixture", "invocation_id": "inv-fixture",
                           "receipt_id": "mcp-fixture"},
            "namespace_canary": {"network_isolation_passed": True,
                                 "attachment_isolation_passed": True},
            "erp_dependencies": {
                "pr20_head": value["native_governance_pr20_head"],
                "pr22_head": value["native_governance_pr22_head"],
                "native_erp_source": value["native_erp_source"],
                "deployment_provenance": value["native_erp_deployment"],
                "pr20_deployed": True, "pr22_deployed": True,
                "migration_readback_verified": True,
                "site_id": value["native_erp_site_id"],
                "deployed_app_commit": "4" * 40,
                "deployment_readback_sha256": "5" * 64,
                "governance_queue_readback": governance_queue_readback(
                    value["native_erp_site_id"]),
            },
            "erp_channel_client": channel_receipt(value),
            "qa": {"decision": "ACCEPTED", "artifact_sha256": "a" * 64},
        }
        policy = value["release_authorization"].get("signoff_policy")
        if policy is not None:
            disclosure = {
                "delegation_source_sha256": policy["delegation_source_sha256"],
                "independent_human_review_claimed": False,
            }
            fields_by_kind["erp_dependencies"]["completed_erp_baseline"] = completed_erp_baseline_fixture(value)
            fields_by_kind["independent_review"] = {
                "reviewer_id": policy["operator_id"],
                "implementer_id": policy["operator_id"],
                "review_mode": policy["mode"], **disclosure,
            }
            fields_by_kind["qa"].update({
                "qa_operator_id": policy["operator_id"],
                "signoff_mode": policy["mode"], **disclosure,
            })

        def sign(kind, fields):
            receipt = {"schema": "abit.dot-only.release-receipt.v1", "kind": kind,
                       "status": next(iter(release.REQUIRED_RECEIPTS[kind])),
                       "release_id": value["release_id"], "manifest_sha256": digest,
                       "commit": "a" * 40, **fields}
            signature = private[kind].sign(release.canonical_json(receipt))
            envelope = {"receipt": receipt, "signature": base64.b64encode(signature).decode()}
            raw = json.dumps(envelope, sort_keys=True).encode()
            (receipts / (kind + ".json")).write_bytes(raw)
            return release.sha256_bytes(raw)

        envelope_hashes = {}
        for kind in release.REQUIRED_RECEIPTS:
            if kind == "release_approval":
                approval_fields = {"approved_by": "release-owner",
                                   "approved_at": "2026-11-30T09:00:00Z",
                                   "evidence_envelope_sha256": dict(envelope_hashes)}
                if policy is not None:
                    approval_fields.update({
                        "approved_by": policy["operator_id"],
                        "signoff_mode": policy["mode"],
                        "delegation_source_sha256": policy["delegation_source_sha256"],
                        "independent_human_review_claimed": False,
                    })
                sign(kind, approval_fields)
            else:
                envelope_hashes[kind] = sign(kind, fields_by_kind[kind])
        return sign, fields_by_kind, envelope_hashes, approval_fields

    def test_v2_delegated_signoff_is_disclosed_and_still_signed(self):
        value = v2_manifest()
        digest = "b" * 64
        receipts = self.root / "delegated-receipts"
        receipts.mkdir()
        trust, private, pins = self.pinned_trust()
        sign, fields, hashes, approval = self.signed_pre_release_receipts(
            value, digest, receipts, private)
        with patch.object(release, "APPROVED_TRUST_DIR", trust), \
             patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True):
            def blockers():
                return release._verify_required_receipts(
                    value, digest, receipts, trust, value["worktree"]["head"])[1]

            self.assertEqual(blockers(), [])
            review = fields["independent_review"]
            sign("independent_review", {**review, "reviewer_id": "other-reviewer"})
            self.assertTrue(any("delegated single signer" in item
                                for item in blockers()))
            self.assertEqual(sign("independent_review", review), hashes["independent_review"])
            self.assertEqual(blockers(), [])
            sign("independent_review", {**review, "independent_human_review_claimed": True})
            self.assertTrue(any("delegated single signer" in item
                                for item in blockers()))
            sign("independent_review", review)
            qa = fields["qa"]
            sign("qa", {key: item for key, item in qa.items()
                        if key != "delegation_source_sha256"})
            self.assertTrue(any("v2 QA" in item for item in blockers()))
            self.assertEqual(sign("qa", qa), hashes["qa"])
            self.assertEqual(blockers(), [])
            sign("release_approval", {**approval, "approved_by": "other-approver"})
            self.assertTrue(any("v2 approval" in item for item in blockers()))
            sign("release_approval", approval)
            self.assertEqual(blockers(), [])

    def test_v2_delegation_cannot_waive_runtime_guards(self):
        value = v2_manifest()
        value["files"] = [{"path": "old-core.py", "operation": "replace"}]
        with self.assertRaisesRegex(release.ReleaseBlocked, "legacy Core file plan"):
            release.verify_v2_release_plan(value)
        value = v2_manifest()
        value["release_authorization"]["signoff_policy"]["runtime_guard_waiver_allowed"] = True
        with self.assertRaisesRegex(release.ReleaseBlocked, "single-operator delegation"):
            release.verify_v2_release_plan(value)
        value = v2_manifest()
        value["release_authorization"]["signoff_policy"]["delegation_source_sha256"] = "f" * 64
        with self.assertRaisesRegex(release.ReleaseBlocked, "single-operator delegation"):
            release.verify_v2_release_plan(value)
        value = v2_manifest()
        value["execution_architecture"]["independent_qa"] = "ABIT.AI Independent QA"
        with self.assertRaisesRegex(release.ReleaseBlocked, "cannot claim independent"):
            release.verify_v2_release_plan(value)

    def test_preflight_requires_approval_to_bind_all_exact_signed_envelopes(self):
        value, source, _, _, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        trust, private, pins = self.pinned_trust()
        sign, fields_by_kind, envelope_hashes, approval_fields = (
            self.signed_pre_release_receipts(value, digest, receipts, private))
        self.assertEqual(set(envelope_hashes), set(release.REQUIRED_RECEIPTS) - {"release_approval"})
        with patch.object(release, "verify_source_identity", return_value="a" * 40), \
             patch.object(release, "APPROVED_TRUST_DIR", trust), \
             patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True), \
             patch.object(release, "APPROVED_CORE_ACTIVATION", object()):
            def preflight():
                return release.preflight(path, digest, receipts, trust, source,
                                         check_services=False)

            ready = preflight()
            self.assertTrue(ready["ready"], ready["blockers"])
            self.assertEqual(set(ready["receipts"]), set(release.REQUIRED_RECEIPTS))

            dependency = fields_by_kind["erp_dependencies"]
            sign("erp_dependencies", {key: item for key, item in dependency.items()
                                      if key != "governance_queue_readback"})
            missing_queue = preflight()
            self.assertFalse(missing_queue["ready"])
            self.assertTrue(any("governance request queue" in item
                                for item in missing_queue["blockers"]), missing_queue["blockers"])
            sign("erp_dependencies", dependency)
            self.assertTrue(preflight()["ready"])

            queue = dependency["governance_queue_readback"]
            for observed in (int(time.time()) - 1000, int(time.time()) + 1000):
                with self.subTest(worker_observed_at_unix=observed):
                    sign("erp_dependencies", {
                        **dependency,
                        "governance_queue_readback": {
                            **queue, "worker_observed_at_unix": observed,
                        },
                    })
                    stale_worker = preflight()
                    self.assertFalse(stale_worker["ready"])
                    self.assertTrue(any("serving worker readback is stale" in item
                                        for item in stale_worker["blockers"]),
                                    stale_worker["blockers"])
            sign("erp_dependencies", dependency)
            self.assertTrue(preflight()["ready"])

            sign("qa", {**fields_by_kind["qa"], "reissued_note": "new signed envelope"})
            changed = preflight()
            self.assertFalse(changed["ready"])
            self.assertTrue(any("bind every prior signed evidence envelope" in item
                                for item in changed["blockers"]), changed["blockers"])

            self.assertEqual(sign("qa", fields_by_kind["qa"]), envelope_hashes["qa"])
            sign("release_approval", {**approval_fields,
                                      "evidence_envelope_sha256": {
                                          key: item for key, item in envelope_hashes.items()
                                          if key != "qa"}})
            missing = preflight()
            self.assertFalse(missing["ready"])
            self.assertTrue(any("bind every prior signed evidence envelope" in item
                                for item in missing["blockers"]), missing["blockers"])

            sign("release_approval", approval_fields)
            restored = preflight()
            self.assertTrue(restored["ready"], restored["blockers"])

    def test_source_identity_requires_exact_clean_commit(self):
        repo = self.root / "repo"
        source = repo / "backend" / "open_webui"
        source.mkdir(parents=True)
        (source / "entry.py").write_text("candidate\n")
        for args in (("init", "-q"), ("add", "backend/open_webui/entry.py"),
                     ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                      "commit", "-qm", "fixture")):
            subprocess.run(("git", *args), cwd=repo, check=True, capture_output=True)
        commit = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=repo, text=True).strip()
        value = manifest(commit)
        self.assertEqual(release.verify_source_identity(value, source), commit)
        (repo / "untracked.txt").write_text("unexpected")
        with self.assertRaises(release.ReleaseBlocked):
            release.verify_source_identity(value, source)
        (repo / "untracked.txt").unlink()
        value["worktree"]["head"] = "a" * 40
        with self.assertRaises(release.ReleaseBlocked):
            release.verify_source_identity(value, source)

    def test_file_plan_rejects_duplicate_traversal_and_symlink(self):
        value, source, live, package, _, _ = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        value["files"].append(dict(value["files"][0]))
        with self.assertRaisesRegex(release.ReleaseBlocked, "duplicate"):
            applier.validate_plan()
        value["files"].pop()
        value["files"][0]["path"] = "../entry.py"
        with self.assertRaisesRegex(release.ReleaseBlocked, "normalized"):
            applier.validate_plan()
        value["files"][0]["path"] = "entry.py"
        (source / "entry.py").unlink()
        (source / "entry.py").symlink_to(self.root / "elsewhere")
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            applier.validate_plan()

    def test_file_plan_requires_owner_pins_and_rejects_drift_before_stop(self):
        value, source, live, package, _, _ = self.files()
        item = value["files"][0]
        original = dict(item)
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        for field in ("preimage_uid", "preimage_gid", "candidate_uid", "candidate_gid"):
            for invalid in ("missing", True, -1):
                with self.subTest(field=field, invalid=invalid):
                    item.clear()
                    item.update(original)
                    if invalid == "missing":
                        del item[field]
                    else:
                        item[field] = invalid
                    with self.assertRaisesRegex(release.ReleaseBlocked, "owner"):
                        applier.validate_plan()
        for field in ("preimage_uid", "preimage_gid", "candidate_uid", "candidate_gid"):
            with self.subTest(field=field, drift="pinned owner"):
                item.clear()
                item.update(original)
                item[field] += 1
                with self.assertRaisesRegex(release.ReleaseBlocked, "owner"):
                    applier.validate_plan()
        item.clear()
        item.update(original)
        self.assertEqual(applier.validate_plan(), 1)
        self.assertEqual((live / "entry.py").read_bytes(), b"original\n")

    def test_apply_and_rollback_preserve_pinned_ownership(self):
        value, source, live, package, _, digest = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        journal = release.ReleaseJournal(
            self.root / "ownership.journal.jsonl", digest,
            value["worktree"]["head"], value["release_id"])
        self.addCleanup(journal.close)
        self.assertEqual(applier.apply(journal), 1)
        installed = live / "entry.py"
        self.assertEqual(installed.read_bytes(), b"candidate\n")
        self.assertEqual((installed.stat().st_uid, installed.stat().st_gid),
                         (value["files"][0]["candidate_uid"],
                          value["files"][0]["candidate_gid"]))
        self.assertTrue(applier.verify_installed())
        self.assertEqual(applier.rollback(), ["entry.py"])
        self.assertEqual(installed.read_bytes(), b"original\n")
        self.assertEqual((installed.stat().st_uid, installed.stat().st_gid),
                         (value["files"][0]["preimage_uid"],
                          value["files"][0]["preimage_gid"]))

    def test_installed_readback_rejects_owner_drift(self):
        value, source, live, package, _, _ = self.files()
        installed = live / "entry.py"
        installed.write_bytes(b"candidate\n")
        installed.chmod(0o640)
        applier = release.ManifestFileApplier(value, source, package)
        self.assertTrue(applier.verify_installed())
        original = dict(value["files"][0])
        for field in ("candidate_uid", "candidate_gid"):
            with self.subTest(field=field):
                value["files"][0].clear()
                value["files"][0].update(original)
                value["files"][0][field] += 1
                with self.assertRaisesRegex(release.ReleaseBlocked, "owner"):
                    applier.verify_installed()
        value["files"][0].clear()
        value["files"][0].update(original)
        self.assertTrue(applier.verify_installed())

    def test_file_plan_blocks_missing_live_import_before_a_stop(self):
        value, source, live, package, _, _ = self.files()
        (source / "utils").mkdir()
        (source / "utils" / "missing_helper.py").write_text("def run(): pass\n")
        body = b"from open_webui.utils.missing_helper import run\n"
        (source / "entry.py").write_bytes(body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(body).hexdigest()
        with self.assertRaisesRegex(release.ReleaseBlocked, "import closure"):
            release.ManifestFileApplier(value, source, package).validate_plan()

    def test_import_closure_accepts_conditional_live_exports(self):
        value, source, live, package, _, _ = self.files()
        (source / "utils").mkdir()
        (live / "utils").mkdir()
        (source / "utils" / "conditional.py").write_text("if True:\n    FLAG = 1\n")
        (live / "utils" / "conditional.py").write_text("if True:\n    FLAG = 1\n")
        kept = live / "utils" / "conditional.py"
        info = kept.stat()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/conditional.py", "sha256": release.sha256_file(kept),
            "size_bytes": info.st_size, "mode": oct(info.st_mode & 0o777),
            "uid": info.st_uid, "gid": info.st_gid,
        }]
        body = b"from open_webui.utils.conditional import FLAG\n"
        (source / "entry.py").write_bytes(body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(body).hexdigest()
        self.assertEqual(release.ManifestFileApplier(value, source, package).validate_plan(), 1)

    def test_expected_absence_and_retired_deletions_are_checked(self):
        value, source, live, package, _, _ = self.files()
        value["expected_absence"] = [{"expected": "absent", "path": "utils/retired.py"}]
        value["preserved_runtime_lineage"]["retired_live_only_modules"] = []
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        (live / "utils").mkdir()
        (live / "utils" / "retired.py").write_text("unexpected\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "expected-absent"):
            applier.validate_plan()
        (live / "utils" / "retired.py").unlink()
        value["preserved_runtime_lineage"]["retired_live_only_modules"] = [{
            "path": "utils/legacy.py", "before_sha256": "0" * 64,
        }]
        with self.assertRaisesRegex(release.ReleaseBlocked, "not sealed by a deletion"):
            applier.validate_plan()

    def test_preserved_runtime_lineage_is_sealed_before_a_stop(self):
        value, source, live, package, _, _ = self.files()
        (live / "utils").mkdir()
        preserved = live / "utils" / "kept.py"
        preserved.write_text("def answer(): return 42\n")
        info = preserved.stat()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/kept.py", "sha256": release.sha256_file(preserved),
            "size_bytes": info.st_size, "mode": oct(info.st_mode & 0o777),
            "uid": info.st_uid, "gid": info.st_gid,
        }]
        source_body = b"from open_webui.utils.kept import answer\n"
        (source / "entry.py").write_bytes(source_body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(source_body).hexdigest()
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        extra = live / "utils" / "unsealed.py"
        extra.write_text("UNSEALED = True\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "inventory drift"):
            applier.validate_plan()
        extra.unlink()
        preserved.write_text("def answer(): return 43\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "lineage drift"):
            applier.validate_plan()
        preserved.write_text("def answer(): return 42\n")
        value["preserved_runtime_lineage"]["modules"] = []
        with self.assertRaisesRegex(release.ReleaseBlocked, "inventory drift"):
            applier.validate_plan()
        with self.assertRaisesRegex(release.ReleaseBlocked, "unsealed-live-only-dependency"):
            applier.validate_import_closure()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/kept.py", "sha256": release.sha256_file(preserved),
            "size_bytes": preserved.stat().st_size, "mode": oct(preserved.stat().st_mode & 0o777),
            "uid": preserved.stat().st_uid, "gid": preserved.stat().st_gid,
        }]
        preserved.write_text("from open_webui.entry import absent\n")
        value["preserved_runtime_lineage"]["modules"][0]["sha256"] = release.sha256_file(preserved)
        value["preserved_runtime_lineage"]["modules"][0]["size_bytes"] = preserved.stat().st_size
        with self.assertRaisesRegex(release.ReleaseBlocked, "entry.py:absent"):
            applier.validate_plan()

    def test_preflight_reports_missing_approved_activation_route(self):
        _, source, _, _, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        with patch.object(release, "verify_source_identity", return_value="a" * 40), \
             patch.object(release, "APPROVED_TRUST_DIR", None), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, {}, clear=True):
            result = release.preflight(path, digest, receipts, self.root, source,
                                       check_services=False)
        self.assertFalse(result["ready"])
        self.assertIn("approved authenticated Core-only activation adapter is unavailable",
                      result["blockers"])
        self.assertTrue(any("trust anchor is not pinned" in item for item in result["blockers"]))

    def test_cli_apply_stays_disabled_before_any_preflight_or_action(self):
        args = [
            "release_controller.py", "--manifest", str(self.root / "missing.json"),
            "--manifest-sha256", "0" * 64, "--receipts-dir", str(self.root),
            "--trust-dir", str(self.root), "--source-root", str(self.root), "--apply",
        ]
        with (
            patch.object(sys, "argv", args),
            patch.object(release, "preflight",
                         side_effect=AssertionError("CLI reached preflight")),
        ):
            with self.assertRaisesRegex(SystemExit, "No approved operator adapter"):
                release.main()

    def test_apply_release_is_inert_without_approved_core_adapter(self):
        value, source, _, _, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        with self.assertRaisesRegex(release.ReleaseBlocked, "activation adapter"):
            release.apply_release(path, digest, receipts, self.root, source,
                                  actions=object(), check_services=False)
        self.assertFalse((receipts / (value["release_id"] + ".journal.jsonl")).exists())

    def test_unknown_stop_is_never_retried_or_rolled_back(self):
        value, source, live, package, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        trust, _, pins = self.pinned_trust()
        class Actions:
            stops = starts = releases = 0
            def acquire_core_only(self, *args): return True
            def stop_core_only(self, *args):
                self.stops += 1
                raise TimeoutError("stop performed, acknowledgment lost")
            def start_core_only(self, *args): self.starts += 1
            def release_core_only(self, *args): self.releases += 1
        actions = Actions()
        with patch.object(release, "APPROVED_CORE_ACTIVATION", actions), \
             patch.object(release, "APPROVED_TRUST_DIR", trust), \
             patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True), \
             patch.object(release, "preflight", return_value={"ready": True, "commit": "a" * 40, "blockers": []}), \
             patch.object(release, "load_manifest", return_value=(value, digest)), \
             patch.object(release, "verify_signed_receipt", return_value={
                 "release_id": value["release_id"], "owner_id": "operator",
                 "maintenance_epoch": 1, "original_request_replayed": False}):
            with self.assertRaisesRegex(release.ReleaseBlocked, "operator reconciliation"):
                release.apply_release(path, digest, receipts, trust, source, actions=actions,
                                      check_services=False)
        self.assertEqual((actions.stops, actions.starts, actions.releases), (1, 0, 0))
        self.assertEqual((live / "entry.py").read_bytes(), b"original\n")
        journal = receipts / (value["release_id"] + ".journal.jsonl")
        self.assertTrue(journal.is_file())
        self.assertIn("held_for_operator_reconciliation", journal.read_text())

    def test_unknown_replace_leaves_intent_and_candidate_for_reconciliation(self):
        value, source, live, package, _, digest = self.files()
        journal = release.ReleaseJournal(self.root / "file.journal", digest, "a" * 40, value["release_id"])
        self.addCleanup(journal.close)
        applier = release.ManifestFileApplier(value, source, package)
        replace = os.replace
        def uncertain(src, dst):
            replace(src, dst)
            raise TimeoutError("replace completed, acknowledgment lost")
        with patch.object(release.os, "replace", side_effect=uncertain):
            with self.assertRaises(TimeoutError):
                applier.apply(journal)
        self.assertEqual((live / "entry.py").read_bytes(), b"candidate\n")
        self.assertIn("file_intent", journal.path.read_text())
        self.assertNotIn("file_confirmed", journal.path.read_text())

    def deployed_journal_entries(self, value, digest):
        identity = {"release_id": value["release_id"],
                    "commit": value["worktree"]["head"], "manifest_sha256": digest}
        phases = [
            ("opened", identity),
            ("acquire_intent", {"owner_id": "operator@example.invalid",
                                "maintenance_epoch": 1}),
            ("acquire_confirmed", {}),
            ("stop_intent", {"service": release.CORE_SERVICE}),
            ("stop_confirmed", {"service": release.CORE_SERVICE}),
        ]
        for item in value["files"]:
            fields = {"path": item["path"], "operation": item["operation"]}
            phases.extend((("file_intent", fields), ("file_confirmed", fields)))
        phases.extend((
            ("start_intent", {"service": release.CORE_SERVICE}),
            ("start_confirmed", {"service": release.CORE_SERVICE}),
            ("deployment_verified", identity),
            ("release_intent", {}),
            ("deployed", {**identity, "applied": len(value["files"])}),
        ))
        return [{"phase": phase, "at_ns": index + 1, **fields}
                for index, (phase, fields) in enumerate(phases)]

    def write_deployed_journal(self, path, entries):
        path.write_text("".join(json.dumps(item, sort_keys=True) + "\n"
                                for item in entries))
        path.chmod(0o600)

    def acceptance_fixture(self, *, expected_absence=None, prepare_for_apply=False):
        value, source, live, _, path, digest = self.files()
        if expected_absence is not None:
            value["expected_absence"] = expected_absence
            path, digest = self.package(value)
        if not prepare_for_apply:
            (live / "entry.py").write_bytes(b"candidate\n")
            (live / "entry.py").chmod(0o640)
        receipts = self.root / "receipts"
        receipts.mkdir()
        trust, private, pins = self.pinned_trust()
        sign_pre, pre_fields, evidence_hashes, approval_fields = (
            self.signed_pre_release_receipts(value, digest, receipts, private))
        identity = {"release_id": value["release_id"],
                    "commit": value["worktree"]["head"], "manifest_sha256": digest}
        entries = self.deployed_journal_entries(value, digest)
        journal = receipts / (value["release_id"] + ".journal.jsonl")
        if not prepare_for_apply:
            self.write_deployed_journal(journal, entries)

        class Actions:
            def __init__(self, deployed):
                self.deployed = deployed

            def read_deployed_identity(self):
                return self.deployed

        actions = Actions(identity)

        def sign_post(kind, fields):
            receipt = {"schema": "abit.dot-only.release-receipt.v1", "kind": kind,
                       "status": "accepted" if kind == "erp_readback" else "dispatched",
                       "release_id": value["release_id"], "manifest_sha256": digest,
                       "commit": identity["commit"], "deployed_commit": identity["commit"],
                       **fields}
            (receipts / (kind + ".json")).write_text(json.dumps({
                "receipt": receipt,
                "signature": base64.b64encode(
                    private[kind].sign(release.canonical_json(receipt))).decode(),
            }))

        def sign_operator_deployment(**overrides):
            receipt = {
                "schema": "abit.dot-only.release-receipt.v1",
                "kind": "operator_recovery", "status": "accepted",
                "attestation_type": "deployment_journal",
                "release_id": value["release_id"], "manifest_sha256": digest,
                "commit": identity["commit"], "deployed_commit": identity["commit"],
                "owner_id": "operator@example.invalid", "maintenance_epoch": 1,
                "original_request_replayed": False,
                "journal_sha256": hashlib.sha256(journal.read_bytes()).hexdigest(),
                **overrides,
            }
            (receipts / "operator_deployment.json").write_text(json.dumps({
                "receipt": receipt,
                "signature": base64.b64encode(
                    private["operator_recovery"].sign(release.canonical_json(receipt))).decode(),
            }))
            return receipt

        canary = {
            "erp_channel_client_sha256": value["erp_channel_client"]["source_sha256"],
            "site_id": value["native_erp_site_id"],
            "task_id": "TASK-fixture-canary", "readback_verified": True,
            "result_count": 1, "duplicate_count": 0, "original_run_id": "run-fixture",
        }
        if not prepare_for_apply:
            sign_operator_deployment()
            sign_post("erp_readback", canary)
            sign_post("successor", {})
        return {
            "value": value, "source": source, "live": live, "path": path,
            "digest": digest, "receipts": receipts, "trust": trust, "pins": pins,
            "identity": identity, "entries": entries, "journal": journal,
            "actions": actions, "sign_pre": sign_pre, "pre_fields": pre_fields,
            "evidence_hashes": evidence_hashes, "approval_fields": approval_fields,
            "sign_post": sign_post, "sign_operator_deployment": sign_operator_deployment,
            "canary": canary,
        }

    def approve_acceptance_fixture(self, fixture):
        patchers = (
            patch.object(release, "APPROVED_CORE_ACTIVATION", fixture["actions"]),
            patch.object(release, "APPROVED_TRUST_DIR", fixture["trust"]),
            patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()),
            patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, fixture["pins"], clear=True),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def accept_fixture(self, fixture, *, actions=None):
        return release.verify_acceptance(
            fixture["path"], fixture["digest"], fixture["receipts"], fixture["trust"],
            fixture["source"], actions=fixture["actions"] if actions is None else actions)

    def test_post_release_acceptance_requires_one_erp_result_and_no_duplicate(self):
        fixture = self.acceptance_fixture()
        with patch.object(release, "APPROVED_CORE_ACTIVATION", fixture["actions"]), \
             patch.object(release, "APPROVED_TRUST_DIR", None), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, {}, clear=True):
            with self.assertRaisesRegex(release.ReleaseBlocked, "not pinned"):
                self.accept_fixture(fixture)
        self.approve_acceptance_fixture(fixture)
        accepted = self.accept_fixture(fixture)
        self.assertTrue(accepted["accepted"])
        self.assertEqual(accepted["release_id"], fixture["value"]["release_id"])
        self.assertEqual(accepted["commit"], fixture["identity"]["commit"])
        self.assertEqual(accepted["manifest_sha256"], fixture["digest"])
        self.assertEqual(accepted["canary_task_id"], fixture["canary"]["task_id"])
        self.assertEqual(accepted["original_run_id"], fixture["canary"]["original_run_id"])
        self.assertEqual(accepted["duplicate_count"], 0)

        valid = fixture["canary"]
        invalid_receipts = (
            ("wrong client", {**valid, "erp_channel_client_sha256": "0" * 64}),
            ("wrong site", {**valid, "site_id": "another-erp-site"}),
            ("missing site", {key: item for key, item in valid.items() if key != "site_id"}),
            ("duplicate result", {**valid, "duplicate_count": 1}),
            ("boolean result", {**valid, "result_count": True}),
            ("float result", {**valid, "result_count": 1.0}),
            ("string result", {**valid, "result_count": "1"}),
            ("boolean duplicate", {**valid, "duplicate_count": False}),
            ("float duplicate", {**valid, "duplicate_count": 0.0}),
            ("string duplicate", {**valid, "duplicate_count": "0"}),
            ("boolean task", {**valid, "task_id": True}),
            ("integer task", {**valid, "task_id": 1}),
            ("invalid task", {**valid, "task_id": "../other-task"}),
            ("boolean run", {**valid, "original_run_id": True}),
            ("integer run", {**valid, "original_run_id": 1}),
            ("invalid run", {**valid, "original_run_id": "../other-run"}),
            ("unverified readback", {**valid, "readback_verified": False}),
        )
        for label, fields in invalid_receipts:
            with self.subTest(label=label):
                fixture["sign_post"]("erp_readback", fields)
                with self.assertRaisesRegex(release.ReleaseBlocked, "ERP canary"):
                    self.accept_fixture(fixture)
        fixture["sign_post"]("erp_readback", valid)
        self.assertEqual(self.accept_fixture(fixture)["duplicate_count"], 0)

    def test_acceptance_keeps_signed_worker_receipt_after_activation_window(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        observed = fixture["pre_fields"]["erp_dependencies"][
            "governance_queue_readback"]["worker_observed_at_unix"]
        with patch.object(release.time, "time", return_value=observed + 301):
            self.assertTrue(self.accept_fixture(fixture)["accepted"])

    def test_signed_operator_deployment_receipt_binds_exact_journal(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        receipt_path = fixture["receipts"] / "operator_deployment.json"
        original = receipt_path.read_bytes()
        self.assertTrue(self.accept_fixture(fixture)["accepted"])

        receipt_path.unlink()
        with self.assertRaisesRegex(release.ReleaseBlocked, "signed operator deployment journal"):
            self.accept_fixture(fixture)
        envelope = json.loads(original)
        envelope["signature"] = base64.b64encode(b"invalid signature").decode()
        receipt_path.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(release.ReleaseBlocked, "signed operator deployment journal"):
            self.accept_fixture(fixture)

        for label, fields in (
            ("wrong digest", {"journal_sha256": "0" * 64}),
            ("missing digest", {"journal_sha256": None}),
            ("wrong owner", {"owner_id": "other-operator"}),
            ("wrong epoch", {"maintenance_epoch": 2}),
            ("wrong release", {"release_id": "ABIT-ORCH-21-other-12345678"}),
            ("wrong deployed commit", {"deployed_commit": "b" * 40}),
            ("wrong type", {"attestation_type": "other"}),
            ("replay allowed", {"original_request_replayed": True}),
        ):
            with self.subTest(label=label):
                fixture["sign_operator_deployment"](**fields)
                with self.assertRaisesRegex(release.ReleaseBlocked,
                                            "signed operator deployment journal"):
                    self.accept_fixture(fixture)
        fixture["sign_operator_deployment"]()
        self.assertTrue(self.accept_fixture(fixture)["accepted"])

    def test_isolated_apply_then_signed_one_result_acceptance_without_replay(self):
        fixture = self.acceptance_fixture(prepare_for_apply=True)
        value, digest = fixture["value"], fixture["digest"]
        owner, epoch = "operator@example.invalid", 1
        identity = fixture["identity"]
        self.assertFalse(fixture["journal"].exists())
        self.assertFalse((fixture["receipts"] / "erp_readback.json").exists())
        self.assertFalse((fixture["receipts"] / "operator_deployment.json").exists())

        class Actions:
            def __init__(self):
                self.calls = []
                self.deployed = None

            def acquire_core_only(self, owner_id, maintenance_epoch, manifest_sha256):
                self.calls.append(("acquire", owner_id, maintenance_epoch, manifest_sha256))
                return True

            def stop_core_only(self, service):
                self.calls.append(("stop", service))
                return True

            def start_core_only(self, service):
                self.calls.append(("start", service))
                self.deployed = dict(identity)
                return True

            def wait_core_health(self):
                self.calls.append(("health",))
                return True

            def read_deployed_identity(self):
                self.calls.append(("identity",))
                return self.deployed

            def restore_admission(self, owner_id, maintenance_epoch, manifest_sha256):
                self.calls.append(("restore_admission", owner_id, maintenance_epoch,
                                   manifest_sha256))
                return True

            def verify_admission(self, owner_id, maintenance_epoch, manifest_sha256):
                self.calls.append(("verify_admission", owner_id, maintenance_epoch,
                                   manifest_sha256))
                return True

            def verify_protected_services(self, services):
                self.calls.append(("verify_protected_services", services))
                return True

            def release_core_only(self, owner_id, maintenance_epoch, manifest_sha256):
                self.calls.append(("release", owner_id, maintenance_epoch,
                                   manifest_sha256))
                return True

        actions = Actions()
        fixture["actions"] = actions
        self.approve_acceptance_fixture(fixture)
        with patch.object(release, "verify_source_identity",
                          return_value=identity["commit"]):
            applied = release.apply_release(
                fixture["path"], digest, fixture["receipts"], fixture["trust"],
                fixture["source"], actions=actions, check_services=False)
            self.assertEqual(applied["applied"], 1)
            self.assertTrue(applied["acceptance_pending"])
            self.assertEqual(applied["journal"], str(fixture["journal"]))
            self.assertEqual((fixture["live"] / "entry.py").read_bytes(), b"candidate\n")
            self.assertTrue(fixture["journal"].is_file())
            journal_bytes = fixture["journal"].read_bytes()
            journal_entries = [json.loads(line) for line in journal_bytes.splitlines()]
            self.assertEqual([entry["phase"] for entry in journal_entries],
                             [entry["phase"] for entry in fixture["entries"]])
            release.verify_deployment_journal(
                fixture["journal"], value, digest, identity["commit"], owner, epoch)

            expected_calls = [
                ("acquire", owner, epoch, digest),
                ("stop", release.CORE_SERVICE),
                ("start", release.CORE_SERVICE),
                ("health",),
                ("identity",),
                ("restore_admission", owner, epoch, digest),
                ("verify_admission", owner, epoch, digest),
                ("verify_protected_services", release.PROTECTED_SERVICES),
                ("release", owner, epoch, digest),
            ]
            self.assertEqual(actions.calls, expected_calls)

            fixture["sign_operator_deployment"]()
            fixture["sign_post"]("erp_readback", fixture["canary"])
            fixture["sign_post"]("successor", {})
            accepted = self.accept_fixture(fixture)
            self.assertTrue(accepted["accepted"])
            self.assertEqual(accepted["release_id"], identity["release_id"])
            self.assertEqual(accepted["commit"], identity["commit"])
            self.assertEqual(accepted["canary_task_id"], fixture["canary"]["task_id"])
            self.assertEqual(accepted["original_run_id"],
                             fixture["canary"]["original_run_id"])
            self.assertEqual(accepted["duplicate_count"], 0)
            self.assertEqual(actions.calls, expected_calls + [("identity",)])

            with self.assertRaisesRegex(release.ReleaseBlocked, "preflight blocked"):
                release.apply_release(
                    fixture["path"], digest, fixture["receipts"], fixture["trust"],
                    fixture["source"], actions=actions, check_services=False)
            self.assertEqual(fixture["journal"].read_bytes(), journal_bytes)
            self.assertEqual(actions.calls, expected_calls + [("identity",)])

    def test_acceptance_rejects_missing_partial_held_or_changed_journal(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])
        path = fixture["journal"]
        entries = fixture["entries"]
        path.unlink()
        with self.assertRaisesRegex(release.ReleaseBlocked, "journal"):
            self.accept_fixture(fixture)
        alternate = self.root / "alternate.journal.jsonl"
        self.write_deployed_journal(alternate, entries)
        path.symlink_to(alternate)
        with self.assertRaisesRegex(release.ReleaseBlocked, "journal"):
            self.accept_fixture(fixture)
        path.unlink()
        for label, changed in (
            ("partial", entries[:-1]),
            ("held", entries + [{"phase": "held_for_operator_reconciliation",
                                  "at_ns": len(entries) + 1}]),
            ("wrong commit", [{**entries[0], "commit": "b" * 40}, *entries[1:]]),
            ("wrong owner", [entries[0],
                             {**entries[1], "owner_id": "other-operator"},
                             *entries[2:]]),
            ("boolean epoch", [entries[0],
                               {**entries[1], "maintenance_epoch": True},
                               *entries[2:]]),
            ("boolean applied", [*entries[:-1], {**entries[-1], "applied": True}]),
            ("missing confirmation", [*entries[:4], *entries[5:]]),
        ):
            with self.subTest(label=label):
                self.write_deployed_journal(path, changed)
                with self.assertRaisesRegex(release.ReleaseBlocked, "journal"):
                    self.accept_fixture(fixture)
        timestamp_changed = [dict(entry) for entry in entries]
        timestamp_changed[-1]["at_ns"] += 1000
        self.write_deployed_journal(path, timestamp_changed)
        self.assertEqual(release.verify_deployment_journal(
            path, fixture["value"], fixture["digest"], fixture["identity"]["commit"],
            "operator@example.invalid", 1), hashlib.sha256(path.read_bytes()).hexdigest())
        with self.assertRaisesRegex(release.ReleaseBlocked, "signed operator deployment journal"):
            self.accept_fixture(fixture)
        self.write_deployed_journal(path, entries)
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        with self.assertRaisesRegex(release.ReleaseBlocked, "journal"):
            self.accept_fixture(fixture)
        self.write_deployed_journal(path, entries)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])

    def test_acceptance_rechecks_signed_journal_after_adapter_readback(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        original_identity = fixture["actions"].read_deployed_identity

        def change_valid_timestamp():
            changed = [dict(entry) for entry in fixture["entries"]]
            changed[-1]["at_ns"] += 1000
            self.write_deployed_journal(fixture["journal"], changed)
            return original_identity()

        with patch.object(fixture["actions"], "read_deployed_identity",
                          side_effect=change_valid_timestamp):
            with self.assertRaisesRegex(release.ReleaseBlocked,
                                        "journal changed after signed attestation"):
                self.accept_fixture(fixture)
        self.assertEqual(release.verify_deployment_journal(
            fixture["journal"], fixture["value"], fixture["digest"],
            fixture["identity"]["commit"], "operator@example.invalid", 1),
            hashlib.sha256(fixture["journal"].read_bytes()).hexdigest())

    def test_acceptance_rechecks_approval_adapter_live_identity_and_installed_files(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])
        with self.assertRaisesRegex(release.ReleaseBlocked, "activation adapter"):
            self.accept_fixture(fixture, actions=object())

        actions = fixture["actions"]
        actions.deployed = {**fixture["identity"], "commit": "b" * 40}
        with self.assertRaisesRegex(release.ReleaseBlocked, "deployed identity"):
            self.accept_fixture(fixture)
        actions.deployed = fixture["identity"]

        installed = fixture["live"] / "entry.py"
        installed.write_bytes(b"drifted\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "installed candidate"):
            self.accept_fixture(fixture)
        installed.write_bytes(b"candidate\n")
        installed.chmod(0o644)
        with self.assertRaisesRegex(release.ReleaseBlocked, "installed candidate"):
            self.accept_fixture(fixture)
        installed.chmod(0o640)

        approval = fixture["receipts"] / "release_approval.json"
        original_approval = approval.read_bytes()
        approval.unlink()
        with self.assertRaisesRegex(release.ReleaseBlocked, "release approval evidence"):
            self.accept_fixture(fixture)
        approval.write_bytes(original_approval)

        fixture["sign_pre"]("qa", {**fixture["pre_fields"]["qa"],
                                   "reissued_note": "changed signed evidence"})
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "bind every prior signed evidence envelope"):
            self.accept_fixture(fixture)
        fixture["sign_pre"]("qa", fixture["pre_fields"]["qa"])
        self.assertEqual(release.sha256_file(fixture["receipts"] / "qa.json"),
                         fixture["evidence_hashes"]["qa"])

        fixture["sign_pre"]("release_approval", {
            **fixture["approval_fields"],
            "evidence_envelope_sha256": {
                kind: digest for kind, digest in fixture["evidence_hashes"].items()
                if kind != "qa"
            },
        })
        with self.assertRaisesRegex(release.ReleaseBlocked,
                                    "bind every prior signed evidence envelope"):
            self.accept_fixture(fixture)
        approval.write_bytes(original_approval)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])

    def test_acceptance_rejects_expected_absence_restored_behind_symlink(self):
        fixture = self.acceptance_fixture(expected_absence=[
            {"expected": "absent", "path": "utils/retired.py"},
        ])
        self.approve_acceptance_fixture(fixture)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])
        restored = self.root / "outside-retired"
        restored.mkdir()
        (restored / "retired.py").write_text("RESTORED = True\n")
        (fixture["live"] / "utils").symlink_to(restored, target_is_directory=True)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            self.accept_fixture(fixture)

    def test_acceptance_rejects_unplanned_symlinked_runtime_directory(self):
        fixture = self.acceptance_fixture()
        self.approve_acceptance_fixture(fixture)
        self.assertTrue(self.accept_fixture(fixture)["accepted"])
        outside = self.root / "outside-unplanned"
        outside.mkdir()
        (outside / "other.py").write_text("UNPLANNED = True\n")
        (fixture["live"] / "unplanned").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            self.accept_fixture(fixture)

    def deleted_nested_applier(self):
        value, source, live, package, _, _ = self.files()
        (source / "entry.py").unlink()
        live_nested = live / "utils"
        preimage_nested = package / "preimages" / "utils"
        live_nested.mkdir()
        preimage_nested.mkdir()
        (live / "entry.py").rename(live_nested / "entry.py")
        (package / "preimages" / "entry.py").rename(preimage_nested / "entry.py")
        item = value["files"][0]
        item["path"] = "utils/entry.py"
        item["operation"] = "delete"
        for field in ("candidate_sha256", "candidate_mode",
                      "candidate_uid", "candidate_gid"):
            item.pop(field, None)
        _, digest = self.package(value)
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        journal = release.ReleaseJournal(
            self.root / "delete.journal.jsonl", digest,
            value["worktree"]["head"], value["release_id"])
        self.addCleanup(journal.close)
        self.assertEqual(applier.apply(journal), 1)
        self.assertFalse((live_nested / "entry.py").exists())
        return applier, live_nested / "entry.py", preimage_nested / "entry.py"

    def assert_apply_directory_synced_before_confirmation(self, run):
        events = []
        real_sync = release._fsync_directory
        real_record = release.ReleaseJournal.record

        def sync(path):
            events.append(("sync", Path(path)))
            return real_sync(path)

        def record(journal, phase, **details):
            events.append(("phase", phase))
            return real_record(journal, phase, **details)

        with patch.object(release, "_fsync_directory", side_effect=sync), \
             patch.object(release.ReleaseJournal, "record", record):
            live_parent = run()
        intent = events.index(("phase", "file_intent"))
        confirmed = events.index(("phase", "file_confirmed"))
        self.assertLess(intent, confirmed)
        self.assertTrue(
            any(event == ("sync", live_parent)
                for event in events[intent + 1:confirmed]), events)

    def test_replace_apply_syncs_directory_before_file_confirmation(self):
        value, source, live, package, _, digest = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        journal = release.ReleaseJournal(
            self.root / "replace-durability.journal.jsonl", digest,
            value["worktree"]["head"], value["release_id"])
        self.addCleanup(journal.close)

        def apply():
            self.assertEqual(applier.apply(journal), 1)
            return live

        self.assert_apply_directory_synced_before_confirmation(apply)

    def test_delete_apply_syncs_directory_before_file_confirmation(self):
        def apply():
            applier, live_path, _ = self.deleted_nested_applier()
            return live_path.parent

        self.assert_apply_directory_synced_before_confirmation(apply)

    def test_rollback_sync_failure_cannot_report_success(self):
        value, source, live, package, _, digest = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        journal = release.ReleaseJournal(
            self.root / "rollback-durability.journal.jsonl", digest,
            value["worktree"]["head"], value["release_id"])
        self.addCleanup(journal.close)
        self.assertEqual(applier.apply(journal), 1)
        with patch.object(release, "_fsync_directory",
                          side_effect=OSError("simulated directory flush failure")):
            with self.assertRaisesRegex(OSError, "directory flush failure"):
                applier.rollback()
        self.assertEqual(len(applier.applied), 1)
        self.assertEqual((live / "entry.py").read_bytes(), b"original\n")

    def test_delete_rollback_rejects_dangling_final_symlink(self):
        applier, live_path, preimage = self.deleted_nested_applier()
        outside = self.root / "outside-dangling.py"
        live_path.symlink_to(outside)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            applier.rollback()
        self.assertTrue(live_path.is_symlink())
        self.assertEqual(os.readlink(live_path), str(outside))
        self.assertFalse(outside.exists())
        self.assertEqual(len(applier.applied), 1)

    def test_delete_rollback_rejects_symlinked_parent_without_outside_write(self):
        applier, live_path, preimage = self.deleted_nested_applier()
        parent = live_path.parent
        parent.rmdir()
        outside = self.root / "outside-directory"
        outside.mkdir()
        marker = outside / "marker.txt"
        marker.write_text("unchanged\n")
        parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            applier.rollback()
        self.assertTrue(parent.is_symlink())
        self.assertEqual(marker.read_text(), "unchanged\n")
        self.assertFalse((outside / "entry.py").exists())
        self.assertEqual(len(applier.applied), 1)

    def test_delete_rollback_rejects_symlinked_preimage(self):
        applier, live_path, preimage = self.deleted_nested_applier()
        original = preimage.read_bytes()
        outside = self.root / "outside-preimage.py"
        outside.write_bytes(original)
        preimage.unlink()
        preimage.symlink_to(outside)
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            applier.rollback()
        self.assertFalse(live_path.exists())
        self.assertEqual(outside.read_bytes(), original)
        self.assertTrue(preimage.is_symlink())
        self.assertEqual(len(applier.applied), 1)

    def test_delete_rollback_rejects_mutated_preimage(self):
        applier, live_path, preimage = self.deleted_nested_applier()
        preimage.write_bytes(b"tampered rollback bytes\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "preimage"):
            applier.rollback()
        self.assertFalse(live_path.exists())
        self.assertEqual(preimage.read_bytes(), b"tampered rollback bytes\n")
        self.assertEqual(len(applier.applied), 1)

    def test_rollback_rejects_unknown_operation_without_clearing_state(self):
        value, source, live, package, _, _ = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        applier.applied = [{"path": "entry.py", "operation": "mystery"}]
        with self.assertRaisesRegex(release.ReleaseBlocked, "unknown rollback"):
            applier.rollback()
        self.assertEqual(len(applier.applied), 1)



class CompletedERPBaselineTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "completed_erp_baseline_test", SOURCE.with_name("completed_erp_baseline.py"))
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        self.manifest = v2_manifest()
        self.authority = completed_erp_baseline_fixture(self.manifest)

    def validate(self, value, **kwargs):
        plan = self.manifest["owner_route_v2"]
        return self.helper.validate(
            value, release_id=self.manifest["release_id"],
            erp_stage_release_id=plan["guest"]["erp_stage_release_id"],
            site_id=self.manifest["native_erp_site_id"],
            deployed_app_commit=self.manifest["native_erp_deployment"]["app_commit"],
            guest_manifest_sha256=plan["guest"]["operator_manifest_sha256"],
            guest_operator_sha256=plan["guest"]["operator_sha256"],
            source_sha256=plan["source_sha256"], **kwargs)

    def test_signed_contract_rejects_missing_lineage_drift_and_false_completion(self):
        authority = self.authority
        self.assertEqual(self.validate(authority), authority)
        for mutate in (
            lambda v: v.pop("history"),
            lambda v: v["history"].pop("completion_host_journal"),
            lambda v: v["history"]["stage_manifest"].update(name="../outside"),
            lambda v: v.update(rollback_policy="restore_images"),
            lambda v: v.update(completion_request_sha256="0" * 64),
            lambda v: v["baseline"]["lineage_sha256"].update(install_intent="not-a-hash"),
            lambda v: v["baseline"]["container_roles"]["db"].update(running=False),
            lambda v: v["baseline"]["metadata_preservation"].update(protected_row_count=78),
            lambda v: v["baseline"]["native_runtime"].update(native_runtime_verified=False),
        ):
            with self.subTest(mutate=mutate):
                changed = copy.deepcopy(authority)
                mutate(changed)
                # A valid digest must not make an invalid claim acceptable.
                if "baseline" in changed:
                    changed["baseline_sha256"] = self.helper.digest(changed["baseline"])
                with self.assertRaises(self.helper.BaselineDenied):
                    self.validate(changed)

    def test_preparation_requires_fresh_signed_observation_acceptance_keeps_history(self):
        authority = self.authority
        captured = authority["observed_at_unix"]
        self.validate(authority, now=captured, require_fresh=True)
        for now in (captured + 301, captured - 31):
            with self.assertRaisesRegex(self.helper.BaselineDenied, "stale or future"):
                self.validate(authority, now=now, require_fresh=True)
        self.validate(authority, now=captured + 100000, require_fresh=False)

    def test_live_observation_requires_challenge_exact_baseline_phase_and_no_mutation(self):
        authority = self.authority
        observation = {
            "schema": self.helper.OBSERVATION_SCHEMA,
            "release_id": authority["release_id"], "challenge": "a" * 64,
            "observed_at_unix": authority["observed_at_unix"],
            "baseline": copy.deepcopy(authority["baseline"]),
            "baseline_sha256": authority["baseline_sha256"],
            "v2_state": "active", "read_only": True, "journals_unchanged": True,
            "mutation_performed": False, "erp_stage_retained": True,
            "liveness": completed_liveness_fixture(authority),
        }
        self.helper.validate_observation(observation, authority, challenge="a" * 64, v2_state="active")
        for key, changed in (
            ("challenge", "b" * 64), ("v2_state", "inactive"),
            ("journals_unchanged", False), ("mutation_performed", True),
            ("observed_at_unix", authority["observed_at_unix"] - 301),
            ("baseline", {**authority["baseline"], "guard_backup": {}}),
        ):
            with self.subTest(key=key):
                with self.assertRaises(self.helper.BaselineDenied):
                    self.helper.validate_observation(
                        {**observation, key: changed}, authority,
                        challenge="a" * 64, v2_state="active")

    def history_fixture(self):
        authority = copy.deepcopy(self.authority)
        h = self.helper.digest
        stage_id = authority["erp_stage_release_id"]
        stage_command, recovery_command, completion_command = "stage-fixture", "recovery-fixture", "completion-fixture"
        lineage = authority["baseline"]["lineage_sha256"]
        original = {
            **authority["completion_request"]["prior_recovery_request"],
            "recovery_command_id": recovery_command,
            "release_id": stage_id, "original_command_id": stage_command,
            "original_guest_manifest_sha256": authority["guest_manifest_sha256"],
            "original_operator_sha256": authority["guest_operator_sha256"],
            "original_stage_intent_sha256": lineage["stage_intent"],
            "original_install_intent_sha256": lineage["install_intent"],
        }
        stage = {
            "schema": "abit.orch21.erp-stage.v1", "release_id": stage_id,
            "command_id": stage_command, "native_erp_site_id": authority["site_id"],
            "guest_manifest_sha256": authority["guest_manifest_sha256"],
            "native_erp_deployment": {"app_commit": authority["deployed_app_commit"]},
            "source_sha256": {"erp_eight_operator": authority["guest_operator_sha256"]},
            "worktree": {"head": "1"*40},
        }
        files = {"stage_manifest": self.helper.canonical(stage)}
        def journal(manifest_sha, commit, prefix, key, command):
            rows = [{"phase": "opened", "manifest_sha256": manifest_sha,
                     "commit": commit, "release_id": stage_id, "at_ns": 1}]
            rows.extend({"phase": prefix + suffix, key: command, "at_ns": i}
                        for i, suffix in enumerate(("authorized", "intent"), 2))
            return b"".join(self.helper.canonical(row) + b"\n" for row in rows)
        files["stage_host_journal"] = journal(
            hashlib.sha256(files["stage_manifest"]).hexdigest(), "1"*40,
            "erp_stage_", "command_id", stage_command)
        files["recovery_host_journal"] = journal(
            "2"*64, "2"*40, "recovery_", "recovery_command_id", recovery_command)
        files["completion_host_journal"] = journal(
            "3"*64, "3"*40, "completion_", "completion_command_id", completion_command)
        request = {
            **authority["completion_request"],
            "release_id": stage_id, "original_stage_command_id": stage_command,
            "prior_recovery_command_id": recovery_command,
            "completion_command_id": completion_command,
            "prior_recovery_manifest_sha256": "2"*64,
            "prior_recovery_intent_sha256": lineage["recovery_intent"],
            "prior_recovery_host_journal_sha256": hashlib.sha256(files["recovery_host_journal"]).hexdigest(),
            "prior_recovery_request": original, "prior_recovery_request_sha256": h(original),
        }
        authority["completion_request"] = request
        authority["completion_request_sha256"] = h(request)
        certificate = {
            "schema": "abit.orch21.erp-frontend-hostconfig-normalization.v1",
            "completion_request_sha256": h(request),
            "completion_intent_sha256": lineage["completion_intent"],
            "completion_journal_sha256": hashlib.sha256(files["completion_host_journal"]).hexdigest(),
            "completion_manifest_sha256": "3"*64,
            "current_host_sha256": authority["baseline"]["container_roles"]["frontend"]["host_sha256"],
            "field": "HostConfig.OomKillDisable", "observed_value": None, "comparison_value": False,
        }
        files["normalization_certificate"] = self.helper.canonical(certificate)
        raw_guest = {
            "completion_confirmed": True,
            "request_sha256": h(request),
            "completion_intent_sha256": lineage["completion_intent"],
            "detail": copy.deepcopy(authority["baseline"]),
        }
        result = {
            "schema": "abit.orch21.erp-completion-readonly-reconciliation.result.v1",
            "purpose": "reconcile_erp_frontend_readonly", "read_only": True,
            "status": "verified", "release_id": stage_id,
            "guest_completion_confirmed": True, "reconciliation_verified": True,
            "postdeployment_verified": True,
            **{key: False for key in (
                "original_stage_confirmed", "prior_recovery_confirmed",
                "original_completion_acknowledged", "mutation_performed",
                "original_journals_modified", "v2_activation_performed",
                "production_acceptance_proven", "automatic_retry_permitted",
                "mutation_dispatched", "mutation_outcome_unknown", "prefix_replayed", "migration_replayed")},
            "historical_journal_sha256": certificate["completion_journal_sha256"],
            "historical_request_sha256": h(request),
            "historical_manifest_sha256": "3"*64, "historical_commit": "3"*40,
            "normalization_certificate_sha256": hashlib.sha256(files["normalization_certificate"]).hexdigest(),
            "guest_receipt": raw_guest, "guest_receipt_sha256": h(raw_guest),
        }
        files["reconciliation_result"] = self.helper.canonical(result)
        authority["history"] = {name: {
            "name": name + ".fixture.json", "sha256": hashlib.sha256(raw).hexdigest()}
            for name, raw in files.items()}
        by_name = {authority["history"][name]["name"]: raw for name, raw in files.items()}
        return authority, by_name, result

    def test_historical_reconciliation_cannot_be_relabelled_or_normalized_in_place(self):
        authority, files, result = self.history_fixture()
        before = copy.deepcopy(files)
        self.assertEqual(self.helper.verify_history(authority, files.__getitem__),
                         authority["baseline_sha256"])
        self.assertEqual(files, before)
        changed = copy.deepcopy(authority)
        changed["history"]["stage_host_journal"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(self.helper.BaselineDenied, "artifact changed"):
            self.helper.verify_history(changed, files.__getitem__)
        # Even newly bound bytes cannot claim that the uncertain original was confirmed.
        result["original_stage_confirmed"] = True
        raw = self.helper.canonical(result)
        files[authority["history"]["reconciliation_result"]["name"]] = raw
        authority["history"]["reconciliation_result"]["sha256"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(self.helper.BaselineDenied, "preserved reconciliation"):
            self.helper.verify_history(authority, files.__getitem__)



    def test_live_observation_rejects_identity_queue_and_freshness_drift(self):
        authority = self.authority
        observed = int(time.time())
        fixture = {
            "schema": self.helper.OBSERVATION_SCHEMA,
            "release_id": authority["release_id"], "challenge": "a" * 64,
            "observed_at_unix": observed,
            "baseline": copy.deepcopy(authority["baseline"]),
            "baseline_sha256": authority["baseline_sha256"], "v2_state": "active",
            "read_only": True, "journals_unchanged": True, "mutation_performed": False,
            "erp_stage_retained": True, "liveness": completed_liveness_fixture(authority),
        }
        for section, key, value in (
                ("authenticated_identity", "ready", False),
                ("authenticated_identity", "status_code", True),
                ("authenticated_identity", "site", "wrong.example"),
                ("authenticated_identity", "service_user", "Administrator"),
                ("authenticated_identity", "native_uid", 0),
                ("authenticated_identity", "response_sha256", "bad"),
                ("native_governance", "site_id", "wrong.example"),
                ("native_governance", "deployed_app_commit", "0" * 40),
                ("native_governance", "queue_name", "default"),
                ("native_governance", "worker_count", 0),
                ("native_governance", "worker_count", True),
                ("native_governance", "queue_timeout_seconds", 599),
                ("native_governance", "request_queue_registered", False),
                ("native_governance", "worker_subscription_verified", False),
                ("native_governance", "worker_heartbeat_verified", False),
                ("native_governance", "queue_config_sha256", "invalid"),
                ("native_governance", "worker_readback_sha256", "invalid"),
                ("native_governance", "worker_observed_at_unix", observed - 301),
                ("native_governance", "worker_observed_at_unix", observed + 31)):
            changed = copy.deepcopy(fixture)
            changed["liveness"][section][key] = value
            with self.subTest(section=section, key=key, value=value):
                with self.assertRaises(self.helper.BaselineDenied):
                    self.helper.validate_observation(
                        changed, authority, challenge="a" * 64, v2_state="active", now=observed)
        for timestamp in (observed - 301, observed + 31):
            with self.assertRaises(self.helper.BaselineDenied):
                self.helper.validate_observation(
                    {**fixture, "observed_at_unix": timestamp}, authority,
                    challenge="a" * 64, v2_state="active", now=observed)

    def test_original_seventeen_field_request_keeps_expired_authorization(self):
        request = completed_request_fixture()
        self.assertEqual(len(request), 17)
        self.assertEqual(self.helper.digest(request),
                         "0b692d671463566a07649bf40ce2ee8c58e49bee46af7fc384ae2fbdb6dda073")
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_completion_operator"]
        spec = importlib.util.spec_from_file_location("historical_completion_shape_test", path)
        operator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(operator)
        # Shape/identity validation is read-only; it never renews the original mutation lease.
        operator.validate_request(request)
        self.assertEqual(request["authorization_expires_at_unix"], 1796490464)
        authority = copy.deepcopy(self.authority)
        authority["erp_stage_release_id"] = request["release_id"]
        authority["completion_request"] = request
        authority["completion_request_sha256"] = self.helper.digest(request)
        self.helper.validate(
            authority, release_id=authority["release_id"],
            erp_stage_release_id=request["release_id"], site_id=authority["site_id"],
            deployed_app_commit=authority["deployed_app_commit"],
            guest_manifest_sha256=authority["guest_manifest_sha256"],
            guest_operator_sha256=authority["guest_operator_sha256"],
            source_sha256=self.manifest["owner_route_v2"]["source_sha256"],
            now=1796590464, require_fresh=False)
        for key in ("authorization_sha256", "authorization_expires_at_unix"):
            changed = copy.deepcopy(request)
            del changed[key]
            with self.assertRaisesRegex(operator.CheckFailure, "REQUEST_SHAPE"):
                operator.validate_request(changed)
        renewed = {**request, "authorization_expires_at_unix": 1796590464}
        self.assertNotEqual(self.helper.digest(renewed), authority["completion_request_sha256"])

    def test_guest_observer_uses_only_read_methods_and_preserves_all_intents(self):
        from contextlib import nullcontext

        helper = self.helper
        authority = copy.deepcopy(self.authority)
        baseline = authority["baseline"]
        units = tuple(baseline["legacy_unit_files_sha256"])
        evidence = {key: ("original-" + key).encode() for key in helper.LINEAGE_KEYS}
        lineage = {key: hashlib.sha256(raw).hexdigest() for key, raw in evidence.items()}
        baseline["lineage_sha256"] = lineage
        unit_raw = b"fixed legacy unit fixture"
        unit_sha = hashlib.sha256(unit_raw).hexdigest()
        baseline["legacy_unit_files_sha256"] = {name: unit_sha for name in units}
        authority["baseline_sha256"] = helper.digest(baseline)
        reads = []
        mutation = lambda *a, **k: (_ for _ in ()).throw(AssertionError("mutation forbidden"))

        def regular(path, **kwargs):
            name = str(path)
            if name in evidence:
                reads.append(name)
                return evidence[name], types.SimpleNamespace(st_gid=0)
            return unit_raw, types.SimpleNamespace(st_gid=0)

        prior = types.SimpleNamespace(
            OPERATOR_PATH="operator", MANIFEST_PATH="guest_manifest",
            STAGE_PATH="stage_intent", INSTALL_PATH="install_intent",
            RECOVERY_PATH="recovery_intent", UNITS=units, V2="v2.service",
            PREFIX="/fixture/", MANIFEST_SHA="a"*64, OPERATOR_SHA="b"*64,
            GUARD_BACKUP=baseline["guard_backup"], regular=regular)
        op = types.SimpleNamespace(
            STAGE_UNIT_DIR=Path("/fixture/units"),
            _stage_render_unit=lambda *args: unit_raw,
            _stage_supervisor_readback=lambda files: reads.append("supervisor"),
            runtime_read=lambda *args: reads.append("runtime"),
            rollback=mutation, stage_rollback=mutation, atomic_intent=mutation)
        basis = types.SimpleNamespace(
            op=op, plan={"legacy_channel": {"unit_preimages": {u: unit_sha for u in units}}},
            stage_intent={"unit_sha256": {u: unit_sha for u in units}},
            manifest={"containers": {"backend": {"id": "old-backend"}}},
            images=baseline["image_roles"],
            no_original_process=lambda: reads.append("no-original-process"),
            containers=lambda **kwargs: (baseline["container_roles"],
                                         baseline["retained_original_app_containers"]),
            unit_state=lambda name: {
                "ActiveState": "active", "SubState": "running", "MainPID": "1"},
            guard_and_files=lambda **kwargs: reads.append("corrected-guard"),
            configs=lambda **kwargs: baseline["site_config_sha256"],
            guard_proof=lambda: baseline["native_runtime"],
            metadata_and_source=lambda **kwargs:
                (baseline["metadata_preservation"], baseline["source_inventory"]),
            http_and_governance=lambda: tuple(completed_liveness_fixture(authority).values()),
            effect=mutation, target_write=mutation, finish=mutation)
        runtime = types.SimpleNamespace(
            basis=basis, prior=prior, lock=lambda: nullcontext(),
            bind_predecessor=lambda: reads.append("bound-historical"),
            completed=lambda: reads.append("confirmed-completion"),
            effect=mutation, proof=mutation, start_frontend=mutation, write_intent=mutation)
        module = types.ModuleType("read_only_fixture")
        module.Runtime = lambda request, recovery_source: runtime
        module.validate_request = lambda request: None
        module.INTENT_PATH = "completion_intent"
        module.NEW_IDS = {"backend": "completed-backend"}
        completion_source = b"# isolated read-only runtime is supplied by fixture\n"
        recovery_source = b"isolated predecessor fixture"
        authority["completion_operator_sha256"] = hashlib.sha256(completion_source).hexdigest()
        authority["recovery_operator_sha256"] = hashlib.sha256(recovery_source).hexdigest()
        before = copy.deepcopy(evidence)
        with patch.object(helper.types, "ModuleType", return_value=module):
            observed = helper.observe(
                authority, challenge="a"*64, v2_state="active",
                completion_source=completion_source, recovery_source=recovery_source)
            self.assertEqual(observed["baseline"], baseline)
            self.assertTrue(observed["journals_unchanged"])
            self.assertFalse(observed["mutation_performed"])
            self.assertEqual(reads.count("stage_intent"), 2)
            self.assertEqual(reads.count("install_intent"), 2)
            with self.assertRaisesRegex(helper.BaselineDenied, "release phase"):
                helper.observe(
                    authority, challenge="a"*64, v2_state="inactive",
                    completion_source=completion_source, recovery_source=recovery_source)
        self.assertEqual(evidence, before)

    def test_final_baseline_is_pinned_in_manifest_not_replaceable_by_new_receipt(self):
        value = self.manifest
        authority = self.authority
        self.assertEqual(release._v2_completed_erp_baseline(
            {"completed_erp_baseline": authority}, value), authority)
        changed = copy.deepcopy(authority)
        changed["baseline"]["guard_backup"] = {"different": True}
        changed["baseline_sha256"] = self.helper.digest(changed["baseline"])
        with self.assertRaisesRegex(release.ReleaseBlocked, "signed release plan"):
            release._v2_completed_erp_baseline({"completed_erp_baseline": changed}, value)


    def test_final_release_identity_is_distinct_from_historical_erp_stage(self):
        historical = self.authority["erp_stage_release_id"]
        self.manifest["release_id"] = "ABIT-ORCH-21-final-fixture-20261207"
        self.authority["release_id"] = self.manifest["release_id"]
        self.assertEqual(self.validate(self.authority)["erp_stage_release_id"], historical)
        changed = copy.deepcopy(self.authority)
        changed["completion_request"]["release_id"] = self.manifest["release_id"]
        changed["completion_request_sha256"] = self.helper.digest(changed["completion_request"])
        with self.assertRaisesRegex(self.helper.BaselineDenied, "historical completion request"):
            self.validate(changed)

    def test_unrelated_rehashed_historical_manifest_cannot_replace_the_stage(self):
        authority, files, result = self.history_fixture()
        name = authority["history"]["stage_manifest"]["name"]
        stage = json.loads(files[name])
        stage["command_id"] = "unrelated-stage"
        files[name] = self.helper.canonical(stage)
        authority["history"]["stage_manifest"]["sha256"] = hashlib.sha256(files[name]).hexdigest()
        with self.assertRaisesRegex(self.helper.BaselineDenied, "stage/request lineage"):
            self.helper.verify_history(authority, files.__getitem__)

    def test_retention_adapter_rejects_raw_image_rollback_and_has_no_restore_effect(self):
        spec = importlib.util.spec_from_file_location(
            "completed_retention_test", SOURCE.with_name("v2_operator_transport.py"))
        transport = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transport)
        route = object.__new__(transport.FixedV2OperatorCommandRoute)
        raw = object.__new__(transport.FixedV2GuestContainerReadback)
        raw.route = route
        with self.assertRaisesRegex(transport.OperatorRouteDenied, "fixed baseline reader"):
            transport.FixedV2CompletedERPRetention(route=route, installed=raw)
        installed = object.__new__(transport.FixedV2CompletedERPReadback)
        installed.route = route
        installed.release_images = {"candidate": "fixture"}
        retention = transport.FixedV2CompletedERPRetention(route=route, installed=installed)
        with patch.object(installed, "read_retained", return_value={"baseline_sha256": "a"*64}) as read, \
             patch.object(route, "guest_operator", side_effect=AssertionError("raw operator forbidden")):
            self.assertTrue(retention.verify_retained_erp_baseline(installed.release_images))
            read.assert_called_once_with()
            with self.assertRaisesRegex(transport.OperatorRouteDenied, "image plan"):
                retention.verify_retained_erp_baseline({"different": "image"})
            self.assertFalse(hasattr(retention, "restore_erp_images"))


class GuestChannelTLSTests(unittest.TestCase):
    def test_private_wss_requires_exact_ca_client_and_key_custody(self):
        client_path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["erp_client"]
        spec = importlib.util.spec_from_file_location("orch21_guest_tls_fixture", client_path)
        client = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = client
        self.addCleanup(sys.modules.pop, spec.name, None)
        with patch.dict(sys.modules, {'httpx': types.ModuleType('httpx'),
                                      'websockets': types.ModuleType('websockets')}):
            spec.loader.exec_module(client)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            directory.chmod(0o700)
            ca = directory / 'server-ca.pem'
            cert = directory / 'client-cert.pem'
            key = directory / 'client-key.pem'
            contents = ((ca, b'fixture-ca'), (cert, b'fixture-cert'),
                        (key, b'fixture-key'))
            for path, data in contents:
                path.write_bytes(data)
                path.chmod(0o600)
            pins = {path: hashlib.sha256(data).hexdigest() for path, data in contents}
            with patch.multiple(client, V2_TLS_DIR=directory, V2_SERVER_CA_FILE=ca,
                                V2_CLIENT_CERT_FILE=cert, V2_CLIENT_KEY_FILE=key,
                                V2_SERVER_CA_SHA256=pins[ca],
                                V2_CLIENT_CERT_SHA256=pins[cert],
                                V2_CLIENT_KEY_SHA256=pins[key]):
                with patch.object(client.ssl, 'SSLContext') as context:
                    self.assertIs(client._v2_tls_context(), context.return_value)
                    context.return_value.load_verify_locations.assert_called_once_with(
                        cafile=str(ca))
                    context.return_value.load_cert_chain.assert_called_once_with(
                        certfile=str(cert), keyfile=str(key))
                ca.chmod(0o644)
                with patch.object(client.ssl, 'SSLContext'), self.assertRaisesRegex(
                    ValueError, 'file custody changed'):
                    client._v2_tls_context()
                ca.chmod(0o600)
                ca.write_bytes(b'changed-ca')
                with patch.object(client.ssl, 'SSLContext'), self.assertRaisesRegex(
                    ValueError, 'file digest changed'):
                    client._v2_tls_context()
                ca.write_bytes(b'fixture-ca')
                directory.chmod(0o750)
                with patch.object(client.ssl, 'SSLContext'), self.assertRaisesRegex(
                    ValueError, 'directory custody changed'):
                    client._v2_tls_context()


class GuestBridgeForwarderTests(unittest.TestCase):
    def test_only_allowed_peer_reaches_one_bounded_opaque_upstream(self):
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["guest_bridge_forwarder"]
        spec = importlib.util.spec_from_file_location("orch21_guest_bridge_forwarder", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        async def exercise():
            calls = []

            async def upstream(reader, writer):
                calls.append(await reader.readexactly(5))
                writer.write(b"ok:" + calls[-1])
                await writer.drain()
                writer.close()
                await writer.wait_closed()

            backend = await asyncio.start_server(upstream, "127.0.0.1", 0)
            port = backend.sockets[0].getsockname()[1]
            async def request(bridge, payload):
                server = await asyncio.start_server(bridge.handle, "127.0.0.1", 0)
                listen = server.sockets[0].getsockname()[1]
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", listen)
                    writer.write(payload)
                    await writer.drain()
                    try:
                        response = await asyncio.wait_for(reader.read(64), 3)
                    except ConnectionResetError:
                        response = b""
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
                    return response
                finally:
                    server.close()
                    await server.wait_closed()
            try:
                allowed = module.OpaqueBridge(
                    allowed_network=ipaddress.ip_network("127.0.0.0/8"),
                    upstream_port=port)
                self.assertEqual(await request(allowed, b"hello"), b"ok:hello")
                self.assertEqual(calls, [b"hello"])
                denied = module.OpaqueBridge(
                    allowed_network=ipaddress.ip_network("192.0.2.0/24"),
                    upstream_port=port)
                self.assertEqual(await request(denied, b"hello"), b"")
                self.assertEqual(calls, [b"hello"])
                capped = module.OpaqueBridge(
                    allowed_network=ipaddress.ip_network("127.0.0.0/8"),
                    upstream_port=port, byte_limit=4)
                self.assertEqual(await request(capped, b"hello"), b"")
                self.assertEqual(calls, [b"hello"])
            finally:
                backend.close()
                await backend.wait_closed()

        asyncio.run(exercise())



class SignedCanaryPhasesTests(unittest.TestCase):
    """Synthetic isolated permits; never operational evidence or a real provider call."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = v2_manifest()
        self.commit = self.manifest["worktree"]["head"]
        self.digest = "b" * 64
        self.now = int(time.time())
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        self.public_path = self.root / "release-approval.pem"
        self.public_path.write_bytes(self.public)
        for name, filename in (
                ("phases", "v2_canary_release.py"),
                ("transport", "v2_operator_transport.py")):
            spec = importlib.util.spec_from_file_location("canary_" + name + "_fixture", SOURCE.with_name(filename))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            setattr(self, name, module)
        name = "isolated_signed_canary_policy_fixture"
        path = SOURCE.parents[2] / release.V2_SOURCE_PATHS["core_canary_policy"]
        spec = importlib.util.spec_from_file_location(name, path)
        self.policy = importlib.util.module_from_spec(spec)
        previous = sys.modules.get(name)
        sys.modules[name] = self.policy
        self.addCleanup(lambda: sys.modules.__setitem__(name, previous)
                        if previous is not None else sys.modules.pop(name, None))
        spec.loader.exec_module(self.policy)
        self.policy.PUBLIC_KEY_SHA256 = hashlib.sha256(self.public).hexdigest()
        self.runtime_files = {
            relative: hashlib.sha256(relative.encode()).hexdigest()
            for relative in self.policy.RUNTIME_FILES}
        self.enrollment, self.enrollment_raw = self.make_permit("enrollment")
        self.execution, self.execution_raw = self.make_permit("execution")

    def make_permit(self, phase):
        module = self.policy
        task = {
            "task_id": "TASK-fixture-1", "task_revision": "c" * 64,
            "source_modified": "2026-12-07 02:00:00.000001",
            "agent_id": "pm-fixture", "erp_user": "ai-projects@abitcons.com",
            "adoption_id": "adoption-fixture", "work_packet_sha256": "d" * 64,
            "content_sha256": "e" * 64,
        }
        task["invocation_id"] = "agov-adoption-" + module.digest([
            module.APPROVED_PROJECT_ID, task["task_id"], task["task_revision"], task["adoption_id"]
        ])[:48]
        transition = {
            "actor": module.APPROVED_ACTOR,
            "project_revision": "2026-12-07 01:59:00.000001",
            "srs_sha256": "f" * 64,
        }
        if phase == "enrollment":
            transition["inert_task"] = {
                key: task[key] for key in ("task_id", "task_revision", "source_modified")}
        else:
            transition.update(command_id="actual-supported-idempotency-key", control_sequence=1)
        value = {
            "schema_version": 1, "policy_version": module.POLICY_VERSION,
            "purpose": module.ENROLLMENT_PURPOSE if phase == "enrollment" else module.EXECUTION_PURPOSE,
            "release_id": self.manifest["release_id"], "source_commit": self.commit,
            "manifest_sha256": self.digest, "runtime_files": self.runtime_files,
            "enforcement_sha256": module.digest(self.runtime_files),
            "owner_id": module.APPROVED_OWNER_ID, "project_id": module.APPROVED_PROJECT_ID,
            "target_id": module.APPROVED_TARGET_ID, "route_epoch": module.APPROVED_ROUTE_EPOCH,
            "issued_at": self.now - 10, "expires_at": self.now + 500,
            "event": None, "transition": transition,
            "task": None if phase == "enrollment" else task,
            "allowed_operations": [] if phase == "enrollment" else ["context.confirm", "context.read"],
            "max_original_invocations": 0 if phase == "enrollment" else 1,
            "allow_successors": False,
        }
        raw = module.canonical({
            "permit": value,
            "signature": base64.b64encode(self.key.sign(module.canonical(value))).decode(),
        })
        verified = module.verify_permit_bytes(
            raw, self.public, runtime_files=self.runtime_files, now=self.now,
            expected_release_id=self.manifest["release_id"],
            expected_source_commit=self.commit, expected_manifest_sha256=self.digest)
        return verified, raw

    def context(self, phase="enrollment"):
        permit, raw = ((self.enrollment, self.enrollment_raw)
                       if phase == "enrollment" else (self.execution, self.execution_raw))
        return {
            "manifest": self.manifest, "digest": self.digest, "commit": self.commit,
            "receipts_dir": self.root, "trust_dir": self.root, "phase": phase,
            "policy": self.policy, "runtime_files": self.runtime_files,
            "permit": permit, "permit_raw": raw,
            "enrollment": self.enrollment, "enrollment_raw": self.enrollment_raw,
            "approval_sha256": "1" * 64,
            "approval": {"approved_at_unix": self.now - 5, "expires_at_unix": self.now + 500},
            "previous_permit_sha256": None if phase == "enrollment" else self.enrollment.envelope_sha256,
            "activation_journal_sha256": None if phase == "enrollment" else "2" * 64,
            "execution_time": self.now,
        }

    def approval(self):
        policy = self.manifest["release_authorization"]["signoff_policy"]
        return {
            "schema": "abit.dot-only.release-receipt.v1", "kind": "release_approval",
            "status": "approved", "manifest_sha256": self.digest, "commit": self.commit,
            "release_id": self.manifest["release_id"],
            "attestation_type": "v2_canary_enrollment_approval",
            "purpose": "abit.owner-route.canary.enrollment-approval.v1",
            "approved_by": policy["operator_id"], "approved_at_unix": self.now - 5,
            "expires_at_unix": self.now + 500, "signoff_mode": policy["mode"],
            "delegation_source_sha256": policy["delegation_source_sha256"],
            "independent_human_review_claimed": False,
            "evidence_envelope_sha256": {kind: "7" * 64 for kind in self.phases.STATIC_ROLES},
            "permit_sha256": self.enrollment.envelope_sha256,
            "previous_approval_sha256": None, "activation_journal_sha256": None,
            "phase_journal_sha256": {}, "original_request_replayed": False,
        }

    def write_approval(self, value, *, signature=None):
        path = self.phases._path(self.root, self.manifest, "enrollment", "-approval.json")
        signature = signature or self.key.sign(release.canonical_json(value))
        path.write_bytes(release.canonical_json({
            "receipt": value, "signature": base64.b64encode(signature).decode()}))
        return path

    def verify_approval(self):
        with patch.object(release, "_trusted_key", return_value=self.public_path):
            return self.phases._approval(
                release, self.root, self.root, self.manifest, self.digest, self.commit,
                "enrollment", evidence={kind: "7" * 64 for kind in self.phases.STATIC_ROLES},
                permit_sha256=self.enrollment.envelope_sha256,
                previous_approval_sha256=None, activation_journal_sha256=None,
                phase_journals={}, at=self.now)

    def test_phase_approval_is_signed_purpose_bound_fresh_and_immutable(self):
        original = self.approval()
        path = self.write_approval(original)
        original_bytes = path.read_bytes()
        self.assertEqual(self.verify_approval()[0], original)
        for changes in (
                {"purpose": "abit.owner-route.canary.acceptance-approval.v1"},
                {"permit_sha256": "0" * 64}, {"previous_approval_sha256": "1" * 64},
                {"expires_at_unix": self.now}, {"approved_at_unix": self.now + 1},
                {"expires_at_unix": self.now + 4000},
                {"original_request_replayed": True},
                {"evidence_envelope_sha256": {}},
                {"independent_human_review_claimed": True},
                {"extra_authority": "unbounded"}):
            with self.subTest(changes=changes):
                self.write_approval({**original, **changes})
                with self.assertRaises((ValueError, release.ReleaseBlocked)):
                    self.verify_approval()
        # Modifying a previously signed claim does not preserve the signature.
        self.write_approval({**original, "permit_sha256": "0" * 64},
                            signature=self.key.sign(release.canonical_json(original)))
        with self.assertRaises(ValueError):
            self.verify_approval()
        path.write_bytes(original_bytes)
        self.assertEqual(self.verify_approval()[0], original)

    def test_controller_rejects_wrong_release_or_swapped_signed_permit(self):
        path = self.phases._path(self.root, self.manifest, "enrollment", "-permit.json")
        path.write_bytes(self.enrollment_raw)
        with patch.object(release, "_trusted_key", return_value=self.public_path):
            actual, raw, public = self.phases._permit(
                release, self.root, self.root, self.manifest, self.digest, self.commit,
                self.policy, self.runtime_files, "enrollment", self.now)
            self.assertEqual(actual.envelope_sha256, self.enrollment.envelope_sha256)
            with self.assertRaises(release.ReleaseBlocked):
                self.phases._permit(
                    release, self.root, self.root, self.manifest, "0" * 64, self.commit,
                    self.policy, self.runtime_files, "enrollment", self.now)
            path.write_bytes(self.execution_raw)
            with self.assertRaisesRegex(release.ReleaseBlocked, "purpose differs"):
                self.phases._permit(
                    release, self.root, self.root, self.manifest, self.digest, self.commit,
                    self.policy, self.runtime_files, "enrollment", self.now)

    def test_missing_actual_job_receipts_can_never_satisfy_final_acceptance(self):
        harness = ReleaseControllerTests()
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        trust, private, pins = harness.pinned_trust()
        receipts = harness.root / "receipts"
        receipts.mkdir()
        harness.signed_pre_release_receipts(self.manifest, self.digest, receipts, private)
        for name in ("dot_scope", "mcp_action", "release_approval"):
            (receipts / (name + ".json")).unlink()
        with patch.object(release, "APPROVED_TRUST_DIR", trust), \
             patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()), \
             patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, pins, clear=True), \
             patch.object(self.phases, "policy", return_value=(self.policy, self.runtime_files)):
            # Separate phase authority is still mandatory: static evidence alone cannot enroll.
            with self.assertRaises((OSError, release.ReleaseBlocked)):
                self.phases.evidence(
                    release, self.manifest, self.digest, receipts, trust, self.root,
                    self.commit, phase="enrollment")
            with self.assertRaises(release.ReleaseBlocked):
                self.phases.evidence(
                    release, self.manifest, self.digest, receipts, trust, self.root,
                    self.commit, phase="acceptance")
            strict, blockers = release._verify_required_receipts(
                self.manifest, self.digest, receipts, trust, self.commit)
            self.assertTrue(blockers)
            self.assertNotIn("dot_scope", strict)
            self.assertNotIn("mcp_action", strict)

    def test_unknown_install_is_preserved_and_never_repeated(self):
        context = self.context()
        core = self.manifest["owner_route_v2"]["core"]
        count = []
        def lose_ack(raw, **kwargs):
            count.append(raw)
            raise TimeoutError("original effect may have committed")
        actions = types.SimpleNamespace(
            read_owner_route=lambda: {
                "owner": core["owner_id"], "connection_hash": core["connection_hash"],
                "target_id": core["target_id"], "key_sha256": core["trust"]["signing_public_sha256"],
                "epoch": core["held_route_epoch"], "state": "held"},
            install_canary_policy=lose_ack)
        with self.assertRaisesRegex(release.ReleaseBlocked, "no retry"):
            self.phases.install_phase(release, context, actions)
        path = self.phases._path(self.root, self.manifest, "enrollment", ".journal.jsonl")
        saved = path.read_bytes()
        self.assertIn(b"held_for_operator_reconciliation", saved)
        with self.assertRaises((FileExistsError, release.ReleaseBlocked)):
            self.phases.install_phase(release, context, actions)
        self.assertEqual(len(count), 1)
        self.assertEqual(path.read_bytes(), saved)
        with self.assertRaisesRegex(release.ReleaseBlocked, "incomplete or uncertain"):
            self.phases._journal_entries(
                release, self.root, self.manifest, self.digest, self.commit, "enrollment")

    def test_successful_policy_install_keeps_original_intent_and_exact_journal(self):
        context = self.context()
        core = self.manifest["owner_route_v2"]["core"]
        state = self.phases._policy_state(release, context, self.enrollment)
        intent = self.phases._install_intent(release, context, self.enrollment, None)
        raw_intent = release.canonical_json(intent) + b"\n"
        def install(raw, **kwargs):
            self.assertEqual(raw, self.enrollment_raw)
            path = self.phases._path(self.root, self.manifest, "enrollment", ".install-intent.json")
            path.write_bytes(raw_intent)
            path.chmod(0o600)
            return {**state, "install_intent_sha256": release.sha256_bytes(raw_intent)}
        actions = types.SimpleNamespace(
            read_owner_route=lambda: {
                "owner": core["owner_id"], "connection_hash": core["connection_hash"],
                "target_id": core["target_id"], "key_sha256": core["trust"]["signing_public_sha256"],
                "epoch": core["held_route_epoch"], "state": "held"},
            install_canary_policy=install, read_canary_policy=lambda **kwargs: state)
        result = self.phases.install_phase(release, context, actions)
        self.assertTrue(result["acceptance_pending"])
        rows, digest = self.phases._journal_entries(
            release, self.root, self.manifest, self.digest, self.commit, "enrollment")
        self.phases._verify_phase_journal(
            release, context, rows, self.enrollment, context["approval"],
            context["approval_sha256"], None, None)
        wrong = copy.deepcopy(rows)
        wrong[3]["install_intent_sha256"] = "0" * 64
        with self.assertRaises(release.ReleaseBlocked):
            self.phases._verify_phase_journal(
                release, context, wrong, self.enrollment, context["approval"],
                context["approval_sha256"], None, None)

    def acceptance_fixture(self):
        context = self.context("acceptance")
        task = self.execution.data["task"]
        enrollment_event = {"event_id": "erp-" + "1" * 64, "sha256": "2" * 64}
        execution_event = {"event_id": "erp-" + "3" * 64, "sha256": "4" * 64}
        context["enrollment_readback"] = {
            "enrollment_event": enrollment_event, "enrollment_pin_readback_sha256": "5" * 64}
        shared = {
            "canary_permit_sha256": self.execution.envelope_sha256,
            "canary_enforcement_sha256": self.execution.enforcement_sha256,
            "task_id": task["task_id"], "task_revision": task["task_revision"],
            "work_packet_sha256": task["work_packet_sha256"],
            "invocation_id": task["invocation_id"], "job_id": "actual-fixture-job",
        }
        context["required"] = {
            "dot_scope": {**shared, "admitted_at_unix": self.now},
            "mcp_action": {**shared, "completed_at_unix": self.now, "operation": "context.read"},
        }
        context["erp_readback"] = {
            **shared, "completed_at_unix": self.now, "operation": "context.read",
            "outcome": "continue", "external_write_count": 0, "successor_count": 0,
            "original_invocation_count": 1, "enrollment_event": enrollment_event,
            "execution_event": execution_event, "execution_pin_readback_sha256": "6" * 64,
        }
        context["successor"] = {
            "status": "idle_verified", "idle_reason": "bounded_canary_no_successor",
            "canary_permit_sha256": self.execution.envelope_sha256,
            "invocation_id": task["invocation_id"]}
        def event(raw, **kwargs):
            enrollment = raw == self.enrollment_raw
            permit = self.enrollment if enrollment else self.execution
            return {
                "phase": permit.phase, "permit_sha256": permit.envelope_sha256,
                **(enrollment_event if enrollment else execution_event),
                "readback_sha256": ("5" if enrollment else "6") * 64,
                "srs_sha256": self.enrollment.data["transition"]["srs_sha256"],
                "task_id": task["task_id"],
            }
        actions = types.SimpleNamespace(
            read_canary_event=event,
            read_canary_policy=lambda **kwargs: self.phases._policy_state(
                release, context, self.execution))
        return context, actions

    def test_acceptance_requires_real_events_scope_and_one_read_only_original(self):
        context, actions = self.acceptance_fixture()
        # SRS and full packet digests are deliberately different.
        self.assertNotEqual(self.execution.data["task"]["content_sha256"],
                            self.enrollment.data["transition"]["srs_sha256"])
        self.phases.verify_actual_acceptance(release, context, actions)
        for area, key, wrong in (
                ("erp_readback", "execution_event", None),
                ("erp_readback", "operation", "pm_review.write"),
                ("erp_readback", "external_write_count", 1),
                ("erp_readback", "external_write_count", False),
                ("erp_readback", "original_invocation_count", 2),
                ("erp_readback", "successor_count", 1),
                ("erp_readback", "completed_at_unix", self.now + 1000),
                ("erp_readback", "outcome", "ready_for_review"),
                ("successor", "status", "dispatched")):
            changed = {**context, area: copy.deepcopy(context[area])}
            changed[area][key] = wrong
            with self.subTest(area=area, key=key), self.assertRaises(release.ReleaseBlocked):
                self.phases.verify_actual_acceptance(release, changed, actions)
        wrong = {**context, "required": copy.deepcopy(context["required"])}
        wrong["required"]["mcp_action"]["invocation_id"] = "another-original"
        with self.assertRaises(release.ReleaseBlocked):
            self.phases.verify_actual_acceptance(release, wrong, actions)
        actions.read_canary_event = lambda *args, **kwargs: {}
        with self.assertRaisesRegex(release.ReleaseBlocked, "live original"):
            self.phases.verify_actual_acceptance(release, context, actions)

    def test_store_durable_create_is_exclusive_and_never_overwrites(self):
        path = self.root / "immutable-intent.json"
        self.transport.FixedV2CanaryPermitStore._write_new(path, b'{"original":true}\n', 0o444)
        with self.assertRaises(FileExistsError):
            self.transport.FixedV2CanaryPermitStore._write_new(path, b"replaced", 0o444)
        self.assertEqual(path.read_bytes(), b'{"original":true}\n')
        self.assertEqual(path.stat().st_mode & 0o777, 0o444)

    def test_store_rejects_enforcement_drift_before_any_effect(self):
        store = object.__new__(self.transport.FixedV2CanaryPermitStore)
        store._attempted = False
        store._parent = lambda: types.SimpleNamespace(st_dev=1, st_ino=2)
        store._runtime = lambda: (_ for _ in ()).throw(
            self.transport.OperatorRouteDenied("installed canary enforcement source differs"))
        with patch.object(self.transport.os, "geteuid", return_value=0), \
             patch.object(store, "_write_new") as no_write:
            with self.assertRaisesRegex(self.transport.OperatorRouteDenied, "source differs"):
                store.install(self.enrollment_raw, expected_previous_sha256=None)
            no_write.assert_not_called()

    def test_store_reopen_after_unknown_write_keeps_original_intent(self):
        files, writes = {}, []
        directory = self.root
        original_lstat = Path.lstat
        def lstat(path, *args, **kwargs):
            if path == directory:
                return types.SimpleNamespace(st_mode=0o40700, st_uid=0)
            return original_lstat(path, *args, **kwargs)
        def new_store():
            store = object.__new__(self.transport.FixedV2CanaryPermitStore)
            store._attempted = False
            store._parent = lambda: types.SimpleNamespace(st_dev=1, st_ino=2)
            store._runtime = lambda: None
            store._verify = lambda raw, **kwargs: self.enrollment
            store.release_id = self.manifest["release_id"]
            store.manifest_sha256, store.commit = self.digest, self.commit
            store.intent_dir, store.identity_raw = directory, b"fixture-identity"
            store.public_key_bytes = self.public
            def read(path):
                if path not in files:
                    raise FileNotFoundError(path)
                return files[path]
            store._bytes = read
            def write(path, raw, mode):
                if path in files:
                    raise FileExistsError(path)
                files[path] = raw
                writes.append(path)
                if path == store.PUBLIC_KEY:
                    raise TimeoutError("write completed, acknowledgement unknown")
            store._write_new = write
            return store
        with patch.object(self.transport.os, "geteuid", return_value=0), \
             patch.object(Path, "lstat", lstat):
            first = new_store()
            with self.assertRaises(TimeoutError):
                first.install(self.enrollment_raw, expected_previous_sha256=None)
            snapshot = dict(files)
            reopened = new_store()
            with self.assertRaises(FileExistsError):
                reopened.install(self.enrollment_raw, expected_previous_sha256=None)
        self.assertEqual(files, snapshot)
        self.assertEqual(writes.count(first.PUBLIC_KEY), 1)
        self.assertTrue(any(str(path).endswith(".install-intent.json") for path in files))



class SignedV2PreparationTests(unittest.TestCase):
    """Isolated signatures and fake effects; no production path is opened."""

    def setUp(self):
        self.harness = ReleaseControllerTests()
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)
        self.root = self.harness.root
        self.manifest = v2_manifest()
        self.commit = self.manifest["worktree"]["head"]
        self.now = int(time.time())
        for name, filename in (("prep", "v2_preparation.py"), ("transport", "v2_operator_transport.py")):
            spec = importlib.util.spec_from_file_location("preparation_" + name, SOURCE.with_name(filename))
            module = importlib.util.module_from_spec(spec)
            raw = v2_source_bytes("operator_transport") if name == "transport" else SOURCE.with_name(filename).read_bytes()
            exec(compile(raw, str(SOURCE.with_name(filename)), "exec"), module.__dict__)
            setattr(self, name, module)
        # Full transport plan/adapter semantics have their own production-free suite.
        # Core orchestration tests isolate this boundary without opening live paths.
        transport_module = types.SimpleNamespace(validate_plan=lambda manifest, value: value)
        loader_patch = patch.object(self.prep, "_load_relay_edge", return_value=transport_module)
        loader_patch.start()
        self.addCleanup(loader_patch.stop)
        core = self.manifest["owner_route_v2"]["core"]
        files = {}
        for label, (path, uid) in self.transport.CORE_INSTALLED_FILES.items():
            files[label] = {
                "sha256": (None if label == "core_canary_policy" else
                    hashlib.sha256(("preimage:" + label).encode()).hexdigest()
                    if label in self.prep.DEPLOY_LABELS else
                    self.manifest["owner_route_v2"]["source_sha256"][label]),
                "uid": uid, "gid": 0 if uid == 0 else self.prep.SERVICE_GID,
                "mode": 0o644 if uid == 0 else 0o640,
                "size": 0 if label == "core_canary_policy" else 100,
            }
        self.plan = {
            "schema": self.prep.SCHEMA, "files": files,
            "services_before": {name: "active" if name == core["service"] else "inactive"
                                for name in self.transport.FixedV2NewServiceStopper.STOP_ORDER},
            "ledger_before": {
                "path": self.transport.CORE_PRIVATE_DATA_DIR + "/agentic-governance.sqlite",
                "dev": 177, "ino": 3000, "schema_sha256": "7" * 64,
                "row_counts": {name: 0 for name in self.prep.TABLES}},
            "private_db_before": {
                "path": core["private_webui_db_path"], "old_primary_path": core["old_primary_webui_db_path"],
                "owner_uid": core["owner_uid"], "mode": 0o600,
                "private_dev": 177, "private_ino": 2000, "old_primary_dev": 177, "old_primary_ino": 1000,
                "owner_user_verified": True, "distinct_inode_verified": True,
                "backup_sha256": core["private_webui_db_backup_sha256"]},
            "observed_at_unix": self.now,
            "live_difference_review_sha256": "8" * 64,
            "relay_edge": {"observed_at_unix": self.now, "live_difference_review_sha256": "8" * 64},
        }
        self.manifest["v2_preparation"] = self.plan
        self.digest = release.sha256_bytes(release.canonical_json(self.manifest))
        self.plan_sha = release.sha256_bytes(release.canonical_json(self.plan))
        self.trust, self.private, self.pins = self.harness.pinned_trust()
        self.receipts = self.root / "receipts"
        self.receipts.mkdir()
        self.harness.signed_pre_release_receipts(
            self.manifest, self.digest, self.receipts, self.private)
        self.envelopes = {}
        for role in self.prep.STATIC_ROLES:
            value = json.loads((self.receipts / (role + ".json")).read_bytes())["receipt"]
            if role == "operator_recovery":
                value.update(attestation_type="v2_preparation_snapshot",
                             preparation_plan_sha256=self.plan_sha, preparation_readback=self.plan)
            if role in ("independent_review", "qa"):
                value.update(preparation_plan_sha256=self.plan_sha,
                             live_difference_review_sha256=self.plan["live_difference_review_sha256"],
                             live_only_changes_preserved=True)
            path = self.receipts / (self.prep.prefix(self.manifest) + role + ".json")
            self.envelopes[role] = self.sign(role, value, path)
        policy = self.manifest["release_authorization"]["signoff_policy"]
        self.approval = {
            "schema": "abit.dot-only.release-receipt.v1", "kind": "release_approval",
            "status": "approved", "release_id": self.manifest["release_id"],
            "manifest_sha256": self.digest, "commit": self.commit,
            "attestation_type": "v2_runtime_preparation", "purpose": self.prep.PURPOSE,
            "approved_by": policy["operator_id"], "approved_at_unix": self.now - 10,
            "expires_at_unix": self.now + 500, "signoff_mode": policy["mode"],
            "delegation_source_sha256": policy["delegation_source_sha256"],
            "independent_human_review_claimed": False,
            "evidence_envelope_sha256": self.envelopes, "preparation_plan_sha256": self.plan_sha,
            "enable_permitted": False, "native_mutations_permitted": False,
            "original_request_replayed": False,
        }
        self.approval_path = self.receipts / (self.manifest["release_id"] + ".v2-preparation-approval.json")
        self.sign("release_approval", self.approval, self.approval_path)

    def sign(self, role, value, path):
        raw = release.canonical_json({
            "receipt": value,
            "signature": base64.b64encode(self.private[role].sign(release.canonical_json(value))).decode(),
        })
        path.write_bytes(raw)
        return release.sha256_bytes(raw)

    def trust_context(self):
        import contextlib
        context = contextlib.ExitStack()
        context.enter_context(patch.object(release, "APPROVED_TRUST_DIR", self.trust))
        context.enter_context(patch.object(release, "APPROVED_TRUST_OWNER_UID", os.getuid()))
        context.enter_context(patch.dict(release.APPROVED_RECEIPT_KEY_SHA256, self.pins, clear=True))
        return context

    def authority(self):
        with self.trust_context():
            return self.prep.authority(
                release, self.manifest, self.digest, self.receipts, self.trust,
                self.root, self.commit, self.transport)

    def test_separate_preparation_authority_keeps_prior_backup_and_final_receipts(self):
        original = {path.name: path.read_bytes() for path in self.receipts.glob("*.json")}
        verified = self.authority()
        self.assertEqual(set(verified["required"]), set(self.prep.STATIC_ROLES))
        self.assertEqual(verified["plan_sha256"], self.plan_sha)
        self.assertFalse(verified["approval"]["enable_permitted"])
        self.assertNotIn("dot_scope", verified["required"])
        self.assertEqual({path.name: path.read_bytes() for path in self.receipts.glob("*.json")}, original)
        self.assertFalse(list(self.receipts.glob("*.sqlite")))
        self.assertEqual(set(self.prep.DEPLOY_LABELS) - {"core_worker_launcher"},
                         set(self.transport.CORE_INSTALLED_FILES) - {
                             "core_recovery", "core_dot_execution", "core_launcher",
                             "core_worker_launcher", "core_operator", "core_unit", "core_worker_unit"})

    def test_service_uid_and_gid_are_distinct_and_replacement_preserves_both(self):
        value = copy.deepcopy(self.manifest)
        plan = value["v2_preparation"]
        value["owner_route_v2"]["core"]["owner_uid"] = 999
        plan["private_db_before"]["owner_uid"] = 999
        installed = {}
        for label, (name, uid) in self.transport.CORE_INSTALLED_FILES.items():
            service_uid = 0 if uid == 0 else 999
            installed[label] = (name, service_uid)
            plan["files"][label]["uid"] = service_uid
            plan["files"][label]["gid"] = 0 if uid == 0 else 988
        transport = types.SimpleNamespace(
            CORE_INSTALLED_FILES=installed, CORE_OWNER_UID=999,
            CORE_PRIVATE_DATA_DIR=self.transport.CORE_PRIVATE_DATA_DIR,
            FixedV2NewServiceStopper=self.transport.FixedV2NewServiceStopper)
        self.prep.validate_plan(release, value, transport)
        self.assertEqual((plan["files"]["core_events"]["uid"], plan["files"]["core_events"]["gid"]),
                         (999, 988))
        self.assertEqual((plan["files"]["core_unit"]["uid"], plan["files"]["core_unit"]["gid"]), (0, 0))
        bad = copy.deepcopy(value)
        bad["v2_preparation"]["files"]["core_events"]["gid"] = 999
        with self.assertRaisesRegex(release.ReleaseBlocked, "custody"):
            self.prep.validate_plan(release, bad, transport)

        # Exercise the actual installer with synthetic paths and mocked syscalls;
        # the test never changes ownership or opens an installed runtime file.
        label, raw = "core_events", b"reviewed isolated source\n"
        before = dict(plan["files"][label])
        after = {**before, "sha256": release.sha256_bytes(raw), "size": len(raw)}
        runtime = object.__new__(self.prep.FixedPreparation)
        runtime.rc, runtime.manifest, runtime.plan = release, value, plan
        runtime.transport = types.SimpleNamespace(
            CORE_INSTALLED_FILES={label: (str(self.root / "fixture-runtime.py"), 999)})
        runtime.sources = {label: raw}
        runtime.effect_prestate = lambda **kwargs: None
        runtime.fresh = lambda: None
        states = iter(({label: before}, {label: before}, {label: after}))
        runtime.file_preimages = lambda: next(states)
        with patch.object(self.prep.os, "open", return_value=991), \
             patch.object(self.prep.os, "write", return_value=len(raw)), \
             patch.object(self.prep.os, "fchown") as chown, \
             patch.object(self.prep.os, "fchmod") as chmod, \
             patch.object(self.prep.os, "fsync"), patch.object(self.prep.os, "close"), \
             patch.object(self.prep.os, "replace") as replace_file, \
             patch.object(release, "_fsync_directory"):
            self.assertTrue(runtime.install_file(label))
            chown.assert_called_once_with(991, 999, 988)
            chmod.assert_called_once_with(991, 0o640)
            replace_file.assert_called_once()

    def test_database_custody_distinguishes_primary_from_private_without_changes(self):
        runtime = object.__new__(self.prep.FixedPreparation)
        runtime.rc = release
        runtime.manifest = copy.deepcopy(self.manifest)
        primary = self.root / "fixture-primary.db"
        runtime.manifest["owner_route_v2"]["core"]["old_primary_webui_db_path"] = str(primary)
        private = self.root / "fixture-private"
        runtime.transport = types.SimpleNamespace(
            CORE_OWNER_UID=999, CORE_PRIVATE_DATA_DIR=str(private))
        for path, mode in (
                (primary, 0o664),
                (private / "webui.db", 0o600),
                (private / "agentic-governance.sqlite", 0o600)):
            with self.subTest(path=path, mode=mode):
                info = types.SimpleNamespace(
                    st_mode=self.prep.stat.S_IFREG | mode, st_uid=999, st_gid=988,
                    st_nlink=1, st_size=4096)
                with patch.object(Path, "resolve", autospec=True,
                                  side_effect=lambda value, **kwargs: value), \
                     patch.object(Path, "lstat", return_value=info), \
                     patch.object(self.prep.os, "chmod") as chmod, \
                     patch.object(self.prep.os, "chown") as chown:
                    self.assertIs(runtime._database(path), info)
                    chmod.assert_not_called()
                    chown.assert_not_called()

    def test_database_custody_rejects_changed_modes_groups_and_unsafe_paths(self):
        runtime = object.__new__(self.prep.FixedPreparation)
        runtime.rc = release
        runtime.manifest = copy.deepcopy(self.manifest)
        primary = self.root / "fixture-primary.db"
        runtime.manifest["owner_route_v2"]["core"]["old_primary_webui_db_path"] = str(primary)
        private = self.root / "fixture-private"
        runtime.transport = types.SimpleNamespace(
            CORE_OWNER_UID=999, CORE_PRIVATE_DATA_DIR=str(private))
        for path, mode, wrong_modes in (
                (primary, 0o664, (0o600, 0o660, 0o666)),
                (private / "webui.db", 0o600, (0o640, 0o664, 0o666)),
                (private / "agentic-governance.sqlite", 0o600, (0o640, 0o664, 0o666))):
            baseline = dict(st_mode=self.prep.stat.S_IFREG | mode, st_uid=999,
                            st_gid=988, st_nlink=1, st_size=4096)
            changes = (
                *({"st_mode": self.prep.stat.S_IFREG | wrong} for wrong in wrong_modes),
                {"st_gid": 999}, {"st_gid": 0}, {"st_uid": 0}, {"st_nlink": 2},
                {"st_mode": self.prep.stat.S_IFLNK | mode},
                {"st_size": 0}, {"st_size": self.prep.MAX_DB + 1})
            for changed in changes:
                with self.subTest(path=path, changed=changed):
                    info = types.SimpleNamespace(**{**baseline, **changed})
                    with patch.object(Path, "resolve", autospec=True,
                                      side_effect=lambda value, **kwargs: value), \
                         patch.object(Path, "lstat", return_value=info):
                        with self.assertRaisesRegex(release.ReleaseBlocked, "custody/size"):
                            runtime._database(path)
        for path, resolved in (
                (self.root / "outside-preservation.db", self.root / "outside-preservation.db"),
                (primary, self.root / "unexpected-symlink-target.db")):
            with self.subTest(path=path, resolved=resolved):
                with patch.object(Path, "resolve", return_value=resolved), \
                     patch.object(Path, "lstat") as lstat:
                    with self.assertRaisesRegex(release.ReleaseBlocked, "fixed preservation"):
                        runtime._database(path)
                    lstat.assert_not_called()

    def test_preparation_rejects_wrong_purpose_scope_evidence_lease_or_signature(self):
        original = copy.deepcopy(self.approval)
        for changes in (
                {"purpose": "abit.owner-route.canary.enrollment-approval.v1"},
                {"enable_permitted": True}, {"native_mutations_permitted": True},
                {"original_request_replayed": True}, {"evidence_envelope_sha256": {}},
                {"preparation_plan_sha256": "0" * 64}, {"expires_at_unix": self.now - 1},
                {"approved_at_unix": self.now + 60}, {"expires_at_unix": self.now + 4000},
                {"independent_human_review_claimed": True}, {"unknown_permission": True}):
            with self.subTest(changes=changes):
                self.sign("release_approval", {**original, **changes}, self.approval_path)
                with self.assertRaises((ValueError, release.ReleaseBlocked)):
                    self.authority()
        self.sign("release_approval", original, self.approval_path)
        envelope = json.loads(self.approval_path.read_bytes())
        envelope["receipt"]["enable_permitted"] = True
        self.approval_path.write_bytes(release.canonical_json(envelope))
        with self.assertRaises(ValueError):
            self.authority()

    def test_preparation_requires_real_prefixed_role_envelopes_and_existing_backup(self):
        path = self.receipts / (self.prep.prefix(self.manifest) + "backup.json")
        raw = path.read_bytes()
        path.unlink()
        with self.assertRaises(release.ReleaseBlocked):
            self.authority()
        path.write_bytes(raw)
        envelope = json.loads(raw)
        artifact = Path(envelope["receipt"]["artifacts"]["webui_db"]["path"])
        artifact.write_bytes(b"changed after the existing backup was signed")
        with self.assertRaisesRegex(release.ReleaseBlocked, "backup artifact"):
            self.authority()
        with self.assertRaisesRegex(release.ReleaseBlocked, "prefix"):
            release._verify_receipt_set(
                self.manifest, self.digest, self.receipts, self.trust, self.commit,
                kinds=self.prep.STATIC_ROLES, filename_prefix="../")

    def test_plan_rejects_unreviewed_files_units_existing_work_or_shared_database(self):
        def change_file(field, value):
            return lambda plan: plan["files"]["core_events"].__setitem__(field, value)
        changes = (
            change_file("uid", 0), change_file("gid", 0), change_file("mode", 0o666),
            change_file("sha256", None), change_file("size", True),
            lambda plan: plan["files"]["core_operator"].__setitem__("sha256", "0" * 64),
            lambda plan: plan["files"].__setitem__("main_runtime", plan["files"]["core_events"]),
            lambda plan: plan["services_before"].__setitem__(release.CORE_SERVICE, "active"),
            lambda plan: plan["services_before"].__setitem__(
                self.manifest["owner_route_v2"]["core"]["service"], "failed"),
            lambda plan: plan["ledger_before"]["row_counts"].__setitem__("governance_invocation", 1),
            lambda plan: plan["ledger_before"]["row_counts"].__setitem__("governance_event", False),
            lambda plan: plan["ledger_before"].__setitem__("schema_sha256", "bad"),
            lambda plan: plan["private_db_before"].__setitem__("private_ino", 1000),
            lambda plan: plan["private_db_before"].__setitem__("owner_user_verified", False),
            lambda plan: plan.pop("relay_edge"),
            lambda plan: plan["relay_edge"].__setitem__("observed_at_unix", 1),
        )
        for modify in changes:
            changed = copy.deepcopy(self.manifest)
            modify(changed["v2_preparation"])
            with self.subTest(change=repr(modify)), self.assertRaises(release.ReleaseBlocked):
                self.prep.validate_plan(release, changed, self.transport)

    def guarded_runtime(self):
        runtime = object.__new__(self.prep.FixedPreparation)
        runtime.rc, runtime.manifest, runtime.plan = release, self.manifest, self.plan
        runtime.expected_services = dict(self.plan["services_before"])
        runtime.transport = self.transport
        runtime.fresh = lambda: None
        runtime.primary = lambda: None
        runtime.policy_absent = lambda: None
        runtime.no_original_cas_intent = lambda: None
        runtime.unit_sources = lambda: None
        runtime.ledger = lambda: copy.deepcopy(self.plan["ledger_before"])
        runtime.route = types.SimpleNamespace(
            read_owner_route_optional=lambda: None,
            read_private_webui_db=lambda: copy.deepcopy(self.plan["private_db_before"]),
            read_new_v2_services=lambda: dict(self.plan["services_before"]))
        return runtime

    def test_changed_route_ledger_policy_or_private_database_denies_before_service_command(self):
        for scenario in ("route", "ledger", "policy", "database"):
            runtime = self.guarded_runtime()
            if scenario == "route":
                runtime.route.read_owner_route_optional = lambda: {"state": "enabled"}
            elif scenario == "ledger":
                wrong = copy.deepcopy(self.plan["ledger_before"])
                wrong["row_counts"]["governance_invocation"] = 1
                runtime.ledger = lambda: wrong
            elif scenario == "database":
                runtime.route.read_private_webui_db = lambda: {
                    **self.plan["private_db_before"], "private_ino": 9999}
            else:
                runtime.policy_absent = lambda: (_ for _ in ()).throw(
                    release.ReleaseBlocked("policy appeared"))
            with self.subTest(scenario=scenario), patch.object(self.prep.subprocess, "run") as command:
                with self.assertRaises(release.ReleaseBlocked):
                    runtime.service("stop", self.manifest["owner_route_v2"]["core"]["service"])
                command.assert_not_called()

    def test_file_replacement_is_denied_while_any_private_writer_remains_active(self):
        runtime = self.guarded_runtime()
        with patch.object(self.prep.os, "open") as opened:
            with self.assertRaisesRegex(release.ReleaseBlocked, "writers"):
                runtime.install_file("core_events")
            opened.assert_not_called()

    def test_any_prior_original_prepare_fence_blocks_new_preparation(self):
        runtime = self.guarded_runtime()
        del runtime.no_original_cas_intent
        runtime.directory = self.receipts
        runtime.transport = types.SimpleNamespace(CORE_PRIVATE_DATA_DIR=str(self.root))
        for path in (
                self.receipts / (self.manifest["release_id"] + ".v2-prepare.intent.json"),
                self.root / ("operator-orch21-v2-prepare-" + "f" * 64 + ".intent")):
            path.write_bytes(b"original uncertain evidence")
            saved = path.read_bytes()
            with self.assertRaisesRegex(release.ReleaseBlocked, "without replay"):
                runtime.unused_intents()
            self.assertEqual(path.read_bytes(), saved)
            path.unlink()  # Isolated fixture only, so the second independent scenario can run.

    def fake_runtime(self, fail=None):
        events, states, held = [], dict(self.plan["services_before"]), {"value": None}
        runtime = types.SimpleNamespace(
            transport=self.transport, acquire=lambda: events.append(("acquire",)),
            close=lambda: events.append(("close",)), before=lambda: events.append(("before",)),
            fresh=lambda: None, effect_prestate=lambda **kwargs: events.append(("guard", kwargs)),
            primary=lambda: None, policy_absent=lambda: None)
        runtime.events = events
        runtime.route = types.SimpleNamespace(
            read_new_v2_services=lambda: dict(states),
            read_owner_route=lambda: held["value"],
            read_owner_route_optional=lambda: held["value"])
        def backup(path, name):
            events.append(("backup", name))
            if fail == "main-backup" and name == "main-webui":
                raise TimeoutError("backup was not verified")
            return {"name": name + ".sqlite", "sha256": "1" * 64}
        runtime.backup_database = backup
        runtime.backup_files = lambda: events.append(("file-backups",)) or {}
        def transport_backup():
            events.append(("transport-backup",))
            if fail == "transport-backup":
                raise TimeoutError("transport preimages were not verified")
            return {"preimage_index_sha256": "9" * 64}
        def transport_install(journal):
            events.append(("transport-install",))
            if fail == "transport-install":
                raise TimeoutError("original transport effect acknowledgement lost")
            return {"installed": True, "protected_processes_preserved": True,
                    "backend_memory_preserved": True, "original_request_replayed": False,
                    "activation_performed": False}
        runtime.relay_edge = types.SimpleNamespace(backup=transport_backup, execute=transport_install)
        def service(action, name):
            events.append((action, name))
            states[name] = "inactive" if action == "stop" else "active"
            if fail == action:
                raise TimeoutError("effect may have committed; acknowledgement was lost")
        runtime.service = service
        runtime.install_file = lambda label: events.append(("install", label)) or True
        def cas(command):
            events.append(("cas", command))
            if fail == "cas":
                raise TimeoutError("CAS acknowledgement was lost")
            route = command["route"]
            held["value"] = {key: route[key] for key in (
                "owner", "connection_hash", "target_id", "key_sha256", "state")}
            held["value"]["epoch"] = route["expected_epoch"] + 1
            value = {
                "schema": "abit.dot-only.release-receipt.v1", "kind": "operator_recovery",
                "status": "accepted", "release_id": self.manifest["release_id"],
                "manifest_sha256": self.digest, "commit": self.commit,
                "attestation_type": "v2_owner_route_prepare_ack",
                "command_sha256": release.sha256_bytes(release.canonical_json(command)),
                "command_id": route["command_id"], "resulting_route": held["value"],
                "original_request_replayed": False,
            }
            self.sign("operator_recovery", value,
                      self.receipts / (self.manifest["release_id"] + ".v2-prepare.json"))
            return True
        runtime.cas = types.SimpleNamespace(prepare_owner_route=cas)
        runtime.prepared = lambda: {"services": dict(states), "owner_route": held["value"]}
        runtime._write = lambda path, raw: self.transport.FixedV2CanaryPermitStore._write_new(path, raw, 0o600)
        return runtime

    def execute(self, runtime, verified):
        with self.trust_context():
            return self.prep.execute(
                release, runtime, verified, self.manifest, self.digest, self.commit,
                self.receipts, self.trust)

    def test_fresh_backups_precede_stops_and_only_held_private_runtime_is_prepared(self):
        verified, runtime = self.authority(), self.fake_runtime()
        result = self.execute(runtime, verified)
        events = runtime.events
        self.assertLess(events.index(("backup", "main-webui")),
                        next(index for index, event in enumerate(events) if event[0] == "stop"))
        self.assertLess(events.index(("backup", "private-ledger")),
                        next(index for index, event in enumerate(events) if event[0] == "install"))
        self.assertLess(next(index for index, event in enumerate(events) if event[0] == "cas"),
                        next(index for index, event in enumerate(events) if event[0] == "start"))
        self.assertLess(events.index(("transport-backup",)),
                        next(index for index, event in enumerate(events) if event[0] == "stop"))
        self.assertLess(max(index for index, event in enumerate(events) if event[0] == "start"),
                        events.index(("transport-install",)))
        self.assertTrue(result["relay_edge_preparation"]["installed"])
        self.assertEqual({event[1] for event in events if event[0] == "install"}, self.prep.DEPLOY_LABELS)
        self.assertEqual([event[1] for event in events if event[0] == "start"],
                         list(reversed(self.transport.FixedV2NewServiceStopper.STOP_ORDER)))
        self.assertNotIn(("stop", release.CORE_SERVICE), events)
        self.assertTrue(result["prepared"])
        self.assertEqual((result["route_state"], result["route_epoch"]), ("held", 1))
        self.assertFalse(result["activation_performed"])
        self.assertFalse(result["production_accepted"])
        self.assertFalse(result["original_request_replayed"])
        self.assertEqual(json.loads((self.receipts / (
            self.manifest["release_id"] + ".v2-preparation.result.json")).read_bytes()), result)

    def test_failed_fresh_main_backup_prevents_all_service_file_and_cas_effects(self):
        runtime = self.fake_runtime("main-backup")
        with self.assertRaisesRegex(release.ReleaseBlocked, "no automatic retry"):
            self.execute(runtime, self.authority())
        self.assertFalse(any(event[0] in ("stop", "start", "install", "cas") for event in runtime.events))

    def test_transport_backup_failure_prevents_stops_and_original_cas(self):
        runtime = self.fake_runtime("transport-backup")
        with self.assertRaisesRegex(release.ReleaseBlocked, "no automatic retry"):
            self.execute(runtime, self.authority())
        self.assertFalse(any(event[0] in ("stop", "start", "install", "cas", "transport-install")
                             for event in runtime.events))

    def test_unknown_transport_install_preserves_original_journal_and_no_result(self):
        runtime = self.fake_runtime("transport-install")
        with self.assertRaisesRegex(release.ReleaseBlocked, "no automatic retry"):
            self.execute(runtime, self.authority())
        self.assertEqual(runtime.events.count(("transport-install",)), 1)
        journal = self.receipts / (self.manifest["release_id"] + ".v2-preparation.journal.jsonl")
        self.assertIn(b"held_for_operator_reconciliation", journal.read_bytes())
        self.assertFalse((self.receipts / (
            self.manifest["release_id"] + ".v2-preparation.result.json")).exists())

    def assert_unknown_effect_preserved(self, failure):
        verified, runtime = self.authority(), self.fake_runtime(failure)
        with self.assertRaisesRegex(release.ReleaseBlocked, "no automatic retry"):
            self.execute(runtime, verified)
        journal = self.receipts / (self.manifest["release_id"] + ".v2-preparation.journal.jsonl")
        original = journal.read_bytes()
        self.assertIn(b"held_for_operator_reconciliation", original)
        effect_count = len([event for event in runtime.events if event[0] in ("stop", "start", "install", "cas")])
        with self.assertRaises(release.ReleaseBlocked):
            self.execute(runtime, verified)
        self.assertEqual(journal.read_bytes(), original)
        self.assertEqual(len([event for event in runtime.events if event[0] in ("stop", "start", "install", "cas")]),
                         effect_count)
        self.assertFalse((self.receipts / (
            self.manifest["release_id"] + ".v2-preparation.result.json")).exists())

    def test_unknown_stop_cannot_repeat_any_original_effect(self):
        self.assert_unknown_effect_preserved("stop")

    def test_unknown_cas_cannot_repeat_any_original_effect(self):
        self.assert_unknown_effect_preserved("cas")

    def test_unknown_start_cannot_repeat_any_original_effect(self):
        self.assert_unknown_effect_preserved("start")

    def test_prepare_cli_precedes_final_activation_adapter_binding(self):
        arguments = [
            str(SOURCE), "--manifest", "/fixture/manifest.json",
            "--manifest-sha256", self.digest, "--receipts-dir", "/fixture/receipts",
            "--trust-dir", "/fixture/trust", "--source-root", "/fixture/repo/backend/open_webui",
            "--guest-operator-manifest-copy", "/fixture/guest.json",
            "--guest-journal-backup", "/fixture/guest-journal.json", "--canary-prepare"]
        with patch.object(sys, "argv", arguments), patch("sys.stdout", new=io.StringIO()), \
             patch.object(release, "prepare_v2_runtime", return_value={"prepared": True}) as prepare, \
             patch.object(release, "bind_v2_release_actions") as activation:
            self.assertEqual(release.main(), 0)
            prepare.assert_called_once()
            activation.assert_not_called()
        with patch.object(sys, "argv", arguments[:-5] + ["--canary-prepare"]), \
             patch.object(release, "prepare_v2_runtime") as prepare:
            with self.assertRaises(SystemExit):
                release.main()
            prepare.assert_not_called()

if __name__ == "__main__":
    unittest.main()
