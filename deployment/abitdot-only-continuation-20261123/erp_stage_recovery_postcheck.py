"""Read-only HTTP, service and Core continuity proof after ERP recovery.

The guest probe is the exact prior reviewed implementation with only the
backend/frontend identities supplied by the fresh recovery readback. This
module neither starts work nor promotes the held original stage journal.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import urllib.request

C = Path("/srv/abit-dev-linux/abit-ai/deployment/agentic-orchestration-recovery-20261123/PROMPT_22_PRESERVATION_20261128T165901Z")
BASE = C / "ORCH21_ERP_STAGE_PREDEPLOY_READONLY_R2_20261205.py"
BASE_SHA = "1b19e1b73ef475c0589b6d87f76914ce7cac3be481d84cf44ccbe869cad00a9a"
BASE_EVIDENCE = C / "ORCH21_ERP_STAGE_PREDEPLOY_READONLY_20261205.json"
BASE_EVIDENCE_SHA = "64e6d2cb27fe043efabc5afa578f21d407648be84084387021de99573ff3428b"
NATIVE_SHA = "6287f3c1a629178fe7ede090f8b327e1e71b3811b1f1f5f10247b07a895bd313"
BASELINE_SOURCE_COMMIT = "3f600888cc283b423ac0865842a2012b7aa2ebe6"
BASELINE_OPERATOR_SHA = "c5fbbe40adb039786714a415d5acb7fa28e0bdfa166bdbafd6698db23b676ce4"
HEX = re.compile(r"[0-9a-f]{64}\Z")
UNITS = (
    "abit-erp-agentic-channel.service", "erp-abit-queue-default.service",
    "erp-abit-queue-short-long.service", "erp-abit-queue-webhook-a.service",
    "erp-abit-queue-webhook-b.service", "abit-erp-agentic-channel-v2.service",
)
EXPECTED_IMAGES = {
    "backend": "sha256:d8c8c4f0a0be68ceb3b538dbc97c53382f833a6020d8c71b5fe8e333aaa3f7d5",
    "frontend": "sha256:e0de82f60dd4b7a8a83797d01bbbe1f9936b2df0d087cb7ab8f37f800a3b96bb",
}


class PostcheckDenied(RuntimeError):
    pass


def need(value, code):
    if not value:
        raise PostcheckDenied(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def parsed(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(
                          PostcheckDenied("nonfinite JSON")))


def pinned(path, expected):
    need(path.resolve(strict=True) == path, "postcheck input path changed")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and before.st_uid in (0, 722237112)
             and not before.st_mode & 0o022 and 0 < before.st_size <= 1048576,
             "postcheck input custody changed")
        raw = os.read(fd, 1048577)
        after = os.fstat(fd)
        need(len(raw) == before.st_size and sha(raw) == expected
             and all(getattr(before, key) == getattr(after, key)
                     for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
             "postcheck input changed during read")
        return raw
    finally:
        os.close(fd)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_health():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    result = {}
    for name, url in (
            ("core", "http://127.0.0.1:8888/health"),
            ("core_config", "http://127.0.0.1:8888/api/config"),
            ("relay", "http://127.0.0.1:8810/health")):
        request = urllib.request.Request(url, method="GET",
                                         headers={"Accept": "application/json"})
        with opener.open(request, timeout=5) as response:
            raw = response.read(1048577)
            need(response.status == 200 and len(raw) <= 1048576,
                 "postcheck health response differs")
        value = parsed(raw)
        need(type(value) is dict, "postcheck health schema differs")
        item = {"http": 200, "response_sha256": sha(raw), "response_bytes": len(raw)}
        if name == "core":
            need(value.get("status") is True, "old Core is not healthy")
            item["healthy"] = True
        elif name == "relay":
            keys = ("ok", "ready", "authenticated", "target_ready")
            need(all(value.get(key) is True for key in keys), "Relay is not ready")
            item.update({key: value[key] for key in keys})
        result[name] = item
    return result


def observed_pins(guest_observation):
    need(type(guest_observation) is dict, "recovery observation is missing")
    rows = guest_observation.get("container_roles")
    need(type(rows) is dict, "recovery inventory is missing")
    pins = {}
    for role, name in (("backend", "erpnext-abit-backend-1"),
                       ("frontend", "erpnext-abit-frontend-1")):
        row = rows.get(role)
        need(type(row) is dict and row.get("running") is True
             and row.get("image") == EXPECTED_IMAGES[role]
             and all(type(row.get(key)) is str and HEX.fullmatch(row[key])
                     for key in ("id", "config_sha256", "host_sha256")),
             "recovery replacement identity differs")
        pins[role] = {"name": name, **{key: row[key] for key in
                                      ("id", "image", "config_sha256", "host_sha256")}}
    return pins


def unit_readback(base, route):
    program = (
        "import json,subprocess\nu=" + repr(UNITS) + "\nr={}\nfor n in u:\n"
        " p=subprocess.run(['/usr/bin/systemctl','is-active',n],capture_output=True,text=True,timeout=5)\n"
        " assert not p.stderr\n"
        " r[n]={'state':p.stdout.strip(),'exit_code':p.returncode}\n"
        "print(json.dumps(r,sort_keys=True))\n"
    )
    raw = base.bounded(route._ssh_argv("sudo -n python3 -B -"), program.encode(),
                       timeout=60, out_limit=16384)
    rows = parsed(raw)
    need(type(rows) is dict and set(rows) == set(UNITS), "postcheck service scope differs")
    need(all(rows[name] == {"state": "active", "exit_code": 0} for name in UNITS[:-1]),
         "legacy ERP channel or RQ worker is not active")
    need(rows[UNITS[-1]] == {"state": "inactive", "exit_code": 3},
         "v2 ERP worker is not held")
    return rows


def verify_postdeployment(original_manifest, guest_observation, route):
    """Called only after the host verifies a completed recovery observation."""
    base_raw = pinned(BASE, BASE_SHA)
    baseline = parsed(pinned(BASE_EVIDENCE, BASE_EVIDENCE_SHA))
    need(baseline.get("passed") is True
         and baseline.get("source_commit") == BASELINE_SOURCE_COMMIT
         and baseline.get("operator_sha256") == BASELINE_OPERATOR_SHA
         and baseline.get("native_probe_sha256") == NATIVE_SHA,
         "historical HTTP baseline differs")
    # Execute the verified source bytes, avoiding an unchecked second file read.
    spec = importlib.util.spec_from_loader("orch21_recovery_pinned_http_probe", loader=None)
    base = importlib.util.module_from_spec(spec)
    base.__file__ = str(BASE)
    exec(compile(base_raw, str(BASE), "exec"), base.__dict__)
    expected = observed_pins(guest_observation)
    primary = route.read_old_primary_identity()
    need(primary == original_manifest.get("old_primary_identity"),
         "old Core identity changed before postcheck")
    original_expected = base.EXPECTED
    try:
        base.EXPECTED = copy.deepcopy(expected)
        remote, native = base.build_program()
    finally:
        base.EXPECTED = original_expected
    need(sha(native.encode()) == NATIVE_SHA, "native HTTP probe changed")
    old_schema = '"abit.orch21.erp-predeploy-readonly-guest.v1"'
    new_schema = '"abit.orch21.erp-recovery-postdeploy-readonly-guest.v1"'
    need(remote.count(old_schema) == 1, "guest probe schema boundary changed")
    remote = remote.replace(old_schema, new_schema, 1)
    ast.parse(remote)
    raw = base.bounded(route._ssh_argv("sudo -n python3 -B -"), remote.encode(),
                       timeout=110, out_limit=262144)
    observed = parsed(raw)
    need(type(observed) is dict
         and observed.get("schema") == "abit.orch21.erp-recovery-postdeploy-readonly-guest.v1"
         and observed.get("passed") is True
         and observed.get("container_identity_stable") is True,
         "postrecovery frontend/native HTTP verification failed")
    need(observed["frontend_route"] == baseline["guest"]["frontend_route"]
         and set(observed["frontend_sites"]) == set(baseline["guest"]["frontend_sites"]),
         "shared site frontend route changed")
    units = unit_readback(base, route)
    health = local_health()
    need(route.read_old_primary_identity() == primary, "old Core identity changed during postcheck")
    pinned(BASE, BASE_SHA)
    pinned(BASE_EVIDENCE, BASE_EVIDENCE_SHA)
    base.pinned_read(base.SSH_CONFIG, base.SSH_CONFIG_SHA256, owner=base.SSH_UID, mode=0o600)
    base.pinned_read(base.KNOWN_HOSTS, base.KNOWN_HOSTS_SHA256, owner=base.SSH_UID, mode=0o600)
    return {
        "schema": "abit.orch21.erp-recovery-postdeploy-readonly.v1", "passed": True,
        "baseline_sha256": BASE_EVIDENCE_SHA, "base_probe_sha256": BASE_SHA,
        "native_probe_sha256": NATIVE_SHA, "remote_program_sha256": sha(remote.encode()),
        "replacement_probe_pins": expected, "guest_http_readback": observed,
        "guest_http_receipt_sha256": sha(raw), "unit_states": units, "health": health,
        "old_primary_identity": primary, "old_primary_identity_preserved": True,
        "work_submitted": False, "runtime_changes_requested": False,
        "guest_file_writes_requested": False, "v2_activation_performed": False,
        "original_stage_confirmed": False, "v1_registration_proven": False,
        "production_acceptance_proven": False,
    }
