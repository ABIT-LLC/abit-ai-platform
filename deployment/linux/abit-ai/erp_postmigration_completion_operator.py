#!/usr/bin/env python3
"""Separately signed completion of the one remaining R3 frontend start.

The earlier stage and recovery records are immutable. The pinned predecessor is
used only for read proofs; its effect and journal methods are denied. This
module can start one already-created, exactly pinned frontend container once.
"""
from __future__ import annotations

import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import types

REQUEST_SCHEMA = "abit.orch21.erp-postmigration-completion.request.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-postmigration-completion.receipt.v1"
INTENT_SCHEMA = "abit.orch21.erp-postmigration-completion.intent.v1"
RELEASE = "ABIT-ORCH-21-20261205-v2-r3"
COMMAND = "ORCH21-ERP-COMPLETE-20261205-05"
ORIGINAL_COMMAND = "ORCH21-ERP-STAGE-20261205-03"
PRIOR_COMMAND = "ORCH21-ERP-RECOVER-20261205-04"
PRIOR_MANIFEST_SHA = "a0686f4a53cbfa32ae30f00681f293b9d56f79a13b8254bab14052a31466af09"
PRIOR_HOST_JOURNAL_SHA = "24e9cfbc321a4eaa1c6bad2fd413a4a0de908fc5d3de58e4bea86fe9ab60322d"
PRIOR_INTENT_SHA = "856eb352c9cfff370093750c14a6ec194b395bda3ca8f23d33c61ee03c6b1089"
PRIOR_HELD_SHA = "1230d2a7c4da8ccdea0e751a13a22e87fa01033f8bdea5301615f1b763547042"
PRIOR_REQUEST_SHA = "d95e043aefa9c14f2876ac48786c34f593b5c925df0f2fd3dc7057409168457e"
PRIOR_APPROVAL_SHA = "2fc305f457ece06a6bc14021b2ebe7d6ccdbba0e688fba3186d4b4e70633874f"
TERMINAL_SHA = "7ef673584b29fa4852a74b6a21ad702b3ba9671d557f9e8ae974396596d80e18"
PREDECESSOR_SHA = "01af29acaa34c99b3f1bc1caf3344e4b60479da55f15d6fdec4fe9b1a2f07e5c"
PREDECESSOR_BYTES = 54367
FRONTEND_ID = "3661059ffdcea78d0d82f92a047c516db0dcfd5ae9b86bb9e21a79e9d0c89a1b"
NEW_IDS = {
    "backend": "812bc32ce90462a80eb1d6dc868cde6ee12c78ff9aae6f79fe3ef0dce2be644e",
    "agentic_governance_worker": "928eca8bb9ffa2bd73c0ff0a6456fff25e8f0e3e9af1b56b846c8342d052bc65",
    "frontend": "3661059ffdcea78d0d82f92a047c516db0dcfd5ae9b86bb9e21a79e9d0c89a1b",
    "scheduler": "aa329a5461e81c88e26176966820a3056fb7a0640539d90e958850feae2a2dfb",
}
PRIOR_PHASE = "after:maintenance-off:megabuild.abit.ai"
INTENT_PATH = Path("/root/orch21-erp-" + RELEASE + "-frontend-completion.intent.json")
EFFECT = "start:frontend"
MAX_REQUEST = 65536
MAX_RECEIPT = 262144
BASE_REQUEST_KEYS = frozenset((
    "schema", "completion_command_id", "release_id", "original_stage_command_id",
    "prior_recovery_command_id", "prior_recovery_manifest_sha256",
    "prior_recovery_host_journal_sha256", "prior_recovery_intent_sha256",
    "prior_recovery_held_receipt_sha256", "prior_recovery_request_sha256",
    "prior_recovery_approval_sha256", "terminal_evidence_sha256",
    "frontend_container_id", "recovery_operator_sha256", "prior_recovery_request"))
REQUEST_KEYS = BASE_REQUEST_KEYS | {"authorization_sha256", "authorization_expires_at_unix"}
SAFETY = {"prefix_replayed": False, "migration_replayed": False,
          "search_index_replayed": False, "containers_replaced": False,
          "prior_journals_modified": False, "v2_activated": False,
          "database_rollback_performed": False}
SHA_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


class CheckFailure(RuntimeError):
    """Only finite safe codes may cross the guest boundary."""


def need(value, code):
    if not value:
        raise CheckFailure(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(canonical(value))


def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def decode_json(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(CheckFailure("NONFINITE_JSON")))


def validate_request(request):
    need(type(request) is dict and set(request) == REQUEST_KEYS, "REQUEST_SHAPE")
    need(len(canonical(request)) <= MAX_REQUEST, "REQUEST_LIMIT")
    fixed = {
        "schema": REQUEST_SCHEMA, "completion_command_id": COMMAND, "release_id": RELEASE,
        "original_stage_command_id": ORIGINAL_COMMAND, "prior_recovery_command_id": PRIOR_COMMAND,
        "prior_recovery_manifest_sha256": PRIOR_MANIFEST_SHA,
        "prior_recovery_host_journal_sha256": PRIOR_HOST_JOURNAL_SHA,
        "prior_recovery_intent_sha256": PRIOR_INTENT_SHA,
        "prior_recovery_held_receipt_sha256": PRIOR_HELD_SHA,
        "prior_recovery_request_sha256": PRIOR_REQUEST_SHA,
        "prior_recovery_approval_sha256": PRIOR_APPROVAL_SHA,
        "terminal_evidence_sha256": TERMINAL_SHA,
        "frontend_container_id": FRONTEND_ID, "recovery_operator_sha256": PREDECESSOR_SHA,
    }
    need(all(type(request[key]) is str and request[key] == value
             for key, value in fixed.items()), "REQUEST_FIXED_SCOPE")
    need(type(request["prior_recovery_request"]) is dict
         and len(request["prior_recovery_request"]) == 14
         and digest(request["prior_recovery_request"]) == PRIOR_REQUEST_SHA,
         "PRIOR_DELIVERED_REQUEST")
    need(type(request["authorization_sha256"]) is str
         and SHA_PATTERN.fullmatch(request["authorization_sha256"]) is not None,
         "COMPLETION_AUTHORIZATION")
    need(type(request["authorization_expires_at_unix"]) is int
         and 0 < request["authorization_expires_at_unix"] <= 2 ** 63 - 1,
         "COMPLETION_AUTHORIZATION_EXPIRY")


def load_predecessor(raw):
    need(type(raw) is bytes and len(raw) == PREDECESSOR_BYTES and sha(raw) == PREDECESSOR_SHA,
         "PREDECESSOR_SOURCE")
    module = types.ModuleType("orch21_completion_readonly_predecessor")
    module.__file__ = "<pinned-orch21-recovery-01af29ac>"
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module



def require_unstarted_frontend(container):
    state = container.get("State")
    zero_time = "0001-01-01T00:00:00Z"
    need(type(state) is dict and state.get("Status") == "created"
         and type(container.get("RestartCount")) is int and container["RestartCount"] == 0
         and all(state.get(name) is False for name in
                 ("Running", "Paused", "Restarting", "Dead", "OOMKilled"))
         and type(state.get("Pid")) is int and state["Pid"] == 0
         and state.get("StartedAt") == state.get("FinishedAt") == zero_time,
         "FRONTEND_CREATED_STATE")


# Only fixed, authenticated, read-only GETs run inside the existing backend.
# The native bridge token is read from the same common/site configuration merge
# used by Frappe; it never enters argv, returned JSON, or exception messages.
BRIDGE_HTTP_QUEUE_PROBE = r'''
import hashlib,json,os,re,stat,sys,urllib.request,urllib.error
from pathlib import Path
SITES=Path("/home/frappe/frappe-bench/sites")
BASE=SITES/"erp.abit.ai/private/agentic-governance"
def unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError("DUPLICATE_JSON_KEY")
        value[key]=item
    return value
def read_json(path,modes,limit):
    if path.resolve()!=path:raise ValueError("CONFIG_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=1000 or stat.S_IMODE(info.st_mode) not in modes or info.st_nlink!=1 or not 0<info.st_size<=limit:
            raise ValueError("CONFIG_CUSTODY")
        raw=bytearray()
        while len(raw)<=limit:
            part=os.read(fd,min(65536,limit+1-len(raw)))
            if not part:break
            raw.extend(part)
        after=os.fstat(fd)
        if len(raw)!=info.st_size or any(getattr(info,k)!=getattr(after,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_mode","st_uid","st_gid","st_nlink")):
            raise ValueError("CONFIG_CHANGED")
        value=json.loads(bytes(raw),object_pairs_hook=unique)
        if type(value) is not dict:raise ValueError("CONFIG_SHAPE")
        return value
    finally:os.close(fd)
def private(name):
    return read_json(BASE/name,(0o600,),16384)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
try:
    if os.geteuid()!=1000:raise ValueError("NATIVE_USER")
    expected={"bridge_id":"erp-abit-ai-agentic-v1-20261114","local_base":"http://127.0.0.1:8000",
        "native_token_file":str(BASE/"api-credentials.json"),"control_token_file":str(BASE/"control-token"),
        "site":"erp.abit.ai","service_user":"ai-developer@abitcons.com"}
    if private("channel-client-config.json")!=expected:raise ValueError("FIXED_PROFILE")
    value=private("api-credentials.json")
    if set(value)!={"schema_version","erp_user","api_key","api_secret"} or type(value["schema_version"]) is not int or value["schema_version"]!=1 or value["erp_user"]!="ai-developer@abitcons.com" or any(type(value[k]) is not str or re.fullmatch(r"[A-Za-z0-9_-]{8,256}",value[k]) is None for k in ("api_key","api_secret")):
        raise ValueError("NATIVE_API_IDENTITY")
    config=read_json(SITES/"common_site_config.json",(0o600,0o644),1048576)
    config.update(read_json(SITES/"erp.abit.ai/site_config.json",(0o600,0o644),1048576))
    bridge=config.get("abit_agentic_bridge_token")
    if config.get("abit_agentic_service_user")!="ai-developer@abitcons.com" or type(bridge) is not str or not 32<=len(bridge)<=4096 or any(not 32<=ord(c)<=126 for c in bridge):
        raise ValueError("NATIVE_BRIDGE_IDENTITY")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    url="http://127.0.0.1:8000/api/method/abit_ai_assistant.agentic_control.governance_queue_request_readback?expected_site_id=erp.abit.ai"
    request=urllib.request.Request(url,method="GET",headers={
        "Authorization":"token "+value["api_key"]+":"+value["api_secret"],
        "Host":"erp.abit.ai","Accept":"application/json","X-ABIT-Agentic-Bridge":bridge})
    try:response=opener.open(request,timeout=10)
    except urllib.error.HTTPError as error:
        if error.code==503:
            print(json.dumps({"ready":False,"status_code":503}));sys.exit(0)
        raise ValueError("AUTHENTICATED_READBACK_REJECTED") from None
    with response:
        if response.status!=200:raise ValueError("HTTP_STATUS")
        raw=response.read(16385)
    if len(raw)>16384:raise ValueError("HTTP_LIMIT")
    result=json.loads(raw,object_pairs_hook=unique)
    message=result.get("message") if type(result) is dict else None
    if type(message) is not dict or set(message)!={"site_id","queue_name","queue_timeout_seconds","observed_at_unix"}:
        raise ValueError("HTTP_SCHEMA")
    if message["site_id"]!="erp.abit.ai" or message["queue_name"]!="agentic-governance" or type(message["queue_timeout_seconds"]) is not int or message["queue_timeout_seconds"]<600 or type(message["observed_at_unix"]) is not int:
        raise ValueError("HTTP_IDENTITY")
    print(json.dumps({**message,"ready":True,"authenticated_request":True,
                      "response_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))
except Exception:
    print(json.dumps({"ready":False,"check_code":"NATIVE_GOVERNANCE_REJECTED"},sort_keys=True))
    sys.exit(78)
'''

HTTP_READBACK_POLL_SECONDS = 90
HTTP_READBACK_PAUSE_SECONDS = 1


def proof_runtime(prior, owner):
    class ReadOnlyRuntime(prior.Runtime):
        def authorization_fresh(self):
            # The old14-key request remains intact for immutable intent binding.
            # Only the NEW completion lease governs these bounded read proofs.
            owner.authorization_fresh()

        def authorize_effect(self):
            raise CheckFailure("PREDECESSOR_EFFECT_DENIED")

        def write_intent(self, *, first=False):
            raise CheckFailure("PREDECESSOR_JOURNAL_WRITE_DENIED")


        def read_http_probe(self, probe, code):
            # Every attempt and returned result is bounded by the NEW authority.
            # Verification remains read-only after expiry, with the same90s cap.
            deadline = time.monotonic() + HTTP_READBACK_POLL_SECONDS
            argv = ["/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
                    "/home/frappe/frappe-bench", NEW_IDS["backend"],
                    "/home/frappe/frappe-bench/env/bin/python", "-B", "-c", probe]
            while True:
                owner.authorization_fresh()
                remaining = deadline - time.monotonic()
                need(remaining > 0, code + "_TIMEOUT")
                result = self.check(code, lambda: self.op._stage_run(
                    argv, timeout=min(20, remaining)))
                owner.authorization_fresh()
                need(time.monotonic() < deadline, code + "_TIMEOUT")
                need(not result["stderr"] and type(result["stdout"]) is bytes
                     and len(result["stdout"]) <= 16384, code + "_OUTPUT")
                value = decode_json(result["stdout"])
                if value == {"ready": False, "status_code": 503}:
                    pause = min(HTTP_READBACK_PAUSE_SECONDS, deadline - time.monotonic())
                    if not owner.historical_verify:
                        pause = min(pause, owner.authorization_deadline - time.monotonic(),
                                    owner.request["authorization_expires_at_unix"] - time.time())
                    owner.authorization_fresh()
                    need(pause > 0, code + "_TIMEOUT")
                    time.sleep(pause)
                    continue
                return value

        def identity_readback(self):
            value = self.read_http_probe(prior.IDENTITY_PROBE, "AUTHENTICATED_NATIVE_IDENTITY")
            need(type(value) is dict and set(value) == {
                    "ready", "status_code", "site", "service_user", "native_uid", "response_sha256"}
                 and value["ready"] is True and type(value["status_code"]) is int
                 and value["status_code"] == 200 and value["site"] == "erp.abit.ai"
                 and value["service_user"] == "ai-developer@abitcons.com"
                 and type(value["native_uid"]) is int and value["native_uid"] == 1000
                 and type(value["response_sha256"]) is str
                 and SHA_PATTERN.fullmatch(value["response_sha256"]) is not None,
                 "NATIVE_IDENTITY_READBACK")
            return value

        def http_and_governance(self):
            identity = self.identity_readback()
            native = self.check("NATIVE_WORKER_HEARTBEAT", self.wait_native_worker)
            http = self.read_http_probe(BRIDGE_HTTP_QUEUE_PROBE, "NATIVE_GOVERNANCE_HTTP")
            now = int(time.time())
            need(type(http) is dict and set(http) == {
                    "site_id", "queue_name", "queue_timeout_seconds", "observed_at_unix",
                    "ready", "authenticated_request", "response_sha256"}
                 and http["ready"] is True and http["authenticated_request"] is True
                 and http["site_id"] == "erp.abit.ai"
                 and http["queue_name"] == "agentic-governance"
                 and type(http["queue_timeout_seconds"]) is int
                 and http["queue_timeout_seconds"] >= 600
                 and http["queue_timeout_seconds"] == native["queue_timeout_seconds"]
                 and type(http["observed_at_unix"]) is int
                 and now - 60 <= http["observed_at_unix"] <= now + 30
                 and type(http["response_sha256"]) is str
                 and SHA_PATTERN.fullmatch(http["response_sha256"]) is not None,
                 "NATIVE_GOVERNANCE_HTTP_READBACK")
            governance = self.check("NATIVE_GOVERNANCE_RECEIPT",
                lambda: self.op._stage_governance_receipt(native, self.manifest, http))
            return identity, governance

        def containers_mixed(self):
            self.check_code = "EIGHT_CONTAINER_IDENTITY"
            self.images = self.op.check_images(self.api, self.manifest)
            mtls = self.op.check_mtls_files(self.manifest)
            originals = {}
            retained = {}
            result = {}
            for role, name in self.op.NAMES.items():
                current = self.api.inspect_container(name)
                result[role] = self.op.container_identity(current)
                if role not in self.op.APP_ROLES:
                    need(result[role] == self.manifest["containers"][role],
                         "INFRASTRUCTURE_CHANGED")
                    originals[role] = current
                    continue
                old = self.api.inspect_container(self.manifest["containers"][role]["id"])
                old_identity = self.op.container_identity(old)
                expected_old = {**self.manifest["containers"][role], "running": False}
                need(old_identity == expected_old
                     and old["Name"] == "/" + name + ".orch21-hold-" + RELEASE,
                     "RETAINED_ORIGINAL_CHANGED")
                retained[role] = old_identity
                originals[role] = old
                expected_running = role != "frontend"
                if role == "frontend":
                    require_unstarted_frontend(current)
                need(current["Id"] == NEW_IDS[role] and current["Name"] == "/" + name
                     and current["State"]["Running"] is expected_running,
                     "CANDIDATE_CONTAINER_STATE")
                image = self.images[self.op.IMAGE_ROLE[role]]
                need(current["Image"] == image["guest_image_id"], "CANDIDATE_IMAGE")
                expected = self.op._stage_expected_config(old["Config"], self.plan)
                for key in set(current["Config"]) | set(expected):
                    if key not in ("Image", "Labels"):
                        need(current["Config"].get(key) == expected.get(key), "CANDIDATE_CONFIG")
                image_config = self.api.inspect_image(image["guest_image_id"])["Config"]
                labels = {k: v for k, v in (old["Config"].get("Labels") or {}).items()
                          if not k.startswith("org.abit.orch21.erp.")}
                labels.update({k: v for k, v in (image_config.get("Labels") or {}).items()
                               if k.startswith("org.abit.orch21.erp.")})
                labels["org.abit.orch21.erp.release_id"] = RELEASE
                if "com.docker.compose.image" in labels:
                    labels["com.docker.compose.image"] = image["guest_image_id"]
                need(current["Config"].get("Labels") == labels, "CANDIDATE_LABELS")
                expected_host = copy.deepcopy(old["HostConfig"])
                if role in ("backend", "agentic_governance_worker"):
                    expected_host["Binds"] = [src + ":" + dst + ":ro" for src, dst in mtls]
                for key in set(current["HostConfig"]) | set(expected_host):
                    actual, wanted = current["HostConfig"].get(key), expected_host.get(key)
                    need(actual in (None, False) and wanted in (None, False)
                         if key == "OomKillDisable" else actual == wanted,
                         "CANDIDATE_HOST_CONFIG")
                mounts = self.op.mount_identity(old)
                if role in ("backend", "agentic_governance_worker"):
                    mounts += [("bind", src, dst, False) for src, dst in mtls]
                need(self.op.mount_identity(current) == sorted(mounts)
                     and set(current["NetworkSettings"]["Networks"]) == set(old["NetworkSettings"]["Networks"])
                     and self.op.NETWORK in current["NetworkSettings"]["Networks"],
                     "CANDIDATE_MOUNTS_NETWORK")
                old_aliases = old["NetworkSettings"]["Networks"][self.op.NETWORK].get("Aliases") or []
                aliases = current["NetworkSettings"]["Networks"][self.op.NETWORK].get("Aliases") or []
                need(set(old_aliases) <= set(aliases), "CANDIDATE_ALIASES")
            self.originals = originals
            return result, retained

    guard = prior.validate_request(owner.request["prior_recovery_request"])
    runtime = ReadOnlyRuntime(owner.request["prior_recovery_request"], guard)
    # This is an immutable historical request, never a mutation lease. The
    # overridden freshness method still checks the NEW owner on every poll;
    # this flag prevents the predecessor pause calculation using its old expiry.
    runtime.historical_verify = True
    return runtime


class Runtime:
    def __init__(self, request, predecessor_source):
        self.request = request
        self.check_code = "BOOTSTRAP"
        self.phase = "unopened"
        self.intent = None
        self.intent_sha = None
        self.locked = False
        self.frontend_preimage = None
        self.capture_authorization()
        self.prior = load_predecessor(predecessor_source)
        try:
            self.basis = proof_runtime(self.prior, self)
        except self.prior.CheckFailure as error:
            raise CheckFailure(str(error)) from None

    def capture_authorization(self):
        started = time.monotonic()
        remaining = self.request["authorization_expires_at_unix"] - time.time()
        self.authorization_deadline = started + max(0, remaining)
        self.historical_verify = False

    def authorization_fresh(self):
        if self.historical_verify:
            return
        need(time.time() < self.request["authorization_expires_at_unix"]
             and time.monotonic() < self.authorization_deadline,
             "COMPLETION_AUTHORIZATION_EXPIRED")

    def authorize_effect(self):
        need(not self.historical_verify, "HISTORICAL_VERIFY_READ_ONLY")
        self.authorization_fresh()

    @contextmanager
    def lock(self):
        with self.basis.lock():
            self.locked = True
            try:
                yield
            finally:
                self.locked = False

    def bind_predecessor(self):
        self.check_code = "IMMUTABLE_PREDECESSOR"
        self.basis.original_bindings()
        value = self.basis.read_recovery()
        need(value is not None and self.basis.intent_sha == PRIOR_INTENT_SHA
             and value["phase"] == PRIOR_PHASE
             and value["effects"] == list(self.prior.EFFECTS[:-1])
             and len(value["effects"]) == 9 and value["completion_sha256"] is None
             and value["recovery_command_id"] == PRIOR_COMMAND
             and value["authorization_sha256"] == PRIOR_APPROVAL_SHA
             and value["request_sha256"] == PRIOR_REQUEST_SHA,
             "PRIOR_RECOVERY_PREFIX")

    def intent_identity(self):
        return {
            "schema": INTENT_SCHEMA, "completion_command_id": COMMAND, "release_id": RELEASE,
            "original_stage_command_id": ORIGINAL_COMMAND,
            "prior_recovery_command_id": PRIOR_COMMAND, "request_sha256": digest(self.request),
            "authorization_sha256": self.request["authorization_sha256"],
            "prior_recovery_manifest_sha256": PRIOR_MANIFEST_SHA,
            "prior_recovery_host_journal_sha256": PRIOR_HOST_JOURNAL_SHA,
            "prior_recovery_intent_sha256": PRIOR_INTENT_SHA,
            "prior_recovery_held_receipt_sha256": PRIOR_HELD_SHA,
            "prior_recovery_request_sha256": PRIOR_REQUEST_SHA,
            "terminal_evidence_sha256": TERMINAL_SHA,
            "frontend_container_id": FRONTEND_ID, "recovery_operator_sha256": PREDECESSOR_SHA,
        }

    def read_intent(self):
        self.check_code = "COMPLETION_INTENT"
        if not INTENT_PATH.exists() and not INTENT_PATH.is_symlink():
            self.intent, self.intent_sha, self.phase = None, None, "absent"
            return None
        raw, _ = self.prior.regular(INTENT_PATH, limit=MAX_RECEIPT)
        value = decode_json(raw)
        expected = self.intent_identity()
        need(type(value) is dict and set(value) == set(expected) | {
                "phase", "effects", "completion_sha256"}
             and all(value.get(key) == item for key, item in expected.items())
             and value["phase"] in ("prepared", "before:" + EFFECT, "after:" + EFFECT, "confirmed")
             and value["effects"] in ([], [EFFECT])
             and (value["completion_sha256"] is None
                  or type(value["completion_sha256"]) is str
                  and SHA_PATTERN.fullmatch(value["completion_sha256"]) is not None),
             "COMPLETION_INTENT_BINDING")
        self.intent, self.intent_sha, self.phase = value, sha(raw), value["phase"]
        return value

    def write_intent(self, *, first=False):
        need(self.locked, "COMPLETION_LOCK_REQUIRED")
        self.bind_predecessor()
        if first:
            self.authorize_effect()
        else:
            raw, _ = self.prior.regular(INTENT_PATH, limit=MAX_RECEIPT)
            need(sha(raw) == self.intent_sha, "COMPLETION_INTENT_CHANGED")
        # These writes affect only this separately authorized completion record.
        # Completed-effect evidence is retained even if its lease has expired.
        self.basis.op.atomic_intent(INTENT_PATH, self.intent, first=first)
        raw, _ = self.prior.regular(INTENT_PATH, limit=MAX_RECEIPT)
        need(decode_json(raw) == self.intent, "COMPLETION_INTENT_READBACK")
        self.intent_sha, self.phase = sha(raw), self.intent["phase"]

    def open_intent(self):
        need(self.locked and self.read_intent() is None, "COMPLETION_ALREADY_OPENED")
        self.authorize_effect()
        self.intent = {**self.intent_identity(), "phase": "prepared",
                       "effects": [], "completion_sha256": None}
        self.write_intent(first=True)

    def proof(self, *, final):
        need(self.locked, "COMPLETION_LOCK_REQUIRED")
        self.bind_predecessor()
        if final:
            detail = self.basis.proof(final=True)
        else:
            self.check_code = "MIXED_STATE_PRECONDITIONS"
            self.basis.no_original_process()
            roles, retained = self.basis.containers_mixed()
            units = self.basis.units(final=True)
            self.basis.guard_and_files(corrected=True)
            configs = self.basis.configs(final=True)
            native = self.basis.guard_proof()
            metadata, source = self.basis.metadata_and_source(final=True)
            identity, governance = self.basis.http_and_governance()
            self.frontend_preimage = copy.deepcopy(roles["frontend"])
            detail = {
                "container_roles": roles, "image_roles": self.basis.images,
                "metadata_preservation": metadata, "source_inventory": source,
                "native_runtime": native, "unit_states": units,
                "site_config_sha256": configs, "retained_original_app_containers": retained,
                "authenticated_identity": identity, "native_governance": governance,
                "guard_backup": dict(self.prior.GUARD_BACKUP),
                "legacy_connection_verified": False, "original_process_absent": True,
                "global_lock_exclusive": True,
                "check_code": "VERIFIED_FRONTEND_COMPLETION_PRECONDITIONS",
            }
        self.bind_predecessor()
        self.authorization_fresh()
        self.check_code = detail["check_code"]
        return detail

    def start_frontend(self):
        need(self.locked and self.frontend_preimage is not None
             and self.frontend_preimage.get("id") == FRONTEND_ID
             and self.frontend_preimage.get("running") is False, "FRONTEND_START_SCOPE")
        self.bind_predecessor()
        current = self.basis.api.inspect_container(FRONTEND_ID)
        require_unstarted_frontend(current)
        need(current["Id"] == FRONTEND_ID
             and current["Name"] == "/" + self.basis.op.NAMES["frontend"]
             and self.basis.op.container_identity(current) == self.frontend_preimage,
             "FRONTEND_START_PREIMAGE")
        # The last slow read precedes this check; no old lease can authorize start.
        self.authorize_effect()
        self.basis.api.start(FRONTEND_ID)

    def effect(self):
        need(self.locked and self.intent is not None
             and self.intent["phase"] == "prepared" and self.intent["effects"] == [],
             "COMPLETION_EFFECT_ORDER")
        self.authorize_effect()
        self.intent["phase"] = "before:" + EFFECT
        self.write_intent()
        self.authorize_effect()
        self.check_code = "FRONTEND_START"
        self.start_frontend()
        self.intent["effects"] = [EFFECT]
        self.intent["phase"] = "after:" + EFFECT
        self.write_intent()

    def finish(self, detail):
        need(self.intent["effects"] == [EFFECT]
             and self.intent["phase"] == "after:" + EFFECT, "COMPLETION_EFFECT_INCOMPLETE")
        self.intent["completion_sha256"] = digest(detail)
        self.intent["phase"] = "confirmed"
        self.write_intent()

    def completed(self):
        value = self.read_intent()
        need(value is not None and value["phase"] == "confirmed"
             and value["effects"] == [EFFECT]
             and type(value["completion_sha256"]) is str
             and SHA_PATTERN.fullmatch(value["completion_sha256"]) is not None,
             "COMPLETION_NOT_CONFIRMED")


def make_receipt(request, mode, runtime, *, status, detail):
    value = {
        "schema": RECEIPT_SCHEMA, "mode": mode, "completion_command_id": COMMAND,
        "release_id": RELEASE, "original_stage_command_id": ORIGINAL_COMMAND,
        "prior_recovery_command_id": PRIOR_COMMAND, "request_sha256": digest(request),
        "authorization_sha256": request["authorization_sha256"],
        "prior_recovery_manifest_sha256": PRIOR_MANIFEST_SHA,
        "prior_recovery_host_journal_sha256": PRIOR_HOST_JOURNAL_SHA,
        "prior_recovery_intent_sha256": PRIOR_INTENT_SHA,
        "prior_recovery_held_receipt_sha256": PRIOR_HELD_SHA,
        "status": status, "phase": runtime.phase if runtime else "unopened",
        "ready": status == "ready", "completion_confirmed": status == "confirmed",
        "prior_recovery_confirmed": False, "original_stage_confirmed": False,
        "completion_intent_sha256": runtime.intent_sha if runtime else None,
        "detail": detail, "safety": dict(SAFETY),
    }
    need(len(canonical(value)) + 1 <= MAX_RECEIPT, "RECEIPT_LIMIT")
    return value


def completion(request, mode="preflight", *, predecessor_source):
    validate_request(request)
    need(type(mode) is str and mode in ("preflight", "complete", "verify"), "COMPLETION_MODE")
    runtime = None
    try:
        if mode != "verify":
            need(time.time() < request["authorization_expires_at_unix"],
                 "COMPLETION_AUTHORIZATION_EXPIRED")
        runtime = Runtime(request, predecessor_source)
        runtime.historical_verify = mode == "verify"
        runtime.authorization_fresh()
        with runtime.lock():
            runtime.bind_predecessor()
            intent = runtime.read_intent()
            if mode == "verify":
                runtime.completed()
                detail = runtime.proof(final=True)
                return make_receipt(request, mode, runtime, status="confirmed", detail=detail)
            need(intent is None, "COMPLETION_ALREADY_OPENED")
            detail = runtime.proof(final=False)
            runtime.authorization_fresh()
            if mode == "preflight":
                return make_receipt(request, mode, runtime, status="ready", detail=detail)
            runtime.open_intent()
            runtime.effect()
            detail = runtime.proof(final=True)
            runtime.finish(detail)
            return make_receipt(request, mode, runtime, status="confirmed", detail=detail)
    except Exception as error:
        safe = isinstance(error, CheckFailure) or (
            runtime is not None and isinstance(error, runtime.prior.CheckFailure))
        code = str(error) if safe else (runtime.check_code if runtime else "BOOTSTRAP")
        if not re.fullmatch(r"[A-Z0-9_]{1,120}", code):
            code = "COMPLETION_HELD"
        return make_receipt(request, mode, runtime, status="held", detail={"check_code": code})
