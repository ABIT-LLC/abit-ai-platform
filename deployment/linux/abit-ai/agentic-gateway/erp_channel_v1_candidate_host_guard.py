"""Guard the v1 ERP channel after the ORCH-21 eight-container image switch.

This is a held candidate. It replaces only the old unit's ExecStartPre after
the one-shot guest operator confirms the exact retained originals and new
images. It preserves the native private runtime's full 206-file proof.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess

RELEASE_ID = "ABIT-ORCH-21-20261205-v2-r3"
BACKEND_NAME = "erpnext-abit-backend-1"
SITES = Path("/var/lib/docker/volumes/erpnext-abit_sites/_data")
ERP_SOURCE_COMMIT = "7788b57f59d986e96aaad76b6813cfd5c4458c90"
ERP_SOURCE_TREE = "75abbeb3f973febe365bbacc50979cde68d86f94"
CANDIDATE_BACKEND_IMAGE_SHA256 = "d8c8c4f0a0be68ceb3b538dbc97c53382f833a6020d8c71b5fe8e333aaa3f7d5"
OLD_BACKEND_IMAGE_SHA256 = "6485ce07a88df2d5f7fefe36fd3b0b632c51f4d29e8eb0443eafdd1b8002ceb4"
RUNTIME = SITES / "erp.abit.ai/private/agentic-governance/channel-runtime/pm-pickup-1417dc43-20261117-v1"
CONTAINER_RUNTIME = "/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance/channel-runtime/pm-pickup-1417dc43-20261117-v1"
UNIT = Path("/etc/systemd/system/abit-erp-agentic-channel.service")
CLIENT_SHA256 = "2809e133484a40bf44c27c573e534cd23218ed01edfb417253d157560108dc55"
LAUNCHER_SHA256 = "7863b8fd30b20322aae53b0b775bd61eec4708f7a4bd422c400836bb95f742e9"
STOP_SHA256 = "2ed0bca4b5064866f7b861a517af889ab89f6d0ec8e2e9ed58faa340ea21937d"
NATIVE_GUARD_SHA256 = "f32a4cd9b9acf0bd160db6b826076bd0cf4124537d9093ef58e8b4a5c28971f2"
RUNTIME_MANIFEST_SHA256 = "c5d6cff84bff2457c7f7b7dc601649a5d41f324f1ca74e69d11bb34a21feab06"
OLD_BACKEND_ID = "43de12d39ca2c84f41553605752b71afbfc6860abe00a6667978d08d83447a06"
EXPECTED_PYTHON = "/home/frappe/frappe-bench/env/bin/python"
EXPECTED_GUARD_PATH = "/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py"


def need(ok: bool, detail: str) -> None:
    if not ok:
        raise RuntimeError(detail)


def sha(path: Path, *, uid: int, mode: int, limit: int) -> str:
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == uid
         and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1
         and 0 < info.st_size <= limit, "GUARD_FILE_IDENTITY_CHANGED")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        h = hashlib.sha256()
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            h.update(block)
        after = os.fstat(fd)
        need(all(getattr(before, key) == getattr(after, key)
                 for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
             "GUARD_FILE_CHANGED_DURING_READ")
        return h.hexdigest()
    finally:
        os.close(fd)


def inspect_container(identity: str) -> dict:
    result = subprocess.run(["/usr/bin/docker", "inspect", identity],
                            capture_output=True, text=True, timeout=15, check=False)
    need(result.returncode == 0 and not result.stderr
         and 0 < len(result.stdout) <= 262144, "GUEST_DOCKER_READBACK_UNAVAILABLE")
    values = json.loads(result.stdout)
    need(type(values) is list and len(values) == 1 and type(values[0]) is dict,
         "GUEST_DOCKER_READBACK_CHANGED")
    return values[0]


def read_backend() -> dict:
    need(socket.gethostname() == "UBUNTU-CODEX", "GUEST_HOST_IDENTITY_CHANGED")
    current = inspect_container(BACKEND_NAME)
    original = inspect_container(OLD_BACKEND_ID)
    labels = current.get("Config", {}).get("Labels") or {}
    candidate_id = current.get("Id")
    need(type(candidate_id) is str
         and re.fullmatch(r"[0-9a-f]{64}", candidate_id) is not None
         and candidate_id != OLD_BACKEND_ID
         and current.get("Name") == "/" + BACKEND_NAME
         and current.get("Image") == "sha256:" + CANDIDATE_BACKEND_IMAGE_SHA256
         and current.get("State", {}).get("Running") is True
         and labels.get("org.abit.orch21.erp.release_id") == RELEASE_ID
         and labels.get("org.abit.orch21.erp.source_commit") == ERP_SOURCE_COMMIT
         and labels.get("org.abit.orch21.erp.source_tree") == ERP_SOURCE_TREE
         and labels.get("org.abit.orch21.erp.role") == "backend-worker",
         "GUEST_BACKEND_IDENTITY_CHANGED")
    need(original.get("Id") == OLD_BACKEND_ID
         and original.get("Name") != "/" + BACKEND_NAME
         and original.get("Image") == "sha256:" + OLD_BACKEND_IMAGE_SHA256
         and original.get("State", {}).get("Running") is False,
         "PRESERVED_BACKEND_IDENTITY_CHANGED")
    return {"id": candidate_id, "image": current["Image"]}


def verify_unit(backend_id: str) -> None:
    info = UNIT.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0
         and stat.S_IMODE(info.st_mode) == 0o644, "V1_UNIT_CHANGED")
    text = UNIT.read_text()
    need(OLD_BACKEND_ID not in text and text.count(backend_id) == 2,
         "V1_UNIT_BACKEND_CHANGED")
    lines = text.splitlines()
    expected = {
        "ExecStartPre=/usr/bin/python3 -B " + EXPECTED_GUARD_PATH,
        "ExecStart=/usr/bin/docker exec --user frappe --workdir /home/frappe/frappe-bench "
        + backend_id + " " + EXPECTED_PYTHON + " -I -S -B "
        + CONTAINER_RUNTIME + "/run_client.py",
        "ExecStop=/usr/bin/docker exec --user frappe --workdir /home/frappe/frappe-bench "
        + backend_id + " " + EXPECTED_PYTHON + " -I -S -B "
        + CONTAINER_RUNTIME + "/stop_client.py",
        "NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true",
        "KillMode=control-group", "UMask=0077",
    }
    need(expected <= set(lines)
         and sum(x.startswith("ExecStart=") for x in lines) == 1
         and sum(x.startswith("ExecStartPre=") for x in lines) == 1
         and sum(x.startswith("ExecStop=") for x in lines) == 1,
         "V1_UNIT_POLICY_CHANGED")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "-p", "FragmentPath",
         "-p", "DropInPaths", "--no-pager", "abit-erp-agentic-channel.service"],
        capture_output=True, text=True, timeout=5, check=False)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines()
                  if line.count("=") == 1)
    need(result.returncode == 0 and not result.stderr
         and fields == {"FragmentPath": str(UNIT), "DropInPaths": ""},
         "V1_EFFECTIVE_UNIT_CHANGED")


def verify_native_runtime(backend_id: str) -> dict:
    pins = {
        "erp_channel_client.py": CLIENT_SHA256,
        "run_client.py": LAUNCHER_SHA256,
        "stop_client.py": STOP_SHA256,
        "native_guard.py": NATIVE_GUARD_SHA256,
        "runtime-file-manifest.json": RUNTIME_MANIFEST_SHA256,
    }
    for name, digest in pins.items():
        need(sha(RUNTIME / name, uid=1000, mode=0o600, limit=100_000)
             == digest, "V1_NATIVE_RUNTIME_CHANGED")
    cmd = ["/usr/bin/docker", "exec", "--user", "frappe",
           "--workdir", "/home/frappe/frappe-bench", backend_id,
           EXPECTED_PYTHON, "-I", "-S", "-B",
           CONTAINER_RUNTIME + "/native_guard.py", RUNTIME_MANIFEST_SHA256]
    result = subprocess.run(cmd, capture_output=True, timeout=45, check=False)
    need(result.returncode == 0 and not result.stderr
         and 0 < len(result.stdout) <= 4096, "V1_NATIVE_PROOF_UNAVAILABLE")
    proof = json.loads(result.stdout)
    need(proof.get("native_runtime_verified") is True
         and proof.get("runtime_tree_manifest_sha256") == RUNTIME_MANIFEST_SHA256
         and proof.get("fixed_client_sha256") == CLIENT_SHA256
         and proof.get("private_files_verified") == 206,
         "V1_NATIVE_PROOF_CHANGED")
    return proof


def main() -> None:
    need(os.geteuid() == 0, "V1_GUARD_ROOT_REQUIRED")
    backend = read_backend()
    verify_unit(backend["id"])
    proof = verify_native_runtime(backend["id"])
    print(json.dumps({"host_verified": True, "release_id": RELEASE_ID,
                      "backend_id": backend["id"],
                      "backend_image": backend["image"],
                      "native_runtime_verified": True,
                      "private_files_verified": proof["private_files_verified"]},
                     sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"channel_service_guard": "held",
                          "error_type": type(error).__name__}, sort_keys=True))
        raise SystemExit(78)
