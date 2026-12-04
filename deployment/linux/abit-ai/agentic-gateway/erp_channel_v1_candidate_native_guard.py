"""Verify a fixed private runtime against a host-root-pinned file manifest."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import signal

BASE=Path('/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance')
RUNTIME=BASE/'channel-runtime/pm-pickup-1417dc43-20261117-v1'
EXPECTED_RECEIVER='08636b902f2f69985365e974c4793490e86ec5766da6b6a11e7e0a3c5fcd9e32'
EXPECTED_CIPHER='164aa89da17d2284bfd88197f232a0add9833c8f88179894fe95d1221ebcdf2f'


def main():
    if not sys.flags.no_site or not sys.flags.isolated or not sys.dont_write_bytecode:raise ValueError('ISOLATED_NO_SITE_BOOTSTRAP_REQUIRED')
    if len(sys.argv)!=2 or not re.fullmatch('[a-f0-9]{64}',sys.argv[1]):raise ValueError('HOST_PIN_REQUIRED')
    if os.getuid()!=pwd.getpwnam('frappe').pw_uid or os.getuid()==0:raise ValueError('NATIVE_FRAPPE_REQUIRED')
    if not hasattr(os,'pidfd_open')or not hasattr(signal,'pidfd_send_signal'):raise ValueError('SAFE_PIDFD_REQUIRED')
    fd=os.pidfd_open(os.getpid(),0)
    try:signal.pidfd_send_signal(fd,0)
    finally:os.close(fd)
    if RUNTIME.resolve()!=RUNTIME:raise ValueError('RUNTIME_PARENT_CHANGED')
    expected={'bridge_id':'erp-abit-ai-agentic-v1-20261114','local_base':'http://127.0.0.1:8000',
        'native_token_file':str(BASE/'api-credentials.json'),'control_token_file':str(BASE/'control-token'),
        'site':'erp.abit.ai','service_user':'ai-developer@abitcons.com'}
    for name in ['channel-client-config.json','api-credentials.json','control-token']:
        path=BASE/name;info=path.lstat()
        if path.resolve()!=path or not stat.S_ISREG(info.st_mode)or info.st_uid!=os.getuid()or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError('PRIVATE_CHANNEL_PROFILE_CHANGED')
    if json.loads((BASE/'channel-client-config.json').read_text())!=expected:raise ValueError('FIXED_NATIVE_PROFILE_CHANGED')
    raw=(RUNTIME/'runtime-file-manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise ValueError('RUNTIME_MANIFEST_CHANGED')
    manifest=json.loads(raw)
    files={str(p.relative_to(RUNTIME))for p in RUNTIME.rglob('*')if p.is_file()}
    if files!=set(manifest)|{'runtime-file-manifest.json','runtime-receipt.json'}:raise ValueError('RUNTIME_FILE_SET_CHANGED')
    for name,expected in manifest.items():
        path=RUNTIME/name
        if path.resolve()!=path or not path.is_relative_to(RUNTIME):raise ValueError('RUNTIME_LINK_CHANGED')
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode)or info.st_uid!=os.getuid()or info.st_mode&0o077:raise ValueError('RUNTIME_FILE_PRIVACY_CHANGED')
        if hashlib.sha256(path.read_bytes()).hexdigest()!=expected:raise ValueError('RUNTIME_BYTES_CHANGED')
    source=hashlib.sha256((RUNTIME/'erp_channel_client.py').read_bytes()).hexdigest()
    if source!='2809e133484a40bf44c27c573e534cd23218ed01edfb417253d157560108dc55':raise ValueError('FIXED_CLIENT_CHANGED')
    receipt=json.loads((BASE/'control-bootstrap.receipt.json').read_text())
    if receipt.get('receiver_public_sha256')!=EXPECTED_RECEIVER or receipt.get('ciphertext_sha256')!=EXPECTED_CIPHER:raise ValueError('BOOTSTRAP_PROVENANCE_CHANGED')
    print(json.dumps({'native_runtime_verified':True,'runtime_tree_manifest_sha256':sys.argv[1],
        'fixed_client_sha256':source,'private_files_verified':len(manifest)},sort_keys=True))


if __name__=='__main__':
    try:main()
    except Exception as error:
        print(json.dumps({'native_runtime_verified':False,'error_type':type(error).__name__}))
        raise SystemExit(77)
