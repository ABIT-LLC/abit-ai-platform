#!/usr/bin/env python3
"""Read-only verification of ABIT-ORCH-21 exact candidate bytes and live preimages."""
from __future__ import annotations
import argparse, hashlib, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PKG = pathlib.Path(__file__).resolve().parent
SRC = ROOT / 'backend' / 'open_webui'

def sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--live-runtime', type=pathlib.Path)
    ap.add_argument('--manifest', type=pathlib.Path, default=PKG/'release-manifest.json')
    ap.add_argument('--source-root', type=pathlib.Path, default=SRC)
    args = ap.parse_args()
    manifest_path = args.manifest.resolve(strict=True)
    package = manifest_path.parent
    source_root = args.source_root.resolve(strict=True)
    m = json.loads(manifest_path.read_text())
    if m.get('schema_version') != 2:
        raise SystemExit('unsupported release manifest schema')
    if args.live_runtime and pathlib.Path(m['runtime_root']).resolve(strict=True) != args.live_runtime.resolve(strict=True):
        raise SystemExit('live runtime differs from manifest runtime root')
    seen=set(); counts={'replace':0,'create':0,'delete':0}
    for row in m['files']:
        rel=row['path']
        if rel in seen: raise SystemExit('duplicate manifest path: '+rel)
        seen.add(rel)
        live=(args.live_runtime/rel) if args.live_runtime else None
        pre=(package/'preimages'/rel)
        if row['operation']=='replace':
            source=source_root/rel
            if not source.is_file() or sha(source)!=row['candidate_sha256']:
                raise SystemExit('candidate hash mismatch: '+rel)
            if not pre.is_file() or sha(pre)!=row['before_sha256']:
                raise SystemExit('rollback preimage mismatch: '+rel)
            if args.live_runtime and (not live.is_file() or sha(live)!=row['before_sha256']):
                raise SystemExit('live replacement preimage drift: '+rel)
        elif row['operation']=='create':
            source=source_root/rel
            if not source.is_file() or sha(source)!=row['candidate_sha256']:
                raise SystemExit('new candidate hash mismatch: '+rel)
            if pre.exists() or row.get('before_sha256') is not None:
                raise SystemExit('new file unexpectedly has a preimage: '+rel)
            if args.live_runtime and live.exists():
                raise SystemExit('new file already exists live: '+rel)
        elif row['operation']=='delete':
            if pre.is_file() is False or sha(pre)!=row['before_sha256']:
                raise SystemExit('delete rollback preimage mismatch: '+rel)
            if args.live_runtime and (not live.is_file() or sha(live)!=row['before_sha256']):
                raise SystemExit('live deletion preimage drift: '+rel)
            if (source_root/rel).exists():
                raise SystemExit('deleted runtime source still exists: '+rel)
        else:
            raise SystemExit('unsupported file operation: '+str(row['operation']))
        counts[row['operation']]+=1
    for row in m.get('expected_absence',[]):
        if row['expected']!='absent': raise SystemExit('unknown absence expectation')
        if args.live_runtime and (args.live_runtime/row['path']).exists():
            raise SystemExit('expected-absent runtime path exists: '+row['path'])
        if (source_root/row['path']).exists(): raise SystemExit('retired Codex module remains in active source: '+row['path'])
    lineage=m.get('preserved_runtime_lineage',{}).get('modules',[])
    if args.live_runtime:
        for row in lineage:
            path=args.live_runtime/row['path']
            if not path.is_file() or sha(path)!=row['sha256']:
                raise SystemExit('preserved live lineage drift: '+row['path'])
    if args.live_runtime:
        from release_controller import ManifestFileApplier
        ManifestFileApplier(m, source_root, package).validate_plan()
    print(json.dumps({'ok':True,'manifest_sha256':sha(manifest_path),
                      'release_id':m.get('release_id'),'source_head':m.get('worktree',{}).get('head'),
                      'operations':counts,'expected_absence':len(m.get('expected_absence',[])),
                      'preserved_lineage':len(lineage),'live_checked':bool(args.live_runtime),
                      'ready_for_production':m.get('ready_for_production')},sort_keys=True))
    return 0

if __name__=='__main__':
    sys.exit(main())
