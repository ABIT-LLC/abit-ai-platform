"""Pinned planning snapshots, GitHub delivery and independent PR observation.

No model-selected URL, credential, branch, commit, shell or Git configuration.
Every remote mutation has a durable intent first. An unknown acknowledgment is
GET-only until the exact original object is positively found; it is never
permission to repeat a POST. Draft PRs remain unmerged and unapproved.
"""

from __future__ import annotations

import base64
import asyncio
import ctypes
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import time
from urllib.parse import quote, urlsplit

import httpx

from open_webui.utils import agentic_governance as ledger
from open_webui.utils.agentic_bridge import canonical, digest, packet_digest
from open_webui.utils.agentic_artifacts import artifact_directory, local_bytes
from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable, _open_dir
from open_webui.utils.agentic_project_profiles import ProfileUnavailable, resolve_repository_profile

TOKEN_FILE = Path('/var/lib/abit-ai-agentic-gateway/github-token')
SHA = re.compile(r'[a-f0-9]{40}')
REPO = re.compile(r'https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)')
BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,100}')
MAX_FILE = 2_000_000
MAX_FILES = 2000
MAX_CHANGED = 200


class RemoteUnknown(Exception):
    """Original remote intent may exist. Only its deterministic GET is safe."""


def git_hash(kind, data):
    return hashlib.sha1(
        kind.encode() + b' ' + str(len(data)).encode() + b'\0' + data, usedforsecurity=False
    ).hexdigest()


def _excluded(parts):
    from open_webui.utils.agentic_gateway_operations import _private_path_part

    return any(p in {'.git', '.ssh', '.codex'} or _private_path_part(p) for p in parts)


def snapshot_workspace(row, packet, config):
    """Internal bytes plus a deterministic manifest; never return contents to a model."""
    from open_webui.utils.agentic_gateway_operations import _workspace

    root, profile = _workspace(row, packet, config)
    return _snapshot_at_root(root, profile)


def _snapshot_at_root(root, profile):
    from open_webui.utils.agentic_gateway_operations import _path, _parent, _read

    allowed = profile.get('allowed_paths')
    if not isinstance(allowed, list) or not allowed or len(allowed) > 100:
        raise CapabilityUnavailable('Repository delivery needs bounded approved source paths')
    contents, entries, total = {}, {}, 0

    def visit(relative):
        nonlocal total
        if _excluded(PurePosixPath(relative).parts):
            return
        path = _path({'path': relative}, profile)
        parent = _parent(root, path)
        try:
            try:
                before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return  # The remote base comparison records actual deletions.
            if stat.S_ISLNK(before.st_mode):
                raise ValueError('Delivery source cannot include a symlink')
            if stat.S_ISDIR(before.st_mode):
                folder = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    names = os.listdir(folder)
                finally:
                    os.close(folder)
                if len(names) > MAX_FILES:
                    raise ValueError('Delivery source directory exceeds its bound')
                for name in sorted(names):
                    visit(str(path / name))
                return
            if before.st_nlink != 1:
                raise ValueError('Delivery source cannot include hard-linked files')
            data, info = _read(parent, path.name)
            after = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (before.st_ino, before.st_mtime_ns, before.st_size) != (info.st_ino, info.st_mtime_ns, info.st_size) or (
                info.st_ino,
                info.st_mtime_ns,
                info.st_size,
            ) != (after.st_ino, after.st_mtime_ns, after.st_size):
                raise ValueError('Delivery source changed during its snapshot')
        finally:
            os.close(parent)
        relative = str(path)
        if relative not in entries:
            total += len(data)
        if len(entries) >= MAX_FILES or total > 64_000_000:
            raise ValueError('Complete delivery source snapshot exceeds its bound')
        contents[relative] = data
        entries[relative] = {
            'path': relative,
            'sha256': hashlib.sha256(data).hexdigest(),
            'git_blob_sha1': git_hash('blob', data),
            'mode': '100755' if info.st_mode & 0o111 else '100644',
            'bytes': len(data),
        }

    for relative in allowed:
        if not isinstance(relative, str):
            raise ValueError('Invalid approved source path')
        visit(relative)
    manifest = [entries[name] for name in sorted(entries)]
    return {'sha256': digest(manifest), 'manifest': manifest, 'contents': contents}


def _token():
    folder = _open_dir(TOKEN_FILE.parent)
    try:
        fd = os.open(TOKEN_FILE.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=folder)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 512 or info.st_mode & 0o027:
                raise CapabilityUnavailable('Protected repository credential is unavailable')
            value = os.read(fd, 513).decode('ascii').strip()
        finally:
            os.close(fd)
    finally:
        os.close(folder)
    if len(value) < 32:
        raise CapabilityUnavailable('Protected repository credential is unavailable')
    return value


class GitHubClient:
    def __init__(self, token, repository, *, _test_base=None):
        match = REPO.fullmatch(repository)
        if not match:
            raise ValueError('The approved repository must be an exact GitHub repository URL')
        self.repo = match.group(1) + '/' + match.group(2).removesuffix('.git')
        self.use_operator_cache = _test_base is None
        base = 'https://api.github.com'
        if _test_base is not None:
            parsed = urlsplit(_test_base)
            if (
                parsed.scheme != 'http'
                or parsed.hostname != '127.0.0.1'
                or not parsed.port
                or parsed.path
                or parsed.query
                or parsed.fragment
                or parsed.username
            ):
                raise ValueError('Controlled test transport must use its owned loopback server')
            base = _test_base
        self.http = httpx.AsyncClient(
            base_url=base,
            timeout=20,
            follow_redirects=False,
            trust_env=False,
            headers={
                'Authorization': 'Bearer ' + token,
                'Accept': 'application/vnd.github+json',
                'X-GitHub-Api-Version': '2026-03-10',
            },
        )

    async def request(self, method, suffix, body=None):
        if method not in {'GET', 'POST'} or not suffix.startswith('/') or '://' in suffix or '\\' in suffix:
            raise ValueError('Unsupported fixed repository request')
        try:
            if self.use_operator_cache and method == 'GET' and re.fullmatch(r'/git/blobs/[a-f0-9]{40}', suffix):
                from open_webui.utils.agentic_repository_cache import object_bytes
                cached = object_bytes(self.repo, suffix.rsplit('/', 1)[1])
                if cached is not None:
                    return {'sha': suffix.rsplit('/', 1)[1], 'encoding': 'base64',
                            'content': base64.b64encode(cached).decode()}
            response = await self.http.request(method, '/repos/' + self.repo + suffix, json=body)
            if method == 'GET' and response.status_code == 404:
                return None
            if response.status_code not in ({200} if method == 'GET' else {201}):
                raise RemoteUnknown('GitHub original request is unconfirmed; reconcile its exact object')
            if len(response.content) > 8_000_000:
                raise RemoteUnknown('GitHub response exceeds the complete snapshot bound')
            return response.json()
        except (httpx.HTTPError, ValueError):
            raise RemoteUnknown('GitHub original response is unavailable; no automatic write retry') from None

    async def close(self):
        await self.http.aclose()


def github_client(repository):
    return GitHubClient(_token(), repository)


@contextmanager
def _db(db_path=None):
    with ledger.connect(db_path) as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS governance_developer_delivery(
            invocation_id TEXT PRIMARY KEY,project_id TEXT NOT NULL,task_id TEXT NOT NULL,
            input_json TEXT NOT NULL,state TEXT NOT NULL,result_json TEXT,created_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS governance_delivery_step(
            invocation_id TEXT NOT NULL,step_key TEXT NOT NULL,request_json TEXT NOT NULL,
            state TEXT NOT NULL,result_json TEXT,PRIMARY KEY(invocation_id,step_key));
          CREATE TABLE IF NOT EXISTS governance_qa_delivery(
            invocation_id TEXT PRIMARY KEY,packet_sha256 TEXT NOT NULL,delivery_sha256 TEXT NOT NULL,
            snapshot_sha256 TEXT NOT NULL,facts_json TEXT NOT NULL,created_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS governance_repository_workspace(
            invocation_id TEXT PRIMARY KEY,scope_json TEXT NOT NULL,state TEXT NOT NULL,
            manifest_json TEXT,config_sha256 TEXT NOT NULL,snapshot_sha256 TEXT,
            created_at INTEGER NOT NULL);''')
        yield db


def _repository_profile(row, packet, config):
    if row['target_role'] not in {'solution_architect', 'project_manager', 'developer', 'qa'}:
        raise CapabilityUnavailable('This role has no repository bootstrap capability')
    try:
        profile, _ = resolve_repository_profile(config, row['erp_project'], packet['repository'], packet['environment'])
    except ProfileUnavailable as error:
        raise CapabilityUnavailable(str(error)) from None
    return profile


def _safe_workspace_root(profile):
    base = Path(profile.get('workspace_root', ''))
    if not base.is_absolute() or not str(base).startswith('/srv/abit-dev-linux/') or '..' in base.parts:
        raise CapabilityUnavailable('Repository bootstrap root is not approved')
    return base


def _workspace_target(row, profile):
    if any(
        not isinstance(row.get(k), str)
        or not re.fullmatch(r'[A-Za-z0-9_:@+\-.]{1,160}', row[k])
        or row[k] in {'.', '..'}
        for k in ('erp_task', 'invocation_id')
    ):
        raise ValueError('Invalid server-owned workspace identity')
    return _safe_workspace_root(profile) / row['erp_task'] / row['invocation_id'] / 'repository'


def _workspace_scope(row, packet, profile, commit):
    return {
        'invocation_id': row['invocation_id'],
        'project_id': row['erp_project'],
        'task_id': row['erp_task'],
        'role': row['target_role'],
        'repository': packet['repository'],
        'environment': packet['environment'],
        'commit': commit,
        'profile_sha256': digest(profile),
    }


def _workspace_config(repository):
    if not REPO.fullmatch(repository):
        raise ValueError('Invalid approved repository')
    return (
        '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = ' + repository + '\n'
    ).encode()


def workspace_receipt(row, packet, config, db_path=None, *, include_source_manifest=False):
    """Read-only server provenance for _workspace, not a model-selected config hash."""
    profile = _repository_profile(row, packet, config)
    root = _workspace_target(row, profile)
    with _db(db_path) as db:
        saved = db.execute(
            "SELECT * FROM governance_repository_workspace WHERE invocation_id=? AND state='completed'",
            (row['invocation_id'],),
        ).fetchone()
    if not saved:
        raise CapabilityUnavailable('Original repository workspace has not been prepared')
    scope = json.loads(saved['scope_json'])
    commit = (
        packet.get('implementation_delivery', {}).get('head_commit')
        if row['target_role'] == 'qa'
        else profile.get('base_commit')
    )
    if scope != _workspace_scope(row, packet, profile, commit):
        raise ValueError('Original workspace scope or approved baseline changed')
    directory = _open_dir(root / '.git')
    try:
        fd = os.open('config', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 32768:
                raise ValueError('Invalid prepared Git metadata')
            data = os.read(fd, 32769)
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    if hashlib.sha256(data).hexdigest() != saved['config_sha256'] or data != _workspace_config(packet['repository']):
        raise ValueError('Original server-created Git configuration changed')
    result = {
        **scope,
        'config_sha256': saved['config_sha256'],
        'snapshot_sha256': saved['snapshot_sha256'],
        'workspace_root': str(root),
        'api_materialized_checkout': True,
    }
    if row['target_role'] in {'solution_architect', 'project_manager'}:
        from open_webui.utils.agentic_gateway_operations import _repository_view

        manifest = json.loads(saved['manifest_json'])
        actual = _snapshot_at_root(root, _repository_view(row, profile))
        if actual['manifest'] != manifest or actual['sha256'] != saved['snapshot_sha256']:
            raise ValueError('Planning repository snapshot changed after its approved base was prepared')
        result.update(read_only_source=True, file_count=len(manifest))
        if include_source_manifest:
            result['_source_manifest'] = manifest
    return result


def _install_directory(parent, source, destination):
    """Linux atomic NOREPLACE; never overwrite an existing human/other job tree."""
    fd = _open_dir(parent)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        rename = getattr(libc, 'renameat2', None)
        if rename is None:
            raise CapabilityUnavailable('Atomic no-replace workspace installation is unavailable')
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        if rename(fd, source.encode(), fd, destination.encode(), 1) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        os.fsync(fd)
    finally:
        os.close(fd)


async def prepare_workspace(args, *, row, packet, config, db_path=None, **kwargs):
    if args != {}:
        raise ValueError('Repository preparation accepts no caller-selected source or path')
    profile = _repository_profile(row, packet, config)
    root = _workspace_target(row, profile)
    from open_webui.utils.agentic_gateway_operations import _repository_view

    view = _repository_view(row, profile)
    source_paths, test_paths = view.get('allowed_paths'), view.get('test_paths', [])
    if not isinstance(source_paths, list) or not isinstance(test_paths, list):
        raise CapabilityUnavailable('Approved workspace paths must be explicit lists')
    requested = source_paths + test_paths
    if not requested or len(requested) > 200 or any(not isinstance(p, str) for p in requested):
        raise CapabilityUnavailable('Workspace preparation needs bounded approved source/test paths')
    from open_webui.utils.agentic_gateway_operations import _path

    for path in requested:
        if not _excluded(PurePosixPath(path).parts):
            _path({'path': path}, {'allowed_paths': requested})
    client = github_client(packet['repository'])
    stage = None
    try:
        if row['target_role'] != 'qa':
            if (
                not isinstance(profile.get('base_branch'), str)
                or not BRANCH.fullmatch(profile['base_branch'])
                or '..' in profile['base_branch']
                or not SHA.fullmatch(profile.get('base_commit', ''))
            ):
                raise CapabilityUnavailable('Repository bootstrap needs a fixed approved base branch/commit')
            commit = profile['base_commit']
            _, leaves = await _base(client, profile)
        else:
            value = packet.get('implementation_delivery')
            from open_webui.utils.agentic_contracts.developer_delivery import validate_delivery

            if validate_delivery(value, packet['repository']):
                raise ValueError('QA bootstrap needs its exact Developer delivery')
            commit = value['head_commit']
            pr = await client.request('GET', '/pulls/' + value['pull_request_url'].rsplit('/', 1)[1])
            owner, repo = REPO.fullmatch(packet['repository']).groups()
            full = owner + '/' + repo.removesuffix('.git')
            if (
                not pr
                or pr.get('head', {}).get('sha') != commit
                or pr.get('head', {}).get('repo', {}).get('full_name') != full
                or pr.get('base', {}).get('repo', {}).get('full_name') != full
                or pr.get('base', {}).get('sha') != value['base_commit']
                or pr.get('html_url') != value['pull_request_url']
                or pr.get('state') != 'open'
            ):
                raise ValueError('QA bootstrap PR head/base no longer matches the implementation')
            obj = await client.request('GET', '/git/commits/' + commit)
            if not obj or obj.get('sha') != commit or not SHA.fullmatch(obj.get('tree', {}).get('sha', '')):
                raise ValueError('QA bootstrap commit did not verify')
            leaves = await _read_tree(client, obj['tree']['sha'])
        selected = {
            p: v
            for p, v in leaves.items()
            if not _excluded(PurePosixPath(p).parts)
            and any(p == x or p.startswith(x.rstrip('/') + '/') for x in requested)
        }
        if len(selected) > MAX_FILES or any(
            v['type'] != 'blob' or v['mode'] not in {'100644', '100755'} for v in selected.values()
        ):
            raise ValueError('Bootstrap source is too large or contains unsupported link/submodule entries')
        scope = _workspace_scope(row, packet, profile, commit)
        cfg = _workspace_config(packet['repository'])
        cfgsha = hashlib.sha256(cfg).hexdigest()
        with _db(db_path) as db:
            db.execute('BEGIN IMMEDIATE')
            old = db.execute(
                'SELECT * FROM governance_repository_workspace WHERE invocation_id=?', (row['invocation_id'],)
            ).fetchone()
            if old:
                if old['scope_json'] != canonical(scope) or old['config_sha256'] != cfgsha:
                    raise ValueError('Original bootstrap inputs are immutable')
                if old['state'] == 'completed':
                    db.commit()
                    return workspace_receipt(row, packet, config, db_path)
            else:
                if root.exists() or root.is_symlink():
                    raise ValueError('An existing workspace without original server provenance cannot be adopted')
                db.execute(
                    'INSERT INTO governance_repository_workspace VALUES(?,?,?,NULL,?,NULL,?)',
                    (row['invocation_id'], canonical(scope), 'preparing', cfgsha, int(time.time())),
                )
            db.commit()
        if root.exists() or root.is_symlink():
            if old is None or old['state'] != 'files_ready' or not old['manifest_json']:
                raise ValueError('Uncertain workspace installation needs exact original file provenance')
            current = _snapshot_at_root(root, {**profile, 'allowed_paths': requested})
            if current['manifest'] != json.loads(old['manifest_json']):
                raise ValueError('Original installed workspace bytes changed')
            with _db(db_path) as db:
                db.execute(
                    "UPDATE governance_repository_workspace SET state='completed' WHERE invocation_id=? AND state='files_ready'",
                    (row['invocation_id'],),
                )
                db.commit()
            return workspace_receipt(row, packet, config, db_path)
        # Open every existing/new ancestor without following links.
        base = _safe_workspace_root(profile)
        from open_webui.utils.agentic_artifacts import ensure_directory

        ensure_directory(base)
        for parent in (base / row['erp_task'], base / row['erp_task'] / row['invocation_id']):
            pfd = _open_dir(parent.parent)
            try:
                try:
                    os.mkdir(parent.name, 0o700, dir_fd=pfd)
                except FileExistsError:
                    pass
            finally:
                os.close(pfd)
            check = _open_dir(parent)
            os.close(check)
        stage = root.parent / ('.prepare-' + secrets.token_hex(16))
        stage.mkdir(mode=0o700)
        for path in requested:
            if _excluded(PurePosixPath(path).parts):
                continue
            directory = PurePosixPath(path).parent
            (stage / directory).mkdir(parents=True, exist_ok=True, mode=0o700)
            if path not in leaves and not PurePosixPath(path).suffix:
                (stage / path).mkdir(parents=True, exist_ok=True, mode=0o700)
        semaphore = asyncio.Semaphore(8)
        total = 0

        async def download(path, item):
            nonlocal total
            async with semaphore:
                result = await client.request('GET', '/git/blobs/' + item['sha'])
                if not result or result.get('sha') != item['sha'] or result.get('encoding') != 'base64':
                    raise ValueError('Bootstrap blob identity did not verify')
                data = base64.b64decode(result.get('content', '').replace('\n', ''), validate=True)
                if len(data) > MAX_FILE or git_hash('blob', data) != item['sha']:
                    raise ValueError('Bootstrap source bytes exceed their bound or Git hash')
                total += len(data)
                if total > 64_000_000:
                    raise ValueError('Bootstrap source exceeds its 64MB bound')
                destination = stage / PurePosixPath(path)
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with destination.open('xb') as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                destination.chmod(0o700 if item['mode'] == '100755' else 0o600)

        tasks = [asyncio.create_task(download(path, item)) for path, item in selected.items()]
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), 50)
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        (stage / '.git').mkdir(mode=0o700)
        (stage / '.git/config').write_bytes(cfg)
        (stage / '.git/config').chmod(0o600)
        (stage / '.git/HEAD').write_text(commit + '\n')
        (stage / '.git/HEAD').chmod(0o600)
        source = _snapshot_at_root(stage, view)
        all_files = _snapshot_at_root(stage, {**profile, 'allowed_paths': requested})
        with _db(db_path) as db:
            db.execute(
                "UPDATE governance_repository_workspace SET state='files_ready',manifest_json=?,snapshot_sha256=? WHERE invocation_id=? AND state IN ('preparing','files_ready')",
                (canonical(all_files['manifest']), source['sha256'], row['invocation_id']),
            )
            db.commit()
        _install_directory(root.parent, stage.name, root.name)
        stage = None
        with _db(db_path) as db:
            db.execute(
                "UPDATE governance_repository_workspace SET state='completed' WHERE invocation_id=? AND state='files_ready'",
                (row['invocation_id'],),
            )
            db.commit()
        return workspace_receipt(row, packet, config, db_path)
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        await client.close()


def _profile(row, packet, config):
    from open_webui.utils.agentic_gateway_operations import _workspace

    _, p = _workspace(row, packet, config)
    if (
        not REPO.fullmatch(packet['repository'])
        or not isinstance(p.get('base_branch'), str)
        or not BRANCH.fullmatch(p['base_branch'])
        or '..' in p['base_branch']
        or not SHA.fullmatch(p.get('base_commit', ''))
    ):
        raise CapabilityUnavailable('Delivery requires the approved repository, base branch and full base commit')
    author = p.get('git_author')
    if (
        not isinstance(author, dict)
        or set(author) != {'name', 'email'}
        or not isinstance(author['name'], str)
        or not 1 <= len(author['name']) <= 100
        or any(c in author['name'] for c in '<>\r\n\0')
        or not isinstance(author['email'], str)
        or not re.fullmatch(r'[A-Za-z0-9_.+\-]+@[A-Za-z0-9.\-]+', author['email'])
    ):
        raise CapabilityUnavailable('Delivery requires a fixed server-approved commit author')
    return p


def _tests(call_ids, row, packet, profile, snapshot, config, db_path):
    if (
        not isinstance(call_ids, list)
        or not 1 <= len(call_ids) <= 100
        or any(not isinstance(x, str) or len(x) > 160 for x in call_ids)
        or len(set(call_ids)) != len(call_ids)
    ):
        raise ValueError('Delivery requires exact original test call IDs')
    expected = {x['id']: x for x in packet['acceptance_tests']}
    covered, runs, evidence, observations = set(), [], [], []
    mapping = profile.get('test_acceptance_ids') or {}
    with _db(db_path) as db:
        for cid in sorted(call_ids):
            found = db.execute(
                '''SELECT c.* FROM governance_gateway_call c
              JOIN governance_gateway_session s ON s.session_id=c.session_id
              WHERE s.invocation_id=? AND c.call_id=? AND c.operation='repository.test' AND c.state='completed' ''',
                (row['invocation_id'], cid),
            ).fetchall()
            if len(found) != 1:
                raise ValueError('Test receipt does not belong to this original implementation')
            result = json.loads(found[0]['result_json'])
            ids = mapping.get(result.get('test_id'))
            if (
                type(result.get('exit_code')) is not int
                or result['exit_code'] != 0
                or result.get('repository_snapshot_sha256') != snapshot['sha256']
                or result.get('sandbox') != 'bubblewrap-no-network-sanitized-copy'
                or not isinstance(ids, list)
                or not ids
                or len(ids) != len(set(ids))
                or not set(ids) <= set(expected)
            ):
                raise ValueError('Successful tests must cover the exact current implementation snapshot')
            if result.get('command') != canonical((profile.get('tests') or {}).get(result['test_id'])):
                raise ValueError('The observed test command is no longer approved for this test identity')
            ref = result.get('evidence') or {}
            name, data = local_bytes(artifact_directory(row, config), ref.get('uri', ''))
            if hashlib.sha256(data).hexdigest() != ref.get('sha256'):
                raise ValueError('Actual original test log bytes changed')
            log = json.loads(data)
            if any(
                log.get(k) != result.get(k)
                for k in ('test_id', 'exit_code', 'command', 'sandbox', 'repository_snapshot_sha256')
            ):
                raise ValueError('Original command receipt does not match its actual log bytes')
            for stream in ('stdout', 'stderr'):
                text = log.get(stream)
                sha = result.get(stream + '_sha256')
                if (
                    not isinstance(text, str)
                    or hashlib.sha256(text.encode()).hexdigest() != sha
                    or log.get(stream + '_sha256') != sha
                    or result.get(stream) != text[:4096]
                ):
                    raise ValueError('Original full test output does not match its observed digest and preview')
            ident = 'TEST-' + digest(cid)[:32]
            requirements = sorted({r for tid in ids for r in expected[tid]['requirement_ids']})
            evidence.append(
                {
                    'id': ident,
                    'kind': 'test_log',
                    'uri': 'artifact://' + name,
                    'sha256': ref['sha256'],
                    'requirement_ids': requirements,
                }
            )
            runs.append({'test_ids': ids, 'command': result['command'], 'exit_code': 0, 'log_evidence_id': ident})
            for tid in ids:
                if tid not in covered:
                    observations.append(
                        {
                            'test_id': tid,
                            'status': 'pass',
                            'observed': 'Server-registered test command exited 0 on snapshot ' + snapshot['sha256'],
                            'evidence_ids': [ident],
                        }
                    )
            covered.update(ids)
    if covered != set(expected):
        raise ValueError('Every Task acceptance test needs an actual successful command receipt')
    return {'test_runs': runs, 'evidence': evidence, 'test_results': observations}


async def _composed_tests(call_ids,row,packet,profile,snapshot,config,db_path,bridge):
    from copy import deepcopy
    from open_webui.utils.agentic_dependency_verification import policy,latest_dependencies
    from open_webui.utils.agentic_contracts.dependency_verification import required_mappings
    mapped=required_mappings(packet,policy(packet,config))
    repository_packet=deepcopy(packet)
    physical_ids={item['acceptance_id'] for item in mapped}
    repository_packet['acceptance_tests']=[test for test in packet['acceptance_tests'] if test['id'] not in physical_ids]
    if not repository_packet['acceptance_tests']:
        raise ValueError('Developer still needs actual repository command acceptance and a real PR')
    tested=_tests(call_ids,row,repository_packet,profile,snapshot,config,db_path)
    if mapped:
        dependency=await latest_dependencies(row,packet,config,db_path,bridge=bridge)
        tested={**tested,'dependency_verifications':dependency['dependency_verifications'],
                'evidence':tested['evidence']+dependency['evidence'],'test_results':tested['test_results']+dependency['test_results']}
    return tested


def _tree_hash(leaves):
    root = {}
    for path, item in leaves.items():
        parts = PurePosixPath(path).parts
        if (
            not parts
            or str(PurePosixPath(path)) != path
            or any(p in {'.', '..'} for p in parts)
            or path.startswith('/')
        ):
            raise ValueError('Unsafe remote Git tree path')
        node = root
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict) or isinstance(child.get('sha'), str):
                raise ValueError('Conflicting remote Git tree paths')
            node = child
        node[parts[-1]] = item

    def encode(node):
        rows = []
        for name, value in node.items():
            directory = not isinstance(value.get('sha'), str)
            mode, sha = ('40000', encode(value)) if directory else (value['mode'], value['sha'])
            rows.append(
                (
                    (name + ('/' if directory else '')).encode(),
                    mode.encode() + b' ' + name.encode() + b'\0' + bytes.fromhex(sha),
                )
            )
        return git_hash('tree', b''.join(value for _, value in sorted(rows)))

    return encode(root)


def _commit_hash(body):
    def person(value):
        stamp = int(datetime.fromisoformat(value['date'].replace('Z', '+00:00')).timestamp())
        return value['name'] + ' <' + value['email'] + '> ' + str(stamp) + ' +0000'

    text = 'tree ' + body['tree'] + '\n' + ''.join('parent ' + x + '\n' for x in body['parents'])
    text += 'author ' + person(body['author']) + '\ncommitter ' + person(body['committer']) + '\n\n' + body['message']
    return git_hash('commit', text.encode())


async def _base(client, profile):
    ref = await client.request('GET', '/git/ref/heads/' + quote(profile['base_branch'], safe=''))
    if not ref or ref.get('object', {}).get('sha') != profile['base_commit']:
        raise ValueError('Approved base branch no longer matches its pinned commit')
    commit = await client.request('GET', '/git/commits/' + profile['base_commit'])
    if not commit or commit.get('sha') != profile['base_commit']:
        raise ValueError('Approved base commit identity did not verify')
    tree = (commit or {}).get('tree', {}).get('sha')
    if not isinstance(tree, str) or not SHA.fullmatch(tree):
        raise ValueError('Approved base commit has no exact Git tree')
    return tree, await _read_tree(client, tree)


async def _read_tree(client, tree):
    result = await client.request('GET', '/git/trees/' + tree + '?recursive=1')
    if (
        not result
        or result.get('sha') != tree
        or result.get('truncated') is not False
        or not isinstance(result.get('tree'), list)
        or len(result['tree']) > 20000
    ):
        raise ValueError('A complete bounded base tree is required for delivery')
    leaves = {}
    for item in result['tree']:
        if item.get('type') == 'tree':
            continue
        if (
            item.get('type') not in {'blob', 'commit'}
            or item.get('mode') not in {'100644', '100755', '120000', '160000'}
            or not SHA.fullmatch(item.get('sha', ''))
            or item['path'] in leaves
        ):
            raise ValueError('Invalid or duplicate remote Git tree entry')
        leaves[item['path']] = {k: item[k] for k in ('sha', 'mode', 'type')}
    if _tree_hash(leaves) != tree:
        raise ValueError('Remote complete tree fingerprint did not verify')
    return leaves


async def _step(client, invocation, key, suffix, body, recover, validate, db_path):
    request = canonical({'path': suffix, 'body': body})
    with _db(db_path) as db:
        old = db.execute('SELECT * FROM governance_delivery_step WHERE invocation_id=? AND step_key=?',
                         (invocation, key)).fetchone()
    if old:
        if old['request_json'] != request:
            raise ValueError('Original delivery mutation is immutable')
        if old['state'] == 'completed':
            return json.loads(old['result_json'])
        raise RemoteUnknown('Original delivery mutation needs read-only reconciliation')
    # The gateway holds the Task lock. Reject revoked authority before creating
    # an uncertain intent for a remote request that has never been attempted.
    before_write = getattr(client, 'before_write', None)
    if before_write is not None:
        await before_write()
    with _db(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT * FROM governance_delivery_step WHERE invocation_id=? AND step_key=?',
                         (invocation, key)).fetchone()
        if old:
            if old['request_json'] != request:
                raise ValueError('Original delivery mutation is immutable')
            if old['state'] == 'completed':
                return json.loads(old['result_json'])
            raise RemoteUnknown('Original delivery mutation needs read-only reconciliation')
        db.execute('INSERT INTO governance_delivery_step VALUES(?,?,?,?,NULL)',
                   (invocation, key, request, 'uncertain'))
        db.commit()
    result = await client.request('POST', suffix, body)
    validate(result)
    with _db(db_path) as db:
        db.execute("UPDATE governance_delivery_step SET state='completed',result_json=? "
                   "WHERE invocation_id=? AND step_key=? AND state='uncertain'",
                   (canonical(result), invocation, key))
        db.commit()
    return result


def _sha_result(result, expected):
    if not isinstance(result, dict) or result.get('sha') != expected:
        raise RemoteUnknown('Original remote Git object hash did not verify')


async def _commit_result(client, result, body):
    expected = _commit_hash(body)
    sha = (result or {}).get('sha')
    if sha != expected:
        raise RemoteUnknown('COMMIT_CACHED_IDENTITY_MISMATCH')
    current = await client.request('GET', '/git/commits/' + expected)
    # GitHub's message presentation may omit exactly one terminal LF. The
    # immutable Git object hash still binds the complete original bytes.
    message = body['message']
    presentation = (current or {}).get('message')
    one_lf = (message.endswith('\n') and not message.endswith('\n\n')
              and presentation == message[:-1])
    if (not current or current.get('sha') != expected
            or current.get('tree', {}).get('sha') != body['tree']
            or [x.get('sha') for x in current.get('parents', [])] != body['parents']):
        raise RemoteUnknown('COMMIT_READBACK_IDENTITY_TREE_OR_PARENTS_MISMATCH')
    if presentation != message and not one_lf:
        raise RemoteUnknown('COMMIT_READBACK_MESSAGE_MISMATCH')
    return current


def _branch(row):
    return 'agov/' + re.sub('[^a-z0-9-]', '-', row['erp_task'].lower())[:50] + '-' + digest(row['invocation_id'])[:24]


def _pr_valid(pr, approved):
    owner, repo = REPO.fullmatch(approved['repository']).groups()
    repo = repo.removesuffix('.git')
    if (
        not isinstance(pr, dict)
        or type(pr.get('number')) is not int
        or pr['number'] < 1
        or pr.get('html_url') != approved['repository'].removesuffix('.git') + '/pull/' + str(pr['number'])
        or pr.get('head', {}).get('sha') != approved['head_commit']
        or pr.get('head', {}).get('ref') != approved['branch']
        or pr.get('base', {}).get('ref') != approved['base_branch']
        or pr.get('base', {}).get('sha') != approved['base_commit']
        or pr.get('head', {}).get('repo', {}).get('full_name') != owner + '/' + repo
        or pr.get('base', {}).get('repo', {}).get('full_name') != owner + '/' + repo
        or pr.get('draft') is not True
        or pr.get('state') != 'open'
    ):
        raise RemoteUnknown('Draft PR does not match this exact repository, branch and implementation head')
    return pr


async def _pipeline(client, original, row, packet, config, db_path):
    snapshot = snapshot_workspace(row, packet, config)
    if snapshot['sha256'] != original['snapshot_sha256']:
        raise ValueError('Implementation files changed after delivery was frozen')
    profile = _profile(row, packet, config)
    base_tree, leaves = await _base(client, profile)
    new = dict(leaves)
    changed = []
    allowed = profile['allowed_paths']
    for path, item in list(leaves.items()):
        if _excluded(PurePosixPath(path).parts):
            continue
        if any(path == x or path.startswith(x.rstrip('/') + '/') for x in allowed) and path not in snapshot['contents']:
            if item['type'] != 'blob' or item['mode'] == '120000':
                raise ValueError('Unsupported source deletion')
            changed.append({'path': path, 'mode': item['mode'], 'type': 'blob', 'sha': None})
            new.pop(path)
    for item in snapshot['manifest']:
        path = item['path']
        prior = leaves.get(path)
        value = {'mode': item['mode'], 'type': 'blob', 'sha': item['git_blob_sha1']}
        if prior == value:
            continue
        changed.append({'path': path, **value})
        new[path] = value
    if not 1 <= len(changed) <= MAX_CHANGED:
        raise ValueError('Delivery needs a bounded non-empty actual source diff')
    changed.sort(key=lambda x: x['path'])
    for item in changed:
        if item['sha'] is None:
            continue
        data = snapshot['contents'][item['path']]
        sha = item['sha']
        await _step(
            client,
            row['invocation_id'],
            'blob:' + sha,
            '/git/blobs',
            {'content': base64.b64encode(data).decode(), 'encoding': 'base64'},
            None,
            lambda r, s=sha: _sha_result(r, s),
            db_path,
        )
    tree_sha = _tree_hash(new)
    await _step(
        client,
        row['invocation_id'],
        'tree',
        '/git/trees',
        {'base_tree': base_tree, 'tree': changed},
        None,
        lambda r: _sha_result(r, tree_sha),
        db_path,
    )
    author = {**profile['git_author'], 'date': original['commit_date']}
    commit_body = {
        'message': 'ABIT governed implementation '
        + row['erp_task']
        + '\n\nInvocation: '
        + row['invocation_id']
        + '\nSnapshot: '
        + snapshot['sha256']
        + '\n',
        'tree': tree_sha,
        'parents': [profile['base_commit']],
        'author': author,
        'committer': author,
    }
    predicted = _commit_hash(commit_body)
    commit = await _step(
        client,
        row['invocation_id'],
        'commit',
        '/git/commits',
        commit_body,
        None,
        lambda r: _sha_result(r, predicted),
        db_path,
    )
    await _commit_result(client, commit, commit_body)
    branch = original['branch']
    head = commit['sha']

    def reference(result):
        if (
            not isinstance(result, dict)
            or result.get('ref') != 'refs/heads/' + branch
            or result.get('object', {}).get('sha') != head
        ):
            raise RemoteUnknown('Original feature branch does not match its implementation commit')

    await _step(
        client,
        row['invocation_id'],
        'reference',
        '/git/refs',
        {'ref': 'refs/heads/' + branch, 'sha': head},
        None,
        reference,
        db_path,
    )
    approved = {
        'repository': packet['repository'],
        'head_commit': head,
        'branch': branch,
        'base_branch': profile['base_branch'],
        'base_commit': profile['base_commit'],
    }
    body = {
        'title': '[AGOV] ' + row['erp_task'] + ' implementation',
        'head': branch,
        'base': profile['base_branch'],
        'draft': True,
        'body': 'Server-owned delivery for '
        + row['erp_task']
        + '.\n\nInvocation: '
        + row['invocation_id']
        + '\nSnapshot SHA256: '
        + snapshot['sha256']
        + '\nPacket SHA256: '
        + packet_digest(packet)
        + '\n',
        'maintainer_can_modify': False,
    }
    pr = await _step(
        client, row['invocation_id'], 'pull_request', '/pulls', body, None, lambda r: _pr_valid(r, approved), db_path
    )
    current = await client.request('GET', '/pulls/' + str(pr['number']))
    _pr_valid(current, approved)
    from open_webui.utils.agentic_gateway_operations import artifact_write
    from open_webui.utils.agentic_contracts.developer_delivery import delivery_manifest

    tested = original['tested']
    commit_id = 'COMMIT-' + digest(row['invocation_id'])[:32]
    delivery = {
        'repository': packet['repository'],
        'base_commit': profile['base_commit'],
        'head_commit': head,
        'pull_request_url': current['html_url'],
        'changed_paths': [x['path'] for x in changed],
        'commit_evidence_id': commit_id,
        'test_runs': tested['test_runs'],
    }
    if tested.get('dependency_verifications'):
        delivery['dependency_verifications']=tested['dependency_verifications']
    before_write = getattr(client, 'before_write', None)
    if before_write is not None:
        await before_write()
    manifest = await artifact_write(
        {
            'name': 'delivery-' + digest(row['invocation_id'])[:32] + '.json',
            'content_base64': base64.b64encode(canonical(delivery_manifest(delivery)).encode()).decode(),
        },
        row=row,
        config=config,
    )
    evidence = tested['evidence'] + [
        {
            'id': commit_id,
            'kind': 'commit',
            'uri': manifest['uri'],
            'sha256': manifest['sha256'],
            'requirement_ids': packet['requirement_ids'],
        }
    ]
    result = {
        'state': 'ready_for_review',
        'delivery': delivery,
        'evidence': evidence,
        'test_results': tested['test_results'],
        'repository_snapshot_sha256': snapshot['sha256'],
        'invocation_id': row['invocation_id'],
    }
    if before_write is not None:
        await before_write()
    with _db(db_path) as db:
        db.execute(
            "UPDATE governance_developer_delivery SET state='completed',result_json=? WHERE invocation_id=?",
            (canonical(result), row['invocation_id']),
        )
        db.commit()
    return result



# Continuation identity comes only from the server ledger and frozen publication chain.
def original_delivery(row, packet, config, db_path=None, *, db=None):
    if db is None:
        with _db(db_path) as connection:
            return original_delivery(row, packet, config, db_path, db=connection)
    from open_webui.utils import agentic_delivery_continuation as continuation

    current = db.execute('SELECT * FROM governance_invocation WHERE invocation_id=?',
                         (row['invocation_id'],)).fetchone()
    if (not current or row['target_role'] != 'developer'
            or any(current[k] != row.get(k) for k in
                   ('erp_project', 'erp_task', 'target_role', 'agent_id', 'automation_run_id'))
            or json.loads(current['work_packet']) != packet):
        raise ValueError('Delivery requires its exact server-loaded Developer packet')
    context = continuation.derive(row, packet, db=db, require_active=False)
    if context is not None:
        source, source_packet, saved, frozen = (
            context['origin'], context['origin_packet'], context['delivery'], context['input'])
        continuation.attachments(context, config)
        # An intermediate adopted receipt is never a new independent origin,
        # and its own immutable audit cannot silently disappear.
        for ancestor in context['nodes'][1:]:
            inherited = db.execute('SELECT input_json FROM governance_developer_delivery WHERE invocation_id=?',
                                   (ancestor['invocation_id'],)).fetchone()
            audit = db.execute('SELECT 1 FROM governance_event WHERE invocation_id=? AND kind=?',
                               (ancestor['invocation_id'], continuation.AUDIT_KIND)).fetchone()
            if audit or (inherited and continuation.KEY in json.loads(inherited['input_json'])):
                earlier = continuation.derive(ancestor, json.loads(ancestor['work_packet']), db=db, require_active=False)
                if earlier is None or (continuation.historical_receipt(db, earlier) is None
                                       and continuation.completed_receipt(db, earlier) is None):
                    raise ValueError('Intermediate delivery continuation lost its original receipt audit')
    else:
        saved = db.execute('SELECT * FROM governance_developer_delivery WHERE invocation_id=?',
                           (row['invocation_id'],)).fetchone()
        if not saved:
            return None
        source, source_packet, saved = dict(current), packet, dict(saved)
        frozen = json.loads(saved['input_json'])
    if (saved['project_id'] != row['erp_project'] or saved['task_id'] != row['erp_task']
            or saved['state'] not in {'prepared', 'pending_reconciliation', 'completed'}
            or frozen.get('packet_sha256') != packet_digest(source_packet)
            or frozen.get('profile_sha256') != digest(_repository_profile(source, source_packet, config))
            or _repository_profile(source, source_packet, config) != _repository_profile(row, packet, config)
            or frozen.get('branch') != _branch(source)):
        raise ValueError('Original frozen delivery profile, branch or scope changed')
    return {'row': source, 'packet': source_packet, 'saved': saved, 'frozen': frozen,
            'chain': context['core']['lineage'] if context else [], 'continuation': context}


def _prepare_continuation(owner, config, db_path):
    """Re-read original source and exact tested calls; no new test execution."""
    from open_webui.utils import agentic_delivery_continuation as continuation

    context = owner['continuation']
    if context is None:
        raise ValueError('Inherited delivery requires its exact server continuation')
    continuation.attachments(context, config)
    from open_webui.utils.agentic_dependency_verification import policy
    from open_webui.utils.agentic_contracts.dependency_verification import required_mappings
    if required_mappings(owner['packet'], policy(owner['packet'], config)):
        raise ValueError('Inherited repository delivery cannot substitute historical physical dependency proof')
    with _db(db_path) as db:
        calls, provenance = continuation.test_calls(db, context)
    source, packet, frozen = owner['row'], owner['packet'], owner['frozen']
    profile = _profile(source, packet, config)
    snapshot = snapshot_workspace(source, packet, config)
    if digest(profile) != frozen['profile_sha256'] or snapshot['sha256'] != frozen['snapshot_sha256']:
        raise ValueError('Original delivery policy, workspace or snapshot changed')
    tested = _tests(calls, source, packet, profile, snapshot, config, db_path)
    if tested != frozen['tested']:
        raise ValueError('Original tested command or acceptance evidence changed')
    return calls, provenance


def _continuation_evidence(row, owner, actual, config):
    """Revalidate both scopes without creating files or changing receipts."""
    for item in actual['evidence']:
        _, original = local_bytes(artifact_directory(owner['row'], config), item['uri'])
        _, current = local_bytes(artifact_directory(row, config), item['uri'])
        if original != current or hashlib.sha256(original).hexdigest() != item['sha256']:
            raise ValueError('Continuation evidence differs from its exact original bytes')


def _verified_continuation(row, packet, owner, config, db_path):
    from open_webui.utils import agentic_delivery_continuation as continuation

    calls, tests = _prepare_continuation(owner, config, db_path)
    if owner['saved']['state'] != 'completed':
        raise ValueError('Continuation readiness requires its completed original delivery')
    original = json.loads(owner['saved']['result_json'])
    expected, mapping = continuation.copied_evidence(owner['continuation'], original)
    with _db(db_path) as db:
        historical = continuation.historical_receipt(db, owner['continuation'])
        receipt = None if historical is not None else continuation.completed_receipt(db, owner['continuation'])
    if historical is not None:
        # This is the unchanged old call result, not a fabricated canonical
        # adoption. Source/tests and copied bytes are still revalidated now.
        if historical != {**original, 'invocation_id': row['invocation_id'],
                          'original_invocation_id': owner['row']['invocation_id']}:
            raise ValueError('Historical delivery cached response changed')
        _continuation_evidence(row, owner, historical, config)
        return historical
    if receipt is None:
        raise ValueError('Continuation readiness requires its atomic current receipt and original evidence audit')
    _, actual, audit = receipt
    if (actual != expected or audit.get('evidence_map') != mapping
            or audit.get('original_test_calls') != tests
            or audit.get('original_tests_reexecuted') is not False):
        raise ValueError('Continuation receipt no longer matches its original test and evidence provenance')
    _continuation_evidence(row, owner, actual, config)
    return actual


async def _verify_original_remote(owner, actual, config, db_path):
    """Observe the frozen completed commit/ref/PR again before a new import."""
    source, packet, frozen = owner['row'], owner['packet'], owner['frozen']
    with _db(db_path) as db:
        steps = {value['step_key']: dict(value) for value in db.execute(
            'SELECT * FROM governance_delivery_step WHERE invocation_id=?', (source['invocation_id'],))}
    if any(key not in steps or steps[key]['state'] != 'completed'
           for key in ('commit', 'reference', 'pull_request')):
        raise ValueError('Completed original delivery lacks its exact publication journals')
    commit_request = json.loads(steps['commit']['request_json'])
    reference_request = json.loads(steps['reference']['request_json'])
    pr_request = json.loads(steps['pull_request']['request_json'])
    commit = json.loads(steps['commit']['result_json'])
    pr = json.loads(steps['pull_request']['result_json'])
    profile = _profile(source, packet, config)
    approved = {'repository': packet['repository'], 'head_commit': actual['delivery']['head_commit'],
                'branch': frozen['branch'], 'base_branch': profile['base_branch'],
                'base_commit': profile['base_commit']}
    if (commit_request['path'] != '/git/commits' or reference_request != {
            'path': '/git/refs', 'body': {'ref': 'refs/heads/' + frozen['branch'], 'sha': approved['head_commit']}}
            or pr_request['path'] != '/pulls' or pr_request['body']['head'] != frozen['branch']
            or actual['invocation_id'] != source['invocation_id']
            or actual['repository_snapshot_sha256'] != frozen['snapshot_sha256']
            or actual['delivery']['test_runs'] != frozen['tested']['test_runs']):
        raise ValueError('Original completed publication provenance changed')
    _assert_observations(actual, frozen['tested'])
    client = github_client(packet['repository'])
    try:
        await _base(client, profile)
        await _commit_result(client, commit, commit_request['body'])
        reference = await client.request('GET', '/git/ref/heads/' + quote(frozen['branch'], safe=''))
        if (not reference or reference.get('ref') != 'refs/heads/' + frozen['branch']
                or reference.get('object', {}).get('sha') != approved['head_commit']):
            raise RemoteUnknown('Original completed branch no longer matches its frozen commit')
        current = await client.request('GET', '/pulls/' + str(pr['number']))
        _pr_valid(current, approved)
        if (current.get('body') != pr_request['body']['body']
                or current.get('title') != pr_request['body']['title']
                or current['html_url'] != actual['delivery']['pull_request_url']):
            raise ValueError('Original completed PR marker or identity changed')
    finally:
        await client.close()


async def _record_continuation(row, packet, owner, actual, config, db_path, *, check_authority):
    from open_webui.utils import agentic_delivery_continuation as continuation
    from open_webui.utils.agentic_gateway_operations import _store_artifact

    calls, tests = _prepare_continuation(owner, config, db_path)
    mapped, evidence_map = continuation.copied_evidence(owner['continuation'], actual)
    # A crash may leave an immutable exact file, but never a fabricated test call.
    for item in actual['evidence']:
        await check_authority()
        name, data = local_bytes(artifact_directory(owner['row'], config), item['uri'])
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('Original delivery evidence bytes changed')
        _store_artifact(name, data, row=row, config=config)
    await check_authority()
    _continuation_evidence(row, owner, actual, config)
    with ledger._transaction(db_path) as db:
        fresh = continuation.derive(row, packet, db=db, require_active=True)
        if (fresh is None or fresh['core'] != owner['continuation']['core']
                or fresh['delivery']['state'] != 'completed'
                or json.loads(fresh['delivery']['result_json']) != actual
                or continuation.test_calls(db, fresh) != (calls, tests)):
            raise ValueError('Original completed delivery changed before atomic continuation binding')
        return continuation.record_receipt(db, fresh, mapped, evidence_map, tests)


class _AuthorizedDeliveryClient:
    """The current lease authorizes each new intent, before it is persisted."""
    def __init__(self, client, check):
        self.client, self.check = client, check

    async def before_write(self):
        await self.check()

    async def request(self, method, suffix, body=None):
        return await self.client.request(method, suffix, body)

    async def close(self):
        await self.client.close()


async def _continuation_authority(check, row, packet):
    if not callable(check):
        raise CapabilityUnavailable('Delivery continuation needs current gateway authority')
    current, original = await check()
    if (any(current.get(k) != row.get(k) for k in
            ('invocation_id', 'erp_project', 'erp_task', 'target_role', 'agent_id',
             'automation_run_id', 'lease_token', 'lease_fence'))
            or original != packet):
        raise ValueError('Current delivery continuation authority changed')


def _continued_value(value, row, owner):
    return {**value, 'invocation_id': row['invocation_id'],
            'original_invocation_id': owner['row']['invocation_id']}


async def _resume_delivery(args, *, row, packet, config, owner, db_path, bridge, check_authority):
    from open_webui.utils import agentic_delivery_continuation as continuation

    async def guard():
        await _continuation_authority(check_authority, row, packet)
        with _db(db_path) as db:
            current = continuation.derive(row, packet, db=db, require_active=True)
        if current is None or current['core'] != owner['continuation']['core']:
            raise ValueError('Delivery continuation identity or policy changed before mutation')
        _prepare_continuation({**owner, 'continuation': current}, config, db_path)

    await guard()
    calls, _ = _prepare_continuation(owner, config, db_path)
    if args != {'test_call_ids': calls}:
        raise ValueError('Continuation must use only the server-returned original test call IDs')
    with _db(db_path) as db:
        historical = continuation.historical_receipt(db, owner['continuation'])
        saved = None if historical is not None else continuation.completed_receipt(db, owner['continuation'])
    if historical is not None or saved:
        return _verified_continuation(row, packet, owner, config, db_path)
    actual = await developer_deliver(
        args, row=owner['row'], packet=owner['packet'], config=config, bridge=bridge,
        db_path=db_path, _original=True, check_authority=guard)
    await guard()
    if actual.get('state') == 'ready_for_review':
        await _verify_original_remote(owner, actual, config, db_path)
        await guard()
        return await _record_continuation(
            row, packet, owner, actual, config, db_path, check_authority=guard)
    return _continued_value(actual, row, owner)


async def _continuation_status(row, packet, owner, config, db_path, check_authority):
    from open_webui.utils import agentic_delivery_continuation as continuation

    await _continuation_authority(check_authority, row, packet)
    with _db(db_path) as db:
        fresh = continuation.derive(row, packet, db=db, require_active=True)
        if fresh is None or fresh['core'] != owner['continuation']['core']:
            raise ValueError('Delivery continuation identity changed before status readback')
        historical = continuation.historical_receipt(db, fresh)
        saved = None if historical is not None else continuation.completed_receipt(db, fresh)
    calls, _ = _prepare_continuation(owner, config, db_path)
    if historical is not None or saved:
        return _verified_continuation(row, packet, owner, config, db_path)
    value = await reconcile_delivery(
        {}, row=owner['row'], packet=owner['packet'], config=config, db_path=db_path, _original=True)
    await _continuation_authority(check_authority, row, packet)
    # A completed original still needs the authorized WRITE operation to import
    # its bytes and atomically bind the current receipt. Status never does that.
    if value.get('state') == 'ready_for_review':
        value = {'state': 'reconciled', 'reason': 'Original delivery is complete; current evidence import is pending'}
    if value.get('state') == 'reconciled':
        value.update(next_operation='repository.deliver', arguments={'test_call_ids': calls})
    else:
        value.update(next_operation='repository.delivery_status', arguments={})
    return _continued_value(value, row, owner)


async def developer_deliver(args, *, row, packet, config, bridge=None, db_path=None, _original=False, **kwargs):
    if row['target_role'] != 'developer' or not isinstance(args, dict) or set(args) != {'test_call_ids'}:
        raise ValueError('Only the bound Developer can publish an exact tested implementation')
    if not _original:
        owner = original_delivery(row, packet, config, db_path)
        if owner and owner['row']['invocation_id'] != row['invocation_id']:
            return await _resume_delivery(args, row=row, packet=packet, config=config, owner=owner, db_path=db_path, bridge=bridge, check_authority=kwargs.get('check_authority'))
    profile = _profile(row, packet, config)
    snapshot = snapshot_workspace(row, packet, config)
    tested = await _composed_tests(args['test_call_ids'], row, packet, profile, snapshot, config, db_path, bridge)
    frozen = {
        'packet_sha256': packet_digest(packet),
        'profile_sha256': digest(profile),
        'snapshot_sha256': snapshot['sha256'],
        'tested': tested,
        'branch': _branch(row),
    }
    with _db(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute(
            'SELECT * FROM governance_developer_delivery WHERE invocation_id=?', (row['invocation_id'],)
        ).fetchone()
        if old:
            original = json.loads(old['input_json'])
            if any(original.get(k) != v for k, v in frozen.items()):
                raise ValueError('Original delivery inputs, tests and target are immutable')
            if old['state'] == 'completed':
                return json.loads(old['result_json'])
            pending = old['state'] == 'pending_reconciliation'
        else:
            original = {**frozen, 'commit_date': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
            db.execute(
                'INSERT INTO governance_developer_delivery VALUES(?,?,?,?,?,NULL,?)',
                (
                    row['invocation_id'],
                    row['erp_project'],
                    row['erp_task'],
                    canonical(original),
                    'prepared',
                    int(time.time()),
                ),
            )
            pending = False
        db.commit()
    if pending:
        return await reconcile_delivery({}, row=row, packet=packet, config=config, db_path=db_path, _original=True)
    client = github_client(packet['repository'])
    if callable(kwargs.get('check_authority')):
        client = _AuthorizedDeliveryClient(client, kwargs['check_authority'])
    try:
        return await _pipeline(client, original, row, packet, config, db_path)
    except RemoteUnknown as error:
        with _db(db_path) as db:
            db.execute(
                "UPDATE governance_developer_delivery SET state='pending_reconciliation' WHERE invocation_id=? AND state!='completed'",
                (row['invocation_id'],),
            )
            db.commit()
        return {
            'state': 'pending_reconciliation',
            'invocation_id': row['invocation_id'],
            'next_operation': 'repository.delivery_status',
            'reason': 'Original GitHub mutation is unconfirmed; only exact read-only reconciliation is allowed',
            'error_code': str(error) if re.fullmatch(r'[A-Z0-9_]{1,80}',str(error)) else 'ORIGINAL_REMOTE_OPERATION_UNCONFIRMED',
        }
    finally:
        await client.close()


async def reconcile_delivery(args, *, row, packet, config, db_path=None, _original=False, **kwargs):
    if args != {} or row['target_role'] != 'developer':
        raise ValueError('Only exact original delivery reconciliation is supported')
    if not _original:
        owner = original_delivery(row, packet, config, db_path)
        if owner and owner['row']['invocation_id'] != row['invocation_id']:
            return await _continuation_status(row, packet, owner, config, db_path, kwargs.get('check_authority'))
    with _db(db_path) as db:
        original = db.execute(
            'SELECT * FROM governance_developer_delivery WHERE invocation_id=?', (row['invocation_id'],)
        ).fetchone()
        steps = db.execute(
            "SELECT * FROM governance_delivery_step WHERE invocation_id=? AND state='uncertain'",
            (row['invocation_id'],),
        ).fetchall()
    if not original:
        raise ValueError('No original delivery exists')
    if original['state'] == 'completed':
        return json.loads(original['result_json'])
    frozen = json.loads(original['input_json'])
    if frozen['packet_sha256'] != packet_digest(packet) or frozen['profile_sha256'] != digest(
        _profile(row, packet, config)
    ):
        raise ValueError('Original delivery scope changed')
    client = github_client(packet['repository'])
    try:
        for step in steps:
            request = json.loads(step['request_json'])
            body = request['body']
            key = step['step_key']
            if key.startswith('blob:'):
                sha = key.split(':', 1)[1]
                result = await client.request('GET', '/git/blobs/' + sha)
                if result is None:
                    return {'state': 'pending_reconciliation', 'reason': 'Exact original blob is not yet visible'}
                _sha_result(result, sha)
                if base64.b64decode(result.get('content', '').replace('\n', ''), validate=True) != base64.b64decode(
                    body['content']
                ):
                    raise ValueError('Original blob bytes differ')
            elif key == 'tree':
                # Recompute the exact expected tree from the approved base and frozen source.
                snapshot = snapshot_workspace(row, packet, config)
                if snapshot['sha256'] != frozen['snapshot_sha256']:
                    raise ValueError('Frozen delivery source changed')
                _, leaves = await _base(client, _profile(row, packet, config))
                for item in body['tree']:
                    if item['sha'] is None:
                        leaves.pop(item['path'], None)
                    else:
                        leaves[item['path']] = {k: item[k] for k in ('sha', 'mode', 'type')}
                sha = _tree_hash(leaves)
                result = await client.request('GET', '/git/trees/' + sha)
                if result is None:
                    return {'state': 'pending_reconciliation', 'reason': 'Exact original tree is not yet visible'}
                _sha_result(result, sha)
            elif key == 'commit':
                sha = _commit_hash(body)
                result = await client.request('GET', '/git/commits/' + sha)
                if result is None:
                    return {'state': 'pending_reconciliation', 'reason': 'Exact original commit is not yet visible'}
                _sha_result(result, sha)
                await _commit_result(client, result, body)
            elif key == 'reference':
                result = await client.request(
                    'GET', '/git/ref/heads/' + quote(body['ref'][len('refs/heads/') :], safe='')
                )
                if result is None:
                    return {'state': 'pending_reconciliation', 'reason': 'Exact original branch is not yet visible'}
                if result.get('ref') != body['ref'] or result.get('object', {}).get('sha') != body['sha']:
                    raise ValueError('Original branch has conflicting content')
            elif key == 'pull_request':
                owner = REPO.fullmatch(packet['repository']).group(1)
                found = await client.request(
                    'GET',
                    '/pulls?state=all&head='
                    + quote(owner + ':' + body['head'], safe='')
                    + '&base='
                    + quote(body['base'], safe='')
                    + '&per_page=2',
                )
                if not found:
                    return {'state': 'pending_reconciliation', 'reason': 'Exact original PR is not yet visible'}
                if not isinstance(found, list) or len(found) != 1:
                    raise ValueError('Original PR reconciliation is ambiguous')
                with _db(db_path) as db:
                    commit = json.loads(
                        db.execute(
                            "SELECT result_json FROM governance_delivery_step WHERE invocation_id=? AND step_key='commit'",
                            (row['invocation_id'],),
                        ).fetchone()[0]
                    )
                result = _pr_valid(
                    found[0],
                    {
                        'repository': packet['repository'],
                        'head_commit': commit['sha'],
                        'branch': body['head'],
                        'base_branch': body['base'],
                        'base_commit': _profile(row, packet, config)['base_commit'],
                    },
                )
                if result.get('body') != body['body'] or result.get('title') != body['title']:
                    raise ValueError('Original PR marker changed')
            else:
                raise ValueError('Unsupported original mutation journal')
            with _db(db_path) as db:
                db.execute(
                    "UPDATE governance_delivery_step SET state='completed',result_json=? WHERE invocation_id=? AND step_key=? AND state='uncertain'",
                    (canonical(result), row['invocation_id'], key),
                )
                db.commit()
        with _db(db_path) as db:
            db.execute(
                "UPDATE governance_developer_delivery SET state='prepared' WHERE invocation_id=? AND state='pending_reconciliation'",
                (row['invocation_id'],),
            )
            db.commit()
        return {
            'state': 'reconciled',
            'invocation_id': row['invocation_id'],
            'next_operation': 'repository.deliver',
            'arguments': {'test_call_ids': _frozen_test_calls(row, frozen, db_path)},
            'reason': 'Only original read receipts recorded; no new remote mutation executed',
        }
    finally:
        await client.close()


def _frozen_test_calls(row, frozen, db_path):
    from open_webui.utils.agentic_delivery_continuation import test_calls
    with _db(db_path) as db:
        return test_calls(db, {'origin': row, 'input': frozen})[0]


def _latest_test_calls(row, profile, db_path):
    latest = {}
    with _db(db_path) as db:
        rows = db.execute(
            '''SELECT c.call_id,c.result_json FROM governance_gateway_call c
          JOIN governance_gateway_session s ON s.session_id=c.session_id WHERE s.invocation_id=?
          AND c.operation='repository.test' AND c.state='completed' ORDER BY c.updated_at DESC,c.rowid DESC''',
            (row['invocation_id'],),
        ).fetchall()
    for found in rows:
        value = json.loads(found['result_json'])
        test = value.get('test_id')
        if test in (profile.get('test_acceptance_ids') or {}) and test not in latest:
            latest[test] = found['call_id']
    return sorted(latest.values())


def _source_matches_head(snapshot, leaves, profile):
    expected = {
        name: entry
        for name, entry in leaves.items()
        if not _excluded(PurePosixPath(name).parts)
        and any(name == x or name.startswith(x.rstrip('/') + '/') for x in profile['allowed_paths'])
    }
    actual = {entry['path']: entry for entry in snapshot['manifest']}
    if set(expected) != set(actual):
        raise ValueError('QA working source differs from the actual implementation PR head')
    for name, item in actual.items():
        if expected[name] != {'sha': item['git_blob_sha1'], 'mode': item['mode'], 'type': 'blob'}:
            raise ValueError('QA tests are not inspecting the exact implementation PR head bytes')


async def qa_verify_delivery(args, *, row, packet, config, db_path=None, bridge=None, **kwargs):
    if args != {} or row['target_role'] != 'qa':
        raise ValueError('Only independent QA can inspect the implementation PR head')
    value = packet.get('implementation_delivery')
    from open_webui.utils.agentic_contracts.developer_delivery import validate_delivery, delivery_digest

    if validate_delivery(value, packet['repository']):
        raise ValueError('QA requires the exact original Developer delivery')
    # QA keeps its own head/source/tests gate and also revalidates any inherited
    # implementation receipt; Developer observations cannot stand in for QA.
    from open_webui.utils.agentic_executor import implementation_source
    source = implementation_source(row, packet, db_path)
    if source['target_role'] == 'developer':
        source_packet = json.loads(source['work_packet'])
        owner = original_delivery(source, source_packet, config, db_path)
        if owner and owner['continuation'] is not None:
            verified = _verified_continuation(source, source_packet, owner, config, db_path)
            if verified['delivery'] != value:
                raise ValueError('QA implementation differs from the exact continued original delivery')
    number = value['pull_request_url'].rsplit('/', 1)[1]
    client = github_client(packet['repository'])
    try:
        pr = await client.request('GET', '/pulls/' + number)
        owner, repo = REPO.fullmatch(packet['repository']).groups()
        repo = repo.removesuffix('.git')
        if (
            not pr
            or pr.get('head', {}).get('sha') != value['head_commit']
            or pr.get('head', {}).get('repo', {}).get('full_name') != owner + '/' + repo
            or pr.get('base', {}).get('repo', {}).get('full_name') != owner + '/' + repo
            or pr.get('base', {}).get('sha') != value['base_commit']
            or pr.get('html_url') != value['pull_request_url']
            or pr.get('state') != 'open'
        ):
            raise ValueError('Independent GitHub readback found a different PR head or repository')
        commit = await client.request('GET', '/git/commits/' + value['head_commit'])
        if (
            not commit
            or commit.get('sha') != value['head_commit']
            or not SHA.fullmatch(commit.get('tree', {}).get('sha', ''))
        ):
            raise ValueError('QA could not read the exact published implementation commit')
        from open_webui.utils.agentic_gateway_operations import _workspace

        _, profile = _workspace(row, packet, config)
        snapshot = snapshot_workspace(row, packet, config)
        _source_matches_head(snapshot, await _read_tree(client, commit['tree']['sha']), profile)
        facts = {
            'verified': True,
            'repository': packet['repository'],
            'pull_request_url': pr['html_url'],
            'head_commit': pr['head']['sha'],
            'base_commit': value['base_commit'],
            'reviewed_delivery_sha256': delivery_digest(value),
            'repository_snapshot_sha256': snapshot['sha256'],
            'observed_at': datetime.now(timezone.utc).isoformat(),
            'read_only': True,
        }
        with _db(db_path) as db:
            old = db.execute(
                'SELECT * FROM governance_qa_delivery WHERE invocation_id=?', (row['invocation_id'],)
            ).fetchone()
            identity = (packet_digest(packet), delivery_digest(value), snapshot['sha256'])
            if old and tuple(old[k] for k in ('packet_sha256', 'delivery_sha256', 'snapshot_sha256')) != identity:
                raise ValueError('Original QA verification inputs are immutable')
            if not old:
                db.execute(
                    'INSERT INTO governance_qa_delivery VALUES(?,?,?,?,?,?)',
                    (row['invocation_id'], *identity, canonical(facts), int(time.time())),
                )
                db.commit()
        calls = _latest_test_calls(row, profile, db_path)
        if calls:
            try:
                tested = await _composed_tests(calls,row,packet,profile,snapshot,config,db_path,bridge)
                facts.update(test_results=tested['test_results'], evidence=tested['evidence'], tests_complete=True)
                if tested.get('dependency_verifications'): facts['dependency_verifications']=tested['dependency_verifications']
            except ValueError:
                facts.update(test_results=[], evidence=[], tests_complete=False)
        else:
            facts.update(test_results=[], evidence=[], tests_complete=False)
        return facts
    finally:
        await client.close()


def _assert_observations(result, tested):
    evidence = {item['id']: item for item in result.get('evidence', [])}
    for original in tested['evidence']:
        if evidence.get(original['id']) != original:
            raise ValueError('Result is missing the exact server-verified command/evidence receipt')
    observed = {item['test_id']: item for item in result.get('test_results', [])}
    for original in tested['test_results']:
        current = observed.get(original['test_id']) or {}
        if current.get('status') != 'pass' or not set(original['evidence_ids']) <= set(current.get('evidence_ids', [])):
            raise ValueError('Result acceptance matrix is not backed by actual gateway test receipts')


async def assert_gateway_result(row, packet, result, config, db_path=None, *, bridge=None):
    """Actual Dot acceptance hook, also used for saved-original reply recovery."""
    from open_webui.utils.agentic_gateway_sessions import CURRENT_DB

    context = CURRENT_DB.set(db_path)
    try:
        return await _assert_gateway_result(row, packet, result, config, db_path, bridge=bridge)
    finally:
        CURRENT_DB.reset(context)


async def _assert_gateway_result(row, packet, result, config, db_path=None, *, bridge=None):
    binding = packet['binding']
    if any(
        row.get(k) != v
        for k, v in {
            'erp_project': packet['project_id'],
            'erp_task': packet['task_id'],
            'target_role': binding['role'],
            'agent_id': binding['agent_id'],
        }.items()
    ):
        raise ValueError('Gateway acceptance belongs to another Task, project or agent')
    if row['target_role'] == 'developer' and result.get('outcome') == 'ready_for_review':
        owner = original_delivery(row, packet, config, db_path)
        if not owner or owner['saved']['state'] != 'completed':
            raise ValueError('Developer readiness requires its completed original gateway delivery')
        frozen, actual = owner['frozen'], json.loads(owner['saved']['result_json'])
        if actual['delivery'] != result.get('delivery'):
            raise ValueError('Developer result differs from its actual published PR, commit or test receipts')
        if owner['continuation'] is not None:
            actual = _verified_continuation(row, packet, owner, config, db_path)
        snapshot = snapshot_workspace(owner['row'], owner['packet'], config)
        if snapshot['sha256'] != frozen['snapshot_sha256']:
            raise ValueError('Developer source changed after its real delivery')
        _assert_observations(result, actual)
        from open_webui.utils.agentic_dependency_verification import assert_dependency_evidence
        await assert_dependency_evidence(row,packet,{**result,'dependency_verifications':result.get('delivery',{}).get('dependency_verifications',[])},config,db_path,bridge=bridge)
    if row['target_role'] == 'operations' and result.get('outcome') == 'ready_for_review':
        from open_webui.utils.agentic_operations import assert_operations_ready
        await assert_operations_ready(row, packet, result, config, db_path, bridge=bridge)
    if row['target_role'] == 'qa' and result.get('outcome') == 'pass':
        from open_webui.utils.agentic_specialist_qa import assert_specialist_qa

        if await assert_specialist_qa(row, packet, result, config, db_path, bridge=bridge):
            return
        from open_webui.utils.agentic_contracts.developer_delivery import delivery_digest

        value = packet.get('implementation_delivery')
        if not isinstance(value, dict) or result.get('reviewed_delivery_sha256') != delivery_digest(value):
            raise ValueError('QA did not review the exact original Developer delivery')
        with _db(db_path) as db:
            saved = db.execute(
                'SELECT * FROM governance_qa_delivery WHERE invocation_id=?', (row['invocation_id'],)
            ).fetchone()
        if (
            not saved
            or saved['packet_sha256'] != packet_digest(packet)
            or saved['delivery_sha256'] != delivery_digest(value)
        ):
            raise ValueError('QA pass requires its own actual fixed GitHub/head verification receipt')
        # A fresh GET observes current head; it never changes a PR or reruns a model.
        verified = await qa_verify_delivery({}, row=row, packet=packet, config=config, db_path=db_path,bridge=bridge)
        if not verified['tests_complete'] or verified['repository_snapshot_sha256'] != saved['snapshot_sha256']:
            raise ValueError('QA pass requires independent current test receipts on the verified PR-head source')
        _assert_observations(result, verified)
        if result.get('dependency_verifications') != verified.get('dependency_verifications'):
            raise ValueError('QA must refresh its own exact physical dependency proofs')


DELIVERY_RECOVERY_POLICY = 'single-lf-delivery-recovery.v1'
DELIVERY_RECOVERY_ROOT = Path('/var/lib/abit-ai-agentic-gateway/delivery-recoveries')


def _read_delivery_recovery_authorization(row):
    """Protected operator opt-in only; no caller chooses an origin or grants work."""
    if not re.fullmatch(r'[A-Za-z0-9_.:@+-]{8,160}',row['invocation_id']):
        raise ValueError('Invalid delivery recovery checkpoint identity')
    try:directory=_open_dir(DELIVERY_RECOVERY_ROOT)
    except FileNotFoundError:return None
    try:
        info=os.fstat(directory)
        if info.st_uid!=0 or info.st_gid!=988 or stat.S_IMODE(info.st_mode)!=0o750:
            raise ValueError('Delivery recovery directory is not Root-owned')
        try:fd=os.open(row['invocation_id']+'.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        except FileNotFoundError:return None
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=0 or info.st_gid!=988
                    or stat.S_IMODE(info.st_mode)!=0o640):
                raise ValueError('Delivery recovery authorization is not protected')
            raw=stream.read(16385)
    finally:os.close(directory)
    if len(raw)>16384:raise ValueError('Delivery recovery authorization exceeds its bound')
    return json.loads(raw),hashlib.sha256(raw).hexdigest()


def authorize_delivery_recovery(db,row,packet,owner,config, *, control):
    """One reviewed platform correction after a published blocked checkpoint.

    Only the explicit signed Task event path calls this verifier. It requires
    a Root resolution file for THIS blocked invocation, its exact immutable
    commit and corrected consumer; the caller's control is rederived from the
    signed inbox and acknowledged native cursor. It grants no generic recovery.
    """
    authorization=_read_delivery_recovery_authorization(row)
    if authorization is None:return None
    proof,proof_sha=authorization;source=owner['row'];frozen=owner['frozen']
    from open_webui.utils.agentic_delivery_continuation import scope_equal, published
    from open_webui.utils.agentic_delivery_control import control_proof, current_control
    original_packet = json.loads(row['work_packet'])
    if any((value.get('project_backlog') or {}).get('schema_version') == 2
           for value in (original_packet, packet)):
        raise ValueError('Delivery recovery requires the retained original full Project backlog')
    scope_equal(original_packet, packet)
    published(db, row)
    saved=db.execute('SELECT * FROM governance_result WHERE invocation_id=?',(row['invocation_id'],)).fetchone()
    result=json.loads(saved['result_json']) if saved else {};event=json.loads(saved['event_json']) if saved else {};receipt=json.loads(saved['receipt_json'] or '{}') if saved else {}
    from open_webui.utils.agentic_start_recovery import native_packet_digest
    if (row['target_role']!='developer' or row['state']!='execution_finished' or row['submitted_at'] is None
            or not saved or saved['phase']!='published' or saved['run_id']!=row['automation_run_id']
            or digest(result)!=saved['result_sha256'] or result.get('outcome')!='blocked'
            or result.get('defects') or result.get('action_requests')
            or result.get('actor')!=json.loads(row['work_packet'])['binding']
            or event.get('type')!='run.blocked' or event.get('run_id')!=row['automation_run_id']
            or event.get('invocation_id')!=row['invocation_id']
            or event.get('work_packet_digest')!=native_packet_digest(row,json.loads(row['work_packet']),db=db)
            or receipt.get('event_id')!=event.get('event_id') or receipt.get('run_id')!=row['automation_run_id']
            or receipt.get('task_id')!=row['erp_task'] or receipt.get('durable') is not True or receipt.get('status')!='Blocked'):
        raise ValueError('Delivery recovery requires the exact published blocked original')
    own=[item for item in (packet.get('project_backlog') or {}).get('tasks',[]) if item.get('task_id')==row['erp_task']]
    if len(own)!=1 or own[0].get('status')!='Open' or own[0].get('source_modified')!=packet.get('source_modified'):
        raise ValueError('Delivery recovery requires fresh normal human Open readiness')
    expected={'schema_version':1,'purpose':DELIVERY_RECOVERY_POLICY,'blocked_invocation_id':row['invocation_id'],
              'blocked_run_id':row['automation_run_id'],'blocked_result_sha256':saved['result_sha256'],
              'native_block_receipt_sha256':digest(receipt),
              'original_invocation_id':source['invocation_id'],'original_input_sha256':digest(frozen),
              'delivery_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    if proof.get('control_task') != row['erp_task']:
        raise ValueError('Delivery recovery control belongs to another Task')
    if any(proof.get(k)!=v for k,v in expected.items()):
        raise ValueError('Delivery recovery authorization changed its exact checkpoint/source')
    steps=db.execute('SELECT * FROM governance_delivery_step WHERE invocation_id=? ORDER BY step_key',(source['invocation_id'],)).fetchall()
    keys=sorted(item['step_key'] for item in steps)
    if (len(steps)!=4 or set(keys[0:2])!={k for k in keys if k.startswith('blob:')}
            or sorted(k for k in keys if not k.startswith('blob:'))!=['commit','tree']
            or any(item['state']!='completed' for item in steps) or proof.get('completed_steps')!=keys):
        raise ValueError('Delivery recovery requires its four exact completed original steps')
    commit=next(item for item in steps if item['step_key']=='commit');request=json.loads(commit['request_json']);body=request['body'];actual=json.loads(commit['result_json'])
    if (request.get('path')!='/git/commits' or proof.get('commit_request_sha256')!=digest(request)
            or proof.get('commit_sha')!=_commit_hash(body) or actual.get('sha')!=proof['commit_sha']
            or not body['message'].endswith('\n') or body['message'].endswith('\n\n')
            or actual.get('message')!=body['message'][:-1]
            or actual.get('tree',{}).get('sha')!=body['tree']
            or [p.get('sha')for p in actual.get('parents',[])]!=body['parents']
            or not re.fullmatch('[a-f0-9]{64}',str(proof.get('commit_GET_proof_sha256','')))):
        raise ValueError('Original commit lacks its exact single-LF readback proof')
    minimum=proof.get('minimum_control_sequence')
    if type(minimum) is not int or minimum < 0:
        raise ValueError('Delivery recovery requires a bounded native control floor')
    selected=control_proof(db,row,receipt,control.get('event_id'),saved['updated_at'])
    current_control(db,selected)
    if control != selected or selected['control_sequence'] <= minimum:
        raise ValueError('Delivery recovery requires its exact newer signed Task control')
    return {'policy':DELIVERY_RECOVERY_POLICY,'authorization_sha256':proof_sha,
            'blocked_invocation_id':row['invocation_id'],'blocked_run_id':row['automation_run_id'],
            'blocked_result_sha256':saved['result_sha256'],'original_delivery':source['invocation_id'],
            'original_input_sha256':digest(frozen),'commit_sha':actual['sha'],
            'commit_request_sha256':digest(request),'delivery_source_sha256':expected['delivery_source_sha256'],
            'control':selected}
