// Offline fixtures only. No Pyodide execution, package installation or network access.
// Azure runs this file with node --test before npm ci; imports are Node stdlib only.
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import {
	FULL_LOCK_SHA256, PYODIDE_VERSION, REQUIRED_PACKAGES, bundleFullPyodide,
	bundleSlimPyodide, configureNetworkProxy, lockedPackagePlan, sha256
} from '../pyodide-bundle.mjs';

const info = { arch: 'wasm32', platform: 'emscripten_5_0_3', python: '3.14.0', abi_version: '2026_0' };
const wheel = (name, body = 'fixture wheel ' + name, depends = [], version = '1.0.0') => ({
	name, version, file_name: name.replace(/-/g, '_') + '-' + version + '-py3-none-any.whl',
	sha256: sha256(Buffer.from(body)), package_type: 'package', install_dir: 'site', depends
});
const lock = (packages) => ({ info: { ...info }, packages });
const response = (url, body, { status = 200, redirected = false, finalURL = url, length, encoding } = {}) => {
	const bytes = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
	return {
		url: finalURL, status, ok: status >= 200 && status < 300, redirected,
		headers: { get: (name) => name.toLowerCase() === 'content-length' ? String(length ?? bytes.length)
		: name.toLowerCase() === 'content-encoding' ? (encoding ?? null) : null },
		body: Readable.from([bytes])
	};
};
const pypiMetadata = (entry) => ({
	info: { name: entry.name, version: entry.version },
	urls: [{
		filename: entry.file_name, packagetype: 'bdist_wheel', yanked: false,
		digests: { sha256: entry.sha256 },
		url: 'https://files.pythonhosted.org/packages/fixture/' + entry.file_name
	}]
});
async function fixture(t, { input = lock({ alpha: wheel('alpha') }), distribution = input, version = PYODIDE_VERSION, raw } = {}) {
	const root = await mkdtemp(path.join(os.tmpdir(), 'pyodide-bundle-fixture-'));
	t.after(() => rm(root, { recursive: true, force: true }));
	const distributionDir = path.join(root, 'distribution');
	const destination = path.join(root, 'assets');
	await mkdir(distributionDir);
	await mkdir(destination);
	const original = Buffer.from(raw ?? JSON.stringify(input, null, 4) + '\n');
	await writeFile(path.join(destination, 'pyodide-lock.json'), original);
	await writeFile(path.join(distributionDir, 'package.json'), JSON.stringify({ name: 'pyodide', version }));
	await writeFile(path.join(distributionDir, 'pyodide-lock.json'), JSON.stringify(distribution));
	for (const name of ['pyodide.js', 'pyodide.mjs', 'pyodide.asm.mjs', 'pyodide.asm.wasm', 'python_stdlib.zip']) {
		await writeFile(path.join(distributionDir, name), 'fixture runtime bytes: ' + name);
	}
	return {
		root, distributionDir, destination, original,
		options: { distributionDir, destination, expectedLockSha256: sha256(original), roots: ['alpha'] }
	};
}
const noFetch = async () => { throw new Error('Unexpected fixture network request'); };

test('dependency closure includes transitive normalized names once', () => {
	const input = lock({
		alpha: wheel('alpha', 'a', ['dependency_b', 'dependency-b']),
		'dependency-b': wheel('dependency-b', 'b', ['leaf']),
		leaf: wheel('leaf', 'c')
	});
	assert.deepEqual(lockedPackagePlan(input, input, ['alpha', 'alpha']).map((item) => item.name),
		['alpha', 'dependency-b', 'leaf']);
});

test('a missing transitive dependency fails instead of making an incomplete bundle', () => {
	const input = lock({ alpha: wheel('alpha', 'a', ['absent']) });
	assert.throws(() => lockedPackagePlan(input, input, ['alpha']), /absent from the reviewed lock/);
});

test('ambiguous canonical package keys are rejected', () => {
	const input = lock({ alpha: wheel('alpha'), ALPHA: wheel('alpha') });
	assert.throws(() => lockedPackagePlan(input, input, ['alpha']), /Duplicate canonical package/);
});

test('path traversal and absolute wheel filenames are rejected', () => {
	for (const filename of ['../alpha.whl', '/tmp/alpha.whl', 'https://example.test/alpha.whl']) {
		const input = lock({ alpha: { ...wheel('alpha'), file_name: filename } });
		assert.throws(() => lockedPackagePlan(input, input, ['alpha']), /Invalid bundle filename/);
	}
});

test('missing digests and mismatched filename versions cannot authorize a wheel', () => {
	for (const edit of [{ sha256: '' }, { sha256: 'g'.repeat(64) }, { version: '2.0.0' }]) {
		const input = lock({ alpha: { ...wheel('alpha'), ...edit } });
		assert.throws(() => lockedPackagePlan(input, input, ['alpha']), /SHA256|wheel version differs/);
	}
});

test('an unreviewed distribution override cannot silently fall back to PyPI', () => {
	const input = lock({ alpha: wheel('alpha') });
	const distribution = lock({ alpha: wheel('alpha', 'different bytes') });
	assert.throws(() => lockedPackagePlan(input, distribution, ['alpha']), /differs from the pinned Pyodide distribution/);
});

test('the reviewed pure Python override retains its exact lock version and digest', () => {
	const entry = wheel('black', 'pinned black', [], '26.10.1');
	const plan = lockedPackagePlan(lock({ black: entry }), lock({}), ['black']);
	assert.equal(plan[0].source, 'pypi');
	assert.equal(plan[0].version, '26.10.1');
	assert.equal(plan[0].sha256, entry.sha256);
});

test('full bundling downloads exact CDN dependencies and preserves original lock bytes', async (t) => {
	const input = lock({ alpha: wheel('alpha', 'a', ['beta']), beta: wheel('beta', 'b') });
	const f = await fixture(t, { input });
	const calls = [];
	const result = await bundleFullPyodide({
		...f.options,
		fetchImpl: async (url, options) => {
			calls.push(url);
			assert.equal(options.redirect, 'error');
			assert.ok(options.signal instanceof AbortSignal);
			return response(url, url.endsWith(input.packages.alpha.file_name) ? 'a' : 'b');
		}
	});
	assert.deepEqual(result.bundled_packages, ['alpha', 'beta']);
	assert.deepEqual(calls, ['alpha', 'beta'].map((name) =>
		'https://cdn.jsdelivr.net/pyodide/v' + PYODIDE_VERSION + '/full/' + input.packages[name].file_name));
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), f.original);
	assert.notDeepEqual(await readFile(path.join(f.distributionDir, 'pyodide-lock.json')), f.original);
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide.asm.wasm')),
		await readFile(path.join(f.distributionDir, 'pyodide.asm.wasm')));
	assert.equal(result.lock_sha256, sha256(f.original));
});

test('an already verified cached wheel is reused without network access', async (t) => {
	const f = await fixture(t);
	await writeFile(path.join(f.destination, wheel('alpha').file_name), 'fixture wheel alpha');
	const result = await bundleFullPyodide({ ...f.options, fetchImpl: noFetch });
	assert.deepEqual(result.bundled_packages, ['alpha']);
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), f.original);
});

test('a corrupt cached wheel fails without replacing it or fetching a substitute', async (t) => {
	const f = await fixture(t);
	const target = path.join(f.destination, wheel('alpha').file_name);
	await writeFile(target, 'corrupt cached bytes');
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: noFetch }), /Existing wheel differs/);
	assert.equal(await readFile(target, 'utf8'), 'corrupt cached bytes');
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), f.original);
});

test('wrong downloaded bytes are rejected before a wheel file is installed', async (t) => {
	const f = await fixture(t);
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: async (url) => response(url, 'wrong') }),
		/Downloaded wheel differs/);
	await assert.rejects(readFile(path.join(f.destination, wheel('alpha').file_name)), { code: 'ENOENT' });
});

test('HTTP failures are fatal rather than silently skipping required packages', async (t) => {
	const f = await fixture(t);
	await assert.rejects(bundleFullPyodide({ ...f.options,
		fetchImpl: async (url) => response(url, 'not found', { status: 404 }) }), /error or different URL/);
});

test('redirects and changed final response URLs are rejected', async (t) => {
	for (const options of [{ redirected: true }, { finalURL: 'https://unapproved.test/file.whl' }]) {
		const f = await fixture(t);
		await assert.rejects(bundleFullPyodide({ ...f.options,
			fetchImpl: async (url) => response(url, 'fixture wheel alpha', options) }), /error or different URL/);
	}
});

test('incomplete or excessive response sizes fail closed', async (t) => {
	for (const length of [1, 129 * 1024 * 1024]) {
		const f = await fixture(t);
		await assert.rejects(bundleFullPyodide({ ...f.options,
			fetchImpl: async (url) => response(url, 'fixture wheel alpha', { length }) }), /incomplete|too large/);
	}
});

test('PyPI requests use exact version metadata and the exact locked wheel filename', async (t) => {
	const body = 'pinned black bytes';
	const entry = wheel('black', body, [], '26.10.1');
	const f = await fixture(t, { input: lock({ black: entry }), distribution: lock({}) });
	const metadata = pypiMetadata(entry);
	const calls = [];
	await bundleFullPyodide({ ...f.options, roots: ['black'], fetchImpl: async (url) => {
		calls.push(url);
		return response(url, calls.length === 1 ? metadata : body);
	} });
	assert.deepEqual(calls, ['https://pypi.org/pypi/black/26.10.1/json', metadata.urls[0].url]);
	assert.deepEqual(await readFile(path.join(f.destination, entry.file_name)), Buffer.from(body));
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), f.original);
});

test('latest or foreign package metadata cannot replace the locked PyPI release', async (t) => {
	for (const infoEdit of [{ version: '99.0.0' }, { name: 'unrelated' }]) {
		const entry = wheel('black', 'black', [], '26.10.1');
		const f = await fixture(t, { input: lock({ black: entry }), distribution: lock({}) });
		const metadata = pypiMetadata(entry);
		Object.assign(metadata.info, infoEdit);
		let calls = 0;
		await assert.rejects(bundleFullPyodide({ ...f.options, roots: ['black'], fetchImpl: async (url) => {
			calls++;
			return response(url, metadata);
		} }), /exact locked version/);
		assert.equal(calls, 1);
	}
});

test('missing ambiguous yanked or digest-mismatched PyPI wheels fail before download', async (t) => {
	for (const change of ['missing', 'duplicate', 'yanked', 'digest']) {
		const entry = wheel('black', 'black', [], '26.10.1');
		const f = await fixture(t, { input: lock({ black: entry }), distribution: lock({}) });
		const metadata = pypiMetadata(entry);
		if (change === 'missing') metadata.urls = [];
		if (change === 'duplicate') metadata.urls.push({ ...metadata.urls[0] });
		if (change === 'yanked') metadata.urls[0].yanked = true;
		if (change === 'digest') metadata.urls[0].digests.sha256 = '0'.repeat(64);
		let calls = 0;
		await assert.rejects(bundleFullPyodide({ ...f.options, roots: ['black'], fetchImpl: async (url) => {
			calls++;
			return response(url, metadata);
		} }), /absent or ambiguous|differs from the locked SHA256/);
		assert.equal(calls, 1);
	}
});

test('PyPI wheel URLs cannot introduce credentials foreign hosts or query parameters', async (t) => {
	for (const url of [
		'https://user:fixture-secret@files.pythonhosted.org/packages/black-26.10.1-py3-none-any.whl',
		'https://unapproved.test/black-26.10.1-py3-none-any.whl',
		'https://files.pythonhosted.org/packages/black-26.10.1-py3-none-any.whl?token=fixture'
	]) {
		const entry = wheel('black', 'black', [], '26.10.1');
		const f = await fixture(t, { input: lock({ black: entry }), distribution: lock({}) });
		const metadata = pypiMetadata(entry);
		metadata.urls[0].url = url;
		let calls = 0;
		await assert.rejects(bundleFullPyodide({ ...f.options, roots: ['black'], fetchImpl: async (request) => {
			calls++;
			return response(request, metadata);
		} }), /Unexpected pinned PyPI wheel URL/);
		assert.equal(calls, 1);
	}
});

test('a concurrent lock change is reported and is never overwritten with old bytes', async (t) => {
	const f = await fixture(t);
	const changed = Buffer.concat([f.original, Buffer.from('\n')]);
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: async (url) => {
		await writeFile(path.join(f.destination, 'pyodide-lock.json'), changed);
		return response(url, 'fixture wheel alpha');
	} }), /lock changed during bundling/);
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), changed);
});

test('version ABI and approved-lock drift fail before generated runtime files are copied', async (t) => {
	for (const kind of ['version', 'abi', 'lock']) {
		const input = lock({ alpha: wheel('alpha') });
		const distribution = structuredClone(input);
		if (kind === 'abi') distribution.info.python = '3.13.0';
		const f = await fixture(t, { input, distribution, version: kind === 'version' ? '0.0.1' : PYODIDE_VERSION });
		const options = { ...f.options, fetchImpl: noFetch };
		if (kind === 'lock') options.expectedLockSha256 = '0'.repeat(64);
		await assert.rejects(bundleFullPyodide(options), /version differs|ABI metadata differs|lock bytes differ/);
		assert.deepEqual(await readdir(f.destination), ['pyodide-lock.json']);
	}
});

test('cached symlinks cannot redirect wheel verification or writes', async (t) => {
	const f = await fixture(t);
	const other = path.join(f.root, 'unrelated-fixture.txt');
	await writeFile(other, 'fixture wheel alpha');
	await symlink(other, path.join(f.destination, wheel('alpha').file_name));
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: noFetch }), { code: 'ELOOP' });
	assert.equal(await readFile(other, 'utf8'), 'fixture wheel alpha');
});

test('explicit slim mode removes cached wheels and emits only pinned CDN lock references', async (t) => {
	const f = await fixture(t);
	await writeFile(path.join(f.destination, 'old-fixture.whl'), 'old fixture');
	const result = await bundleSlimPyodide({ distributionDir: f.distributionDir, destination: f.destination });
	const generated = JSON.parse(await readFile(path.join(f.destination, 'pyodide-lock.json'), 'utf8'));
	assert.equal(generated.packages.alpha.file_name,
		'https://cdn.jsdelivr.net/pyodide/v' + PYODIDE_VERSION + '/full/' + wheel('alpha').file_name);
	assert.equal(result.mode, 'slim');
	assert.deepEqual(result.bundled_packages, []);
	assert.equal((await readdir(f.destination)).some((name) => name.endsWith('.whl')), false);
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide.js')),
		await readFile(path.join(f.distributionDir, 'pyodide.js')));
});

test('proxy initialization preserves configured credentials without printing them', () => {
	const messages = [];
	const agents = [];
	class FakeProxyAgent { constructor(value) { this.value = value; } }
	assert.equal(configureNetworkProxy({
		https_proxy: 'http://user:fixture-secret@proxy.example:8080',
		HTTPS_PROXY: 'http://ignored.example:8080'
	}, { ProxyAgent: FakeProxyAgent, setGlobalDispatcher: (agent) => agents.push(agent), log: (value) => messages.push(value) }), true);
	assert.equal(agents[0].value.uri, 'http://user:fixture-secret@proxy.example:8080/');
	assert.equal(messages.join(' ').includes('fixture-secret'), false);
	assert.equal(messages.join(' ').includes('proxy.example'), false);
	assert.throws(() => configureNetworkProxy({ HTTPS_PROXY: 'not a URL fixture-secret' },
		{ ProxyAgent: FakeProxyAgent, setGlobalDispatcher() {}, log() {} }), /^Error: Invalid network proxy configuration$/);
});

test('the reviewed repository lock preserves served parity and all49 declared dependencies', async () => {
	const raw = await readFile(new URL('../../static/pyodide/pyodide-lock.json', import.meta.url));
	assert.equal(sha256(raw), FULL_LOCK_SHA256);
	assert.equal(raw.includes(13), false);
	const value = JSON.parse(raw);
	assert.equal(value.packages.black.version, '26.10.1');
	assert.equal(lockedPackagePlan(value, value, REQUIRED_PACKAGES).length, 49);
});

test('network errors are sanitized and never treated as successful bundling', async (t) => {
	const f = await fixture(t);
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: async () => {
		throw new Error('failed https://user:fixture-secret@proxy.example');
	} }), (error) => error.message === 'Pinned Pyodide download failed');
});

test('an incomplete npm runtime distribution fails before any generated output', async (t) => {
	const f = await fixture(t);
	await rm(path.join(f.distributionDir, 'pyodide.asm.wasm'));
	await assert.rejects(bundleFullPyodide({ ...f.options, fetchImpl: noFetch }), /distribution is incomplete/);
	assert.deepEqual(await readdir(f.destination), ['pyodide-lock.json']);
});

test('decoded HTTP bodies use locked content hashes rather than compressed Content-Length', async (t) => {
	const f = await fixture(t);
	await bundleFullPyodide({ ...f.options, fetchImpl: async (url, options) => {
		assert.equal(options.headers['Accept-Encoding'], 'identity');
		// Node fetch exposes decoded bytes but retains the encoded response length.
		return response(url, 'fixture wheel alpha', { length: 5, encoding: 'gzip' });
	} });
	assert.equal(await readFile(path.join(f.destination, wheel('alpha').file_name), 'utf8'), 'fixture wheel alpha');
	assert.deepEqual(await readFile(path.join(f.destination, 'pyodide-lock.json')), f.original);
});
