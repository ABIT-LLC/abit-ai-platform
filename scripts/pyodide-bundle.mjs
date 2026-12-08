/**
 * Deterministic Pyodide build assets. Importing this module performs no I/O.
 * Full builds use the reviewed lock bytes as input; no resolver/freeze step runs.
 */
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readdir, rm } from 'node:fs/promises';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';

export const PYODIDE_VERSION = '314.0.3';
export const FULL_LOCK_SHA256 = '4e63df8475c1ae5557c274f8cc036d6a41f2da90ded1d60f267e9abd958b62a9';
export const REQUIRED_PACKAGES = Object.freeze([
	'micropip', 'packaging', 'requests', 'beautifulsoup4', 'numpy', 'pandas',
	'matplotlib', 'scikit-learn', 'scipy', 'regex', 'sympy', 'tiktoken', 'pytz',
	'black', 'openai', 'pathspec', 'mypy-extensions', 'pytokens', 'openpyxl',
	'et-xmlfile', 'seaborn'
]);
export const PYPI_PACKAGES = Object.freeze([
	'black', 'pathspec', 'mypy-extensions', 'pytokens', 'openpyxl', 'et-xmlfile', 'seaborn'
]);
const LOCK_NAME = 'pyodide-lock.json';
const MAX_FILE_BYTES = 128 * 1024 * 1024;
const MAX_JSON_BYTES = 4 * 1024 * 1024;
const RUNTIME_FILES = [
	'package.json', LOCK_NAME, 'pyodide.js', 'pyodide.mjs',
	'pyodide.asm.mjs', 'pyodide.asm.wasm', 'python_stdlib.zip'
];

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const record = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const need = (ok, message) => { if (!ok) throw new Error(message); };
const canonicalName = (name) => {
	need(typeof name === 'string' && /^[a-z0-9][a-z0-9._-]*$/i.test(name), 'Invalid locked package name');
	return name.toLowerCase().replace(/[-_.]+/g, '-');
};
const fileName = (name) => {
	need(typeof name === 'string' && /^[a-z0-9][a-z0-9._+-]*$/i.test(name), 'Invalid bundle filename');
	need(name !== '.' && name !== '..', 'Invalid bundle filename');
	return name;
};
const parseJSON = (bytes, label) => {
	try { return JSON.parse(bytes.toString('utf8')); }
	catch { throw new Error('Invalid ' + label + ' JSON'); }
};

async function directory(target) {
	const value = await lstat(target);
	need(value.isDirectory() && !value.isSymbolicLink(), 'Bundle directory must be a real directory');
}

async function regularBytes(target, limit = MAX_FILE_BYTES) {
	const handle = await open(target, constants.O_RDONLY | constants.O_NOFOLLOW);
	try {
		const value = await handle.stat();
		need(value.isFile() && value.nlink === 1 && value.size <= limit, 'Invalid bundle file custody or size');
		return await handle.readFile();
	} finally {
		await handle.close();
	}
}

async function optionalBytes(target) {
	try { return await regularBytes(target); }
	catch (error) {
		if (error.code === 'ENOENT') return null;
		throw error;
	}
}

async function installExact(target, bytes, digest) {
	need(bytes.length > 0 && bytes.length <= MAX_FILE_BYTES && sha256(bytes) === digest,
		'Bundle bytes do not match the locked SHA256');
	const existing = await optionalBytes(target);
	if (existing !== null) {
		need(sha256(existing) === digest, 'Existing bundle file differs from its pinned SHA256');
		return;
	}
	let handle;
	try {
		handle = await open(target, 'wx', 0o644);
		await handle.writeFile(bytes);
		await handle.sync();
	} catch (error) {
		if (error.code !== 'EEXIST') throw error;
	} finally {
		if (handle) await handle.close();
	}
	need(sha256(await regularBytes(target)) === digest, 'Bundle file readback differs from its pinned SHA256');
}

function packageIndex(lock) {
	need(record(lock) && record(lock.info) && record(lock.packages), 'Invalid Pyodide lock structure');
	const result = new Map();
	for (const [key, entry] of Object.entries(lock.packages)) {
		const normalized = canonicalName(key);
		need(!result.has(normalized), 'Duplicate canonical package in Pyodide lock');
		result.set(normalized, entry);
	}
	return result;
}

function checkedEntry(name, entry) {
	need(record(entry) && canonicalName(entry.name) === name, 'Locked package identity differs');
	need(typeof entry.version === 'string' && /^[a-z0-9][a-z0-9.!+_-]*$/i.test(entry.version),
		'Invalid locked package version');
	const filename = fileName(entry.file_name);
	need(filename.endsWith('.whl') && canonicalName(filename.split('-')[0]) === name,
		'Required package must have its exact locked wheel filename');
	need(filename.split('-')[1] === entry.version, 'Locked wheel version differs');
	need(typeof entry.sha256 === 'string' && /^[a-f0-9]{64}$/.test(entry.sha256),
		'Required wheel has no valid locked SHA256');
	need(entry.package_type === 'package' && entry.install_dir === 'site' && Array.isArray(entry.depends),
		'Unsupported required Pyodide package');
	return {
		name, version: entry.version, filename, sha256: entry.sha256,
		depends: entry.depends.map(canonicalName)
	};
}

/** Resolve only the reviewed roots and their complete declared lock dependency closure. */
export function lockedPackagePlan(lock, distributionLock, roots = REQUIRED_PACKAGES) {
	const entries = packageIndex(lock);
	const distribution = packageIndex(distributionLock);
	need(isDeepStrictEqual(lock.info, distributionLock.info), 'Pyodide ABI metadata differs from the reviewed lock');
	need(Array.isArray(roots) && roots.length > 0, 'Required Pyodide package list is empty');
	const pending = roots.map(canonicalName);
	const selected = new Map();
	const filenames = new Set();
	while (pending.length) {
		const name = pending.pop();
		if (selected.has(name)) continue;
		need(entries.has(name), 'Required dependency is absent from the reviewed lock: ' + name);
		const entry = checkedEntry(name, entries.get(name));
		need(!filenames.has(entry.filename), 'Two locked packages share a bundle filename');
		filenames.add(entry.filename);
		const shipped = distribution.get(name);
		const sameDistribution = record(shipped) &&
			shipped.version === entry.version && shipped.file_name === entry.filename &&
			shipped.sha256 === entry.sha256;
		if (sameDistribution) {
			entry.source = 'distribution';
		} else {
			need(PYPI_PACKAGES.includes(name) && /-(?:py2\.)?py3-none-any\.whl$/.test(entry.filename),
				'Required wheel differs from the pinned Pyodide distribution: ' + name);
			entry.source = 'pypi';
		}
		selected.set(name, entry);
		pending.push(...entry.depends);
	}
	return [...selected.values()].sort((a, b) => a.name.localeCompare(b.name, 'en'));
}

async function responseBytes(url, fetchImpl, limit) {
	let response;
	try {
		response = await fetchImpl(url, {
			redirect: 'error', signal: AbortSignal.timeout(60000),
			headers: { Accept: 'application/json, application/octet-stream;q=0.9', 'Accept-Encoding': 'identity' }
		});
	} catch {
		throw new Error('Pinned Pyodide download failed');
	}
	need(response.ok && !response.redirected && response.url === url,
		'Pinned Pyodide download returned an error or different URL');
	const length = response.headers.get('content-length');
	// Fetch may decode a compressed response even when identity was requested.
	const encoding = response.headers.get('content-encoding');
	const encoded = encoding !== null && encoding.toLowerCase() !== 'identity';
	need(length === null || (/^\d+$/.test(length) && Number(length) <= limit),
		'Pinned Pyodide response is too large');
	need(response.body, 'Pinned Pyodide response has no body');
	const chunks = [];
	let size = 0;
	try {
		for await (const part of response.body) {
			const chunk = Buffer.from(part);
			size += chunk.length;
			need(size <= limit, 'Pinned Pyodide response is too large');
			chunks.push(chunk);
		}
	} catch {
		throw new Error('Pinned Pyodide response body could not be read within its bound');
	}
	need(size > 0 && (length === null || encoded || size === Number(length)),
		'Pinned Pyodide response is empty or incomplete');
	return Buffer.concat(chunks, size);
}

async function pypiWheelURL(entry, fetchImpl) {
	const metadataURL = 'https://pypi.org/pypi/' + encodeURIComponent(entry.name) +
		'/' + encodeURIComponent(entry.version) + '/json';
	const metadata = parseJSON(await responseBytes(metadataURL, fetchImpl, MAX_JSON_BYTES), 'pinned PyPI metadata');
	need(record(metadata) && record(metadata.info) &&
		canonicalName(metadata.info.name) === entry.name &&
		metadata.info.version === entry.version && Array.isArray(metadata.urls),
		'PyPI metadata does not describe the exact locked version');
	const matches = metadata.urls.filter((item) => record(item) && item.filename === entry.filename);
	need(matches.length === 1, 'Exact locked wheel is absent or ambiguous in PyPI metadata');
	const wheel = matches[0];
	need(wheel.packagetype === 'bdist_wheel' && wheel.yanked === false &&
		record(wheel.digests) && wheel.digests.sha256 === entry.sha256,
		'PyPI wheel metadata differs from the locked SHA256');
	let url;
	try { url = new URL(wheel.url); }
	catch { throw new Error('Invalid pinned PyPI wheel URL'); }
	need(url.protocol === 'https:' && url.hostname === 'files.pythonhosted.org' &&
		!url.username && !url.password && !url.port && !url.search && !url.hash &&
		url.pathname.split('/').at(-1) === entry.filename,
		'Unexpected pinned PyPI wheel URL');
	return url.href;
}

async function pinnedWheel(entry, destination, version, fetchImpl) {
	const target = path.join(destination, entry.filename);
	const cached = await optionalBytes(target);
	if (cached !== null) {
		need(sha256(cached) === entry.sha256, 'Existing wheel differs from its locked SHA256: ' + entry.name);
		return;
	}
	const url = entry.source === 'distribution'
		? 'https://cdn.jsdelivr.net/pyodide/v' + version + '/full/' + entry.filename
		: await pypiWheelURL(entry, fetchImpl);
	const bytes = await responseBytes(url, fetchImpl, MAX_FILE_BYTES);
	need(sha256(bytes) === entry.sha256, 'Downloaded wheel differs from its locked SHA256: ' + entry.name);
	await installExact(target, bytes, entry.sha256);
}

async function distributionInputs(distributionDir, expectedVersion) {
	await directory(distributionDir);
	const files = await readdir(distributionDir, { withFileTypes: true });
	need(files.length > 0 && files.length <= 64 && files.every((entry) => entry.isFile()),
		'Unexpected Pyodide distribution file inventory');
	const names = new Set(files.map((entry) => fileName(entry.name)));
	need(RUNTIME_FILES.every((name) => names.has(name)), 'Pyodide distribution is incomplete');
	const packageBytes = await regularBytes(path.join(distributionDir, 'package.json'), MAX_JSON_BYTES);
	const metadata = parseJSON(packageBytes, 'Pyodide package');
	need(record(metadata) && metadata.name === 'pyodide' && metadata.version === expectedVersion,
		'Installed Pyodide version differs from the pinned version');
	const lockBytes = await regularBytes(path.join(distributionDir, LOCK_NAME), MAX_JSON_BYTES);
	return { names: [...names].sort(), packageBytes, lockBytes, lock: parseJSON(lockBytes, 'Pyodide distribution lock') };
}

async function copyDistribution(distributionDir, destination, names, preserveFullLock) {
	for (const name of names) {
		if (preserveFullLock && name === LOCK_NAME) continue;
		const bytes = await regularBytes(path.join(distributionDir, name));
		await installExact(path.join(destination, name), bytes, sha256(bytes));
	}
}

export async function bundleFullPyodide({
	distributionDir, destination, expectedVersion = PYODIDE_VERSION,
	expectedLockSha256 = FULL_LOCK_SHA256, roots = REQUIRED_PACKAGES,
	fetchImpl = globalThis.fetch
}) {
	await directory(destination);
	const lockPath = path.join(destination, LOCK_NAME);
	const original = await regularBytes(lockPath, MAX_JSON_BYTES);
	need(sha256(original) === expectedLockSha256, 'Reviewed full Pyodide lock bytes differ');
	const input = parseJSON(original, 'reviewed Pyodide lock');
	const distribution = await distributionInputs(distributionDir, expectedVersion);
	const plan = lockedPackagePlan(input, distribution.lock, roots);
	// Validate all inputs before copying. Never copy or regenerate the full-build lock.
	await copyDistribution(distributionDir, destination, distribution.names, true);
	for (const entry of plan) {
		await pinnedWheel(entry, destination, expectedVersion, fetchImpl);
	}
	for (const entry of plan) {
		need(sha256(await regularBytes(path.join(destination, entry.filename))) === entry.sha256,
			'Required offline wheel changed before final readback');
	}
	need((await regularBytes(lockPath, MAX_JSON_BYTES)).equals(original), 'Reviewed full Pyodide lock changed during bundling');
	need((await regularBytes(path.join(distributionDir, LOCK_NAME), MAX_JSON_BYTES)).equals(distribution.lockBytes) &&
		(await regularBytes(path.join(distributionDir, 'package.json'), MAX_JSON_BYTES)).equals(distribution.packageBytes),
		'Installed Pyodide metadata changed during bundling');
	return { mode: 'full', pyodide_version: expectedVersion, lock_sha256: sha256(original),
		bundled_packages: plan.map((entry) => entry.name) };
}

/** Slim is an explicit separate mode: no wheel bundle, distribution lock uses pinned CDN URLs. */
export async function bundleSlimPyodide({
	distributionDir, destination, expectedVersion = PYODIDE_VERSION
}) {
	await directory(destination);
	const distribution = await distributionInputs(distributionDir, expectedVersion);
	packageIndex(distribution.lock);
	for (const entry of Object.values(distribution.lock.packages)) {
		need(record(entry), 'Invalid slim distribution package');
		const name = fileName(entry.file_name);
		entry.file_name = 'https://cdn.jsdelivr.net/pyodide/v' + expectedVersion + '/full/' + name;
	}
	// Matches the existing slim clean-output behavior, limited to the generated asset directory.
	await rm(destination, { recursive: true, force: true });
	await mkdir(destination, { recursive: false });
	await copyDistribution(distributionDir, destination, distribution.names.filter((name) => name !== LOCK_NAME), false);
	const generated = Buffer.from(JSON.stringify(distribution.lock, null, 2));
	await installExact(path.join(destination, LOCK_NAME), generated, sha256(generated));
	return { mode: 'slim', pyodide_version: expectedVersion, lock_sha256: sha256(generated), bundled_packages: [] };
}

/** Dependency injection keeps offline fixtures independent of npm/undici installation. */
export function configureNetworkProxy(env, { ProxyAgent, setGlobalDispatcher, log = console.log }) {
	const raw = env.https_proxy || env.HTTPS_PROXY || env.all_proxy || env.ALL_PROXY ||
		env.http_proxy || env.HTTP_PROXY;
	if (!raw) return false;
	let proxy;
	try { proxy = new URL(raw); }
	catch { throw new Error('Invalid network proxy configuration'); }
	need(proxy.protocol === 'http:' || proxy.protocol === 'https:', 'Unsupported network proxy protocol');
	try { setGlobalDispatcher(new ProxyAgent({ uri: proxy.href })); }
	catch { throw new Error('Unable to initialize configured network proxy'); }
	log('Initialized configured HTTP(S) network proxy');
	return true;
}
