// Build-only Pyodide preparation. Full builds preserve the reviewed lock bytes.
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { ProxyAgent, setGlobalDispatcher } from 'undici';
import {
	PYODIDE_VERSION,
	bundleFullPyodide,
	bundleSlimPyodide,
	configureNetworkProxy
} from './pyodide-bundle.mjs';

try {
	const root = process.cwd();
	const packageJSON = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
	const npmLock = JSON.parse(await readFile(path.join(root, 'package-lock.json'), 'utf8'));
	if (
		!['^' + PYODIDE_VERSION, PYODIDE_VERSION].includes(packageJSON.dependencies?.pyodide) ||
		npmLock.packages?.['node_modules/pyodide']?.version !== PYODIDE_VERSION
	) {
		throw new Error('Project and npm lock must retain the reviewed Pyodide version');
	}
	if (process.env.USE_SLIM !== undefined && !['true', 'false'].includes(process.env.USE_SLIM)) {
		throw new Error('USE_SLIM must be explicitly true or false when provided');
	}
	configureNetworkProxy(process.env, { ProxyAgent, setGlobalDispatcher });
	const options = {
		distributionDir: path.join(root, 'node_modules', 'pyodide'),
		destination: path.join(root, 'static', 'pyodide'),
		expectedVersion: PYODIDE_VERSION
	};
	const result =
		process.env.USE_SLIM === 'true'
			? await bundleSlimPyodide(options)
			: await bundleFullPyodide(options);
	console.log('Prepared pinned Pyodide assets: ' + JSON.stringify(result));
} catch (error) {
	console.error(
		'Pyodide preparation failed: ' +
			(error instanceof Error ? error.message : 'unknown preparation error')
	);
	process.exitCode = 1;
}
