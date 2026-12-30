import { describe, expect, it } from 'vitest';
import { withProjectConnectorDefault } from './projectConnector';

import { readRelayResponse } from './relayResponse';

const linux = { id: 'server:mcp:abit-dev-linux' };
const windows = { id: 'server:mcp:development-server-dev-02' };
const tools = [windows, linux];

describe('project connector defaults', () => {
	it('selects the configured Linux connector from the user-visible tools', () => {
		expect(withProjectConnectorDefault('Use ABIT-DEV-LINUX for this project.', tools, [])).toEqual([
			linux.id
		]);
	});

	it('uses the actual OpenAPI tool ID when that is the configured server transport', () => {
		const openapi = { id: 'server:abit-dev-linux' };
		expect(withProjectConnectorDefault('Use abit-dev-linux.', [openapi], [])).toEqual([openapi.id]);
	});

	it('prefers explicit Linux instructions over retained Dev-02 migration notes', () => {
		const instructions =
			'Current authority: ABIT-DEV-LINUX.\nHistorical source: Development Server Dev-02.';
		expect(withProjectConnectorDefault(instructions, tools, [])).toEqual([linux.id]);
	});

	it('does not fall back to Windows when the requested Linux connector is unavailable', () => {
		const instructions = 'Use ABIT-DEV-LINUX. The old Dev-02 connector is historical.';
		const selected = ['existing-tool'];
		expect(withProjectConnectorDefault(instructions, [windows], selected)).toBe(selected);
	});

	it('preserves Dev-02 defaults for projects that explicitly require Windows', () => {
		expect(withProjectConnectorDefault('Use Dev-02 connector.', tools, [])).toEqual([windows.id]);
		expect(
			withProjectConnectorDefault(
				'Development Server Dev02',
				[{ id: 'server:development-server-dev-02' }],
				[]
			)
		).toEqual(['server:development-server-dev-02']);
	});

	it('keeps manual tool choices and adds the project default only once', () => {
		const selected = ['existing-tool', windows.id];
		const result = withProjectConnectorDefault('Use ABIT-DEV-LINUX.', tools, selected);
		expect(result).toEqual(['existing-tool', windows.id, linux.id]);
		expect(selected).toEqual(['existing-tool', windows.id]);
		expect(withProjectConnectorDefault('Use ABIT-DEV-LINUX.', tools, result)).toBe(result);
	});

	it('does not select an unauthenticated connector or an ID/display-name lookalike', () => {
		const unavailable = [
			{ ...linux, authenticated: false },
			{ id: 'server:mcp:abit-dev-linux-old' },
			{ id: 'unrelated-tool', name: 'ABIT-DEV-LINUX' }
		];
		const selected = ['existing-tool'];
		expect(withProjectConnectorDefault('Use ABIT-DEV-LINUX.', unavailable, selected)).toBe(
			selected
		);
	});

	it('leaves selections unchanged without explicit project connector instructions', () => {
		const selected = ['existing-tool'];
		expect(withProjectConnectorDefault('Work on the Linux server.', tools, selected)).toBe(
			selected
		);
		expect(withProjectConnectorDefault(null, tools, selected)).toBe(selected);
		expect(withProjectConnectorDefault({ system_prompt: 'ABIT-DEV-LINUX' }, tools, selected)).toBe(
			selected
		);
	});
});

describe('ChatGPT project sync responses', () => {
	const result = { count: 0, synced: 0, account_id: 'a'.repeat(64) };
	it('accepts a verified empty catalog', async () => {
		expect(await readRelayResponse(Response.json(result), 'sync')).toEqual(result);
	});
	it.each([
		'<html>',
		'{}',
		JSON.stringify({ ...result, synced: -1 }),
		JSON.stringify({ ...result, account_id: '' })
	])('rejects false sync success %s', async (body) => {
		await expect(readRelayResponse(new Response(body), 'sync')).rejects.toThrow('Incomplete');
	});
	it.each([502, 504, 520])('handles gateway %i', async (status) => {
		await expect(
			readRelayResponse(Response.json({ message: 'Cloudflare error' }, { status }), 'sync')
		).rejects.toThrow('Settings');
	});
	it('preserves login instructions', async () => {
		await expect(
			readRelayResponse(
				Response.json({ detail: 'Sign in under Settings' }, { status: 409 }),
				'sync'
			)
		).rejects.toThrow('Sign in under Settings');
	});
});
