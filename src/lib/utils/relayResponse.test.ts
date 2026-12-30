import { it, expect } from 'vitest';
import { readRelayResponse } from './relayResponse';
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
		readRelayResponse(Response.json({ detail: 'Sign in under Settings' }, { status: 409 }), 'sync')
	).rejects.toThrow('Sign in under Settings');
});
