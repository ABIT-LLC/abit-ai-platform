export async function readRelayResponse(response: Response, route: string) {
	const data = await response.json().catch(() => null);
	if (!response.ok) {
		const detail = data?.detail ?? data?.message;
		if (response.status === 401) throw new Error('Sign in to ABiT again.');
		if (
			response.status === 502 ||
			response.status === 504 ||
			response.status >= 520 ||
			/cloudflare/i.test(String(detail))
		)
			throw new Error(
				'ChatGPT connection interrupted. Check Settings → ChatGPT account before retrying.'
			);
		throw new Error(
			typeof detail === 'string' && detail.length <= 300
				? detail
				: 'ChatGPT relay HTTP ' + response.status
		);
	}
	const count = (value: unknown) =>
		typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	if (
		!data ||
		data.ok === false ||
		(route === 'jobs'
			? !Array.isArray(data.jobs)
			: !count(data.count) ||
				typeof data.account_id !== 'string' ||
				!/^[a-f0-9]{64}$/.test(data.account_id) ||
				(route === 'sync' && !count(data.synced)))
	) {
		throw new Error('Incomplete ChatGPT response. Refresh to check project status.');
	}
	return data;
}
