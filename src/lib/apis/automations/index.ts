import { WEBUI_API_BASE_URL } from '$lib/constants';

export type AutomationTerminalConfig = {
	server_id: string;
	cwd?: string;
};

export type AutomationTarget = {
	type: 'chat' | 'channel';
	channel_id?: string | null;
};

export type AutomationAttachment = { id: string };

export type AutomationData = {
	attachments?: AutomationAttachment[];
	prompt: string;
	model_id: string;
	fallback_model_id?: string | null;
	continue_previous_chat?: boolean;
	rrule: string;
	terminal?: AutomationTerminalConfig;
	target?: AutomationTarget | null;
};

export type AutomationForm = {
	name: string;
	folder_id?: string | null;
	data: AutomationData;
	meta?: {
		system_prompt?: string;
		temperature?: number;
		max_tokens?: number;
		webhook?: string;
	};
	is_active?: boolean;
	attempt_limit?: number;
};

export type AutomationRunModel = {
	id: string;
	automation_id: string;
	chat_id: string | null;
	status: string;
	error: string | null;
	created_at: number;
	attempt_number?: number | null;
	cycle?: number | null;
};

export type AutomationResponse = {
	id: string;
	user_id: string;
	folder_id: string | null;
	name: string;
	data: AutomationData;
	meta: Record<string, any> | null;
	is_active: boolean;
	attempt_limit?: number;
	attempts_used?: number;
	is_stale?: boolean;
	last_run_at: number | null;
	next_run_at: number | null;

	created_at: number;
	updated_at: number;
	last_run: AutomationRunModel | null;
	next_runs: number[] | null;
};

export const getAutomationItems = async (
	token: string,
	query: string | null,
	status: string | null,
	page: number,
	folder_id?: string | null
): Promise<{ items: AutomationResponse[]; total: number }> => {
	let error = null;

	const searchParams = new URLSearchParams();
	if (query) {
		searchParams.append('query', query);
	}
	if (status && status !== 'all') {
		searchParams.append('status', status);
	}
	if (page) {
		searchParams.append('page', page.toString());
	}
	if (folder_id !== undefined && folder_id !== null) {
		searchParams.append('folder_id', folder_id);
	}

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/list?${searchParams.toString()}`, {
		method: 'GET',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		}
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const createAutomation = async (token: string, form: AutomationForm) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/create`, {
		method: 'POST',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		},
		body: JSON.stringify(form)
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const getAutomationById = async (token: string, id: string) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/${id}`, {
		method: 'GET',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		}
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const updateAutomationById = async (token: string, id: string, form: AutomationForm) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/${id}/update`, {
		method: 'POST',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		},
		body: JSON.stringify(form)
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const toggleAutomationById = async (token: string, id: string) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/${id}/toggle`, {
		method: 'POST',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		}
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const runAutomationById = async (token: string, id: string) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/${id}/run`, {
		method: 'POST',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		}
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const deleteAutomationById = async (token: string, id: string) => {
	let error = null;

	const res = await fetch(`${WEBUI_API_BASE_URL}/automations/${id}/delete`, {
		method: 'DELETE',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/json',
			authorization: `Bearer ${token}`
		}
	})
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

export const getAutomationRuns = async (
	token: string,
	id: string,
	skip: number = 0,
	limit: number = 50
) => {
	let error = null;

	const res = await fetch(
		`${WEBUI_API_BASE_URL}/automations/${id}/runs?skip=${skip}&limit=${limit}`,
		{
			method: 'GET',
			headers: {
				Accept: 'application/json',
				'Content-Type': 'application/json',
				authorization: `Bearer ${token}`
			}
		}
	)
		.then(async (res) => {
			if (!res.ok) throw await res.json();
			return res.json();
		})
		.catch((err) => {
			error = err.detail;
			console.error(err);
			return null;
		});

	if (error) {
		throw error;
	}

	return res;
};

// Owner-scoped observations used by the Agent map and daily summary.
export type AutomationActivityState = 'running' | 'idle' | 'stale' | 'disabled';

export type AutomationMapContext = { id: string | null; name: string };
export type AutomationMapAgent = {
	id: string;
	name: string;
	kind: 'scheduled' | 'chat';
	context_id: string | null;
	status: AutomationActivityState;
	last_activity: number | null;
	next_run: number | null;
	model: string;
	enabled: boolean;
	href: string;
	chat_href: string | null;
	last_error: boolean;
};
export type AutomationMapEdge = { source: string; target: string; label: string };
export type AutomationContextMap = {
	contexts: AutomationMapContext[];
	agents: AutomationMapAgent[];
	edges: AutomationMapEdge[];
	generated_at: number;
	stale_hours: number;
};

export type AutomationReportedUpdate = { text: string; at: number; chat_href: string };
export type AutomationDailyAgent = {
	id: string;
	name: string;
	runs: number;
	succeeded: number;
	failed: number;
	last_at: number;
	last_status: string | null;
	last_chat_href: string | null;
	last_error?: string;
	reported_updates: AutomationReportedUpdate[];
};
export type AutomationDailyActivity = {
	date: string;
	timezone: string;
	totals: { runs: number; succeeded: number; failed: number; agents: number };
	truncated: boolean;
	agents: AutomationDailyAgent[];
	source: string;
	note: string;
};

const activityRecord = (value: unknown): value is Record<string, unknown> =>
	typeof value === 'object' && value !== null && !Array.isArray(value);
const activityNumber = (value: unknown): value is number =>
	typeof value === 'number' && Number.isFinite(value) && value >= 0;
const activityNullableString = (value: unknown) => value === null || typeof value === 'string';
const activityNullableNumber = (value: unknown) => value === null || activityNumber(value);
const activityStates = new Set(['running', 'idle', 'stale', 'disabled']);

const getActivityReadback = async (
	token: string,
	path: string,
	signal?: AbortSignal
): Promise<unknown> => {
	if (!token) throw new Error('Please sign in again.');
	const response = await fetch(WEBUI_API_BASE_URL + '/automations/' + path, {
		method: 'GET',
		credentials: 'same-origin',
		cache: 'no-store',
		headers: { Accept: 'application/json', authorization: 'Bearer ' + token },
		signal
	});
	if (!response.ok) {
		throw new Error('Activity readback unavailable (HTTP ' + response.status + ').');
	}
	if (!/\bapplication\/(?:[\w.+-]*\+)?json\b/i.test(response.headers.get('content-type') ?? '')) {
		throw new Error('Activity readback did not return JSON.');
	}
	return response.json();
};

export const getAutomationContextMap = async (
	token: string,
	staleHours = 24,
	signal?: AbortSignal
): Promise<AutomationContextMap> => {
	if (!Number.isInteger(staleHours) || staleHours < 1 || staleHours > 8760) {
		throw new Error('Invalid inactivity threshold.');
	}
	const value = await getActivityReadback(token, 'context-map?stale_hours=' + staleHours, signal);
	if (
		!activityRecord(value) ||
		!Array.isArray(value.contexts) ||
		!Array.isArray(value.agents) ||
		!Array.isArray(value.edges) ||
		!activityNumber(value.generated_at) ||
		value.stale_hours !== staleHours ||
		!value.contexts.every(
			(context) =>
				activityRecord(context) &&
				activityNullableString(context.id) &&
				typeof context.name === 'string'
		) ||
		!value.agents.every(
			(agent) =>
				activityRecord(agent) &&
				typeof agent.id === 'string' &&
				typeof agent.name === 'string' &&
				(agent.kind === 'scheduled' || agent.kind === 'chat') &&
				activityNullableString(agent.context_id) &&
				typeof agent.status === 'string' &&
				activityStates.has(agent.status) &&
				activityNullableNumber(agent.last_activity) &&
				activityNullableNumber(agent.next_run) &&
				typeof agent.model === 'string' &&
				typeof agent.enabled === 'boolean' &&
				typeof agent.href === 'string' &&
				activityNullableString(agent.chat_href) &&
				typeof agent.last_error === 'boolean'
		)
	) {
		throw new Error('Agent map readback is incomplete.');
	}
	const ids = new Set(value.agents.map((agent) => agent.id));
	const contextIds = new Set(value.contexts.map((context) => context.id));
	if (
		ids.size !== value.agents.length ||
		contextIds.size !== value.contexts.length ||
		!value.agents.every((agent) => contextIds.has(agent.context_id)) ||
		!value.edges.every(
			(edge) =>
				activityRecord(edge) &&
				typeof edge.source === 'string' &&
				typeof edge.target === 'string' &&
				typeof edge.label === 'string' &&
				ids.has(edge.source) &&
				ids.has(edge.target)
		)
	) {
		throw new Error('Agent communication readback is incomplete.');
	}
	return value as unknown as AutomationContextMap;
};

export const getAutomationDailyActivity = async (
	token: string,
	day: string,
	timezone: string,
	signal?: AbortSignal
): Promise<AutomationDailyActivity> => {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !timezone || timezone.length > 64) {
		throw new Error('Invalid summary date or timezone.');
	}
	const params = new URLSearchParams({ day, timezone });
	const value = await getActivityReadback(token, 'activity/daily?' + params.toString(), signal);
	const totals = activityRecord(value) && activityRecord(value.totals) ? value.totals : null;
	if (
		!activityRecord(value) ||
		value.date !== day ||
		value.timezone !== timezone ||
		!totals ||
		!['runs', 'succeeded', 'failed', 'agents'].every((key) => activityNumber(totals[key])) ||
		typeof value.truncated !== 'boolean' ||
		typeof value.source !== 'string' ||
		typeof value.note !== 'string' ||
		!Array.isArray(value.agents) ||
		!value.agents.every(
			(agent) =>
				activityRecord(agent) &&
				typeof agent.id === 'string' &&
				typeof agent.name === 'string' &&
				['runs', 'succeeded', 'failed', 'last_at'].every((key) => activityNumber(agent[key])) &&
				activityNullableString(agent.last_status) &&
				activityNullableString(agent.last_chat_href) &&
				(agent.last_error === undefined || typeof agent.last_error === 'string') &&
				Array.isArray(agent.reported_updates) &&
				agent.reported_updates.every(
					(update) =>
						activityRecord(update) &&
						typeof update.text === 'string' &&
						activityNumber(update.at) &&
						typeof update.chat_href === 'string'
				)
		)
	) {
		throw new Error('Daily activity readback is incomplete.');
	}
	return value as unknown as AutomationDailyActivity;
};
