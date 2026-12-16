import { WEBUI_API_BASE_URL, WEBUI_BASE_URL } from '$lib/constants';
import {
	getAutomationContextMap,
	type AutomationMapAgent,
	type AutomationRunModel,
	type AutomationResponse
} from '$lib/apis/automations';

export type MapActionState = {
	operation: 'run' | 'delete';
	phase: 'checking' | 'requesting' | 'accepted' | 'watching' | 'uncertain' | 'deleted';
	baselineRunId: string | null;
	observedRunId: string | null;
	chatId: string | null;
	submitted: boolean;
};

export type MapActionOptions = {
	ownerId: string;
	token: () => string;
	onChange: (states: Record<string, MapActionState>) => void;
	onNotice: (message: string, error?: boolean) => void;
	onRefresh: () => void | Promise<void>;
};

// Keep unresolved requests across map/list and SPA route changes, scoped to the
// authenticated owner. These are UI duplicate guards, never execution authority.
const ownerLocks = new Map<
	string,
	{
		locks: Map<string, MapActionState>;
		subscribers: Set<() => void>;
	}
>();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const activeStatuses = new Set(['running', 'pending', 'queued']);

export function automationMapActionId(agent: AutomationMapAgent): string | null {
	const match = agent.href.match(/^\/automations\/([^/?#]+)\/?$/);
	return agent.kind === 'scheduled' &&
		match &&
		uuid.test(match[1]) &&
		agent.id === 'automation:' + match[1]
		? match[1]
		: null;
}

class MapRequestError extends Error {
	constructor(
		message: string,
		readonly httpStatus: number
	) {
		super(message);
		this.name = 'MapRequestError';
	}
}

const record = (value: unknown): value is Record<string, any> =>
	typeof value === 'object' && value !== null && !Array.isArray(value);

// Same ownership predicate as routers/automations.py. Scheduling, budget and
// running-state checks remain separate; a stale agent can still be edited.
export function automationMutationBlockReason(
	automation: AutomationResponse,
	ownerId: string
): string | null {
	if (
		!ownerId ||
		!record(automation) ||
		typeof automation.id !== 'string' ||
		automation.user_id !== ownerId ||
		!(automation.meta === null || record(automation.meta))
	) {
		return 'Agent ownership could not be verified.';
	}
	const meta = automation.meta ?? {};
	if (meta.governance_managed === true) {
		return 'Project-governed agent runs require ERP Project authorization.';
	}
	if (
		meta.erp_task &&
		(meta.erp_managed === true || (automation.id.startsWith('erp-') && meta.erp_managed !== false))
	) {
		return 'This agent is managed by its ERP task.';
	}
	return null;
}

export function createAutomationMapActions(options: MapActionOptions) {
	const shared = ownerLocks.get(options.ownerId) ?? {
		locks: new Map<string, MapActionState>(),
		subscribers: new Set<() => void>()
	};
	ownerLocks.set(options.ownerId, shared);
	const { locks, subscribers } = shared;
	const controllers = new Set<AbortController>();
	let disposed = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let polling = false;

	const changed = () => {
		// A disposed controller may finish an aborted preflight after its successor
		// subscribed. Broadcast even from that finally block, including empty maps.
		for (const subscriber of [...subscribers]) subscriber();
	};
	const notice = (message: string, error = false) => {
		if (!disposed) options.onNotice(message, error);
	};
	const refreshView = () => {
		if (disposed) return;
		try {
			void Promise.resolve(options.onRefresh()).catch(() => {
				notice(
					'The action readback could not be refreshed. Review saved activity before another action.',
					true
				);
			});
		} catch {
			notice(
				'The action readback could not be refreshed. Review saved activity before another action.',
				true
			);
		}
	};
	const controller = () => {
		const value = new AbortController();
		controllers.add(value);
		return value;
	};
	const request = async (path: string, method: 'GET' | 'POST' | 'DELETE', signal: AbortSignal) => {
		const token = options.token();
		if (!token) throw new Error('Please sign in again.');
		const response = await fetch(path, {
			method,
			credentials: 'same-origin',
			cache: 'no-store',
			headers: { Accept: 'application/json', authorization: 'Bearer ' + token },
			signal
		});
		if (!response.ok) {
			throw new MapRequestError(
				response.status === 409
					? 'This action is held or managed through ERP. Review the agent and its project.'
					: 'Request was not confirmed (HTTP ' + response.status + ').',
				response.status
			);
		}
		if (!/\bapplication\/(?:[\w.+-]*\+)?json\b/i.test(response.headers.get('content-type') ?? '')) {
			throw new MapRequestError(
				'The server did not return an authoritative JSON response.',
				response.status
			);
		}
		return response.json();
	};
	const path = (id: string) => WEBUI_API_BASE_URL + '/automations/' + encodeURIComponent(id);
	const readLatest = async (
		id: string,
		signal: AbortSignal
	): Promise<AutomationRunModel | null> => {
		const rows = await request(path(id) + '/runs?limit=1', 'GET', signal);
		if (
			!Array.isArray(rows) ||
			rows.some(
				(row) =>
					!record(row) ||
					typeof row.id !== 'string' ||
					row.automation_id !== id ||
					typeof row.status !== 'string' ||
					!(row.chat_id === null || typeof row.chat_id === 'string')
			)
		)
			throw new Error('Run history could not be verified.');
		return rows[0] ?? null;
	};
	const readOwnedAgent = async (id: string, signal: AbortSignal) => {
		const item = await request(path(id), 'GET', signal);
		if (!record(item) || item.id !== id) throw new Error('Agent identity could not be verified.');
		const blocked = automationMutationBlockReason(item as AutomationResponse, options.ownerId);
		if (blocked) throw new Error(blocked);
		return item;
	};
	const chatIdFromHref = (href: string | null) => {
		const match = href?.match(/^\/c\/([^/?#]+)$/);
		return match && uuid.test(match[1]) ? match[1] : null;
	};
	const readChatTasks = async (chatId: string, signal: AbortSignal) => {
		const result = await request(
			WEBUI_BASE_URL + '/api/tasks/chat/' + encodeURIComponent(chatId),
			'GET',
			signal
		);
		if (
			!record(result) ||
			!Array.isArray(result.task_ids) ||
			!result.task_ids.every((id: unknown) => typeof id === 'string')
		) {
			throw new Error('Active chat tasks could not be verified.');
		}
		return result.task_ids;
	};
	const chatComplete = async (chatId: string, signal: AbortSignal) => {
		const [tasks, value] = await Promise.all([
			readChatTasks(chatId, signal),
			request(WEBUI_API_BASE_URL + '/chats/' + encodeURIComponent(chatId), 'GET', signal)
		]);
		if (
			!record(value) ||
			value.user_id !== options.ownerId ||
			!record(value.chat) ||
			!record(value.chat.history)
		)
			return false;
		const history = value.chat.history;
		const current =
			record(history.messages) && typeof history.currentId === 'string'
				? history.messages[history.currentId]
				: null;
		return (
			tasks.length === 0 && record(current) && current.role === 'assistant' && current.done === true
		);
	};
	const preflight = async (id: string, signal: AbortSignal) => {
		const [snapshot, item, latest] = await Promise.all([
			getAutomationContextMap(options.token(), 24, signal),
			readOwnedAgent(id, signal),
			readLatest(id, signal)
		]);
		const agent = snapshot.agents.find(
			(row) => row.id === 'automation:' + id && row.kind === 'scheduled'
		);
		if (!agent) throw new Error('Agent status could not be verified.');
		const chatId = chatIdFromHref(agent.chat_href);
		const running =
			agent.status === 'running' ||
			!!(latest && activeStatuses.has(latest.status)) ||
			!!(chatId && (await readChatTasks(chatId, signal)).length);
		return { item, latest, agent, chatId, running };
	};
	const begin = (id: string, operation: 'run' | 'delete') => {
		if (disposed || !options.ownerId || !uuid.test(id) || locks.has(id)) return null;
		const state: MapActionState = {
			operation,
			phase: 'checking',
			baselineRunId: null,
			observedRunId: null,
			chatId: null,
			submitted: false
		};
		locks.set(id, state); // Synchronous, before the first await.
		changed();
		return state;
	};

	const schedule = () => {
		clearTimeout(timer);
		if (!disposed && !document.hidden && locks.size) {
			timer = setTimeout(() => {
				void reconcile();
			}, 3000);
		}
	};
	const reconcile = async () => {
		if (disposed || document.hidden || polling || !locks.size) return;
		polling = true;
		const control = controller();
		try {
			const snapshot = await getAutomationContextMap(options.token(), 24, control.signal);
			for (const [id, state] of locks) {
				if (disposed || control.signal.aborted) break;
				const agent = snapshot.agents.find((row) => row.id === 'automation:' + id);
				if (state.phase === 'deleted') {
					if (!agent) locks.delete(id);
					continue;
				}
				if (
					state.operation !== 'run' ||
					!['accepted', 'watching', 'uncertain'].includes(state.phase) ||
					!agent
				)
					continue;
				try {
					const latest = await readLatest(id, control.signal);
					state.observedRunId = latest && latest.id !== state.baselineRunId ? latest.id : null;
					// POST /run returns no original run/request ID. Neither an accepted
					// request nor a lost acknowledgement can be settled by a different
					// later run. Record its identity only as an observation; retain the lock.
					if (state.phase === 'accepted' || state.phase === 'uncertain') continue;
					if (agent.status === 'running' || (latest && activeStatuses.has(latest.status))) continue;
					// No request was sent while watching. Resolve only the pinned
					// existing run, or the same known chat when its run row was absent.
					if (state.baselineRunId) {
						if (
							!latest ||
							latest.id !== state.baselineRunId ||
							!['success', 'error'].includes(latest.status)
						)
							continue;
						if (latest.chat_id && !uuid.test(latest.chat_id)) continue;
						if (latest.chat_id && !(await chatComplete(latest.chat_id, control.signal))) continue;
					} else if (!state.chatId) {
						continue;
					}
					if (state.chatId && !(await chatComplete(state.chatId, control.signal))) continue;
					locks.delete(id);
				} catch {
					// Preserve the lock while any authoritative readback is unavailable.
				}
			}
		} catch {
			// A read failure must never trigger a POST/DELETE or release an uncertain lock.
		} finally {
			controllers.delete(control);
			polling = false;
			changed();
			schedule();
		}
	};

	const play = async (id: string, name: string) => {
		const state = begin(id, 'run');
		if (!state) return;
		const control = controller();
		try {
			const fresh = await preflight(id, control.signal);
			state.baselineRunId = fresh.latest?.id ?? null;
			state.chatId = fresh.chatId;
			if (fresh.running) {
				state.phase = 'watching';
				notice(name + ' is already running. No new start request was sent.');
				return;
			}
			if (fresh.item.is_stale === true) {
				throw new Error(
					'This agent has used its attempt budget. Review its configuration before another run.'
				);
			}
			if (disposed || control.signal.aborted) return;
			state.phase = 'requesting';
			state.submitted = true;
			changed();
			const result = await request(path(id) + '/run', 'POST', control.signal);
			if (!record(result) || result.id !== id) {
				throw new Error('The server did not confirm the original start request.');
			}
			state.phase = 'accepted';
			notice('Start requested for ' + name + '. Open its activity to verify progress.');
		} catch (error) {
			const rejected =
				error instanceof MapRequestError &&
				error.httpStatus >= 400 &&
				error.httpStatus < 500 &&
				error.httpStatus !== 408;
			if (state.submitted && !rejected) {
				state.phase = 'uncertain';
				notice(
					'The start request is unconfirmed. It will not be retried. Review the agent activity.',
					true
				);
			} else {
				locks.delete(id);
				if (!control.signal.aborted)
					notice(error instanceof Error ? error.message : 'Unable to start this agent.', true);
			}
		} finally {
			if (!state.submitted && state.phase === 'checking') locks.delete(id);
			controllers.delete(control);
			changed();
			schedule();
			refreshView();
		}
	};

	const remove = async (id: string, name: string) => {
		const state = begin(id, 'delete');
		if (!state) return;
		const control = controller();
		try {
			const first = await preflight(id, control.signal);
			if (first.running)
				throw new Error('This agent is running. Wait for it to finish before deleting it.');
			if (disposed || control.signal.aborted) return;
			if (
				!window.confirm(
					'Permanently delete "' + name + '" and all its run history? This cannot be undone.'
				)
			)
				return;
			// Confirmation can remain open while execution changes. Read again before sending.
			const fresh = await preflight(id, control.signal);
			if (fresh.running)
				throw new Error('This agent started running. No deletion request was sent.');
			if (disposed || control.signal.aborted) return;
			state.baselineRunId = fresh.latest?.id ?? null;
			state.phase = 'requesting';
			state.submitted = true;
			changed();
			const result = await request(path(id) + '/delete', 'DELETE', control.signal);
			if (result !== true) throw new Error('The server did not confirm deletion.');
			state.phase = 'deleted';
			notice('Deletion confirmed for ' + name + '. Refreshing the recorded map.');
		} catch (error) {
			if (state.submitted) {
				state.phase = 'uncertain';
				notice(
					'Deletion is unconfirmed and will not be retried. Refresh the map and review the agent.',
					true
				);
			} else {
				locks.delete(id);
				if (!control.signal.aborted)
					notice(error instanceof Error ? error.message : 'Unable to delete this agent.', true);
			}
		} finally {
			if (!state.submitted) locks.delete(id);
			controllers.delete(control);
			changed();
			schedule();
			refreshView();
		}
	};

	const visibility = () => {
		clearTimeout(timer);
		if (!document.hidden) void reconcile();
	};
	const receive = () => {
		if (disposed) return;
		options.onChange(Object.fromEntries([...locks].map(([id, value]) => [id, { ...value }])));
		schedule();
	};
	subscribers.add(receive);
	document.addEventListener('visibilitychange', visibility);
	receive();
	return {
		play,
		remove,
		dispose: () => {
			disposed = true;
			subscribers.delete(receive);
			clearTimeout(timer);
			document.removeEventListener('visibilitychange', visibility);
			for (const control of controllers) control.abort();
			controllers.clear();
		}
	};
}
