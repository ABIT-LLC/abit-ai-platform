import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AutomationResponse, AutomationContextMap } from '$lib/apis/automations';
import { getAutomationContextMap } from '$lib/apis/automations';
import {
	automationMutationBlockReason,
	createAutomationMapActions,
	type MapActionState
} from './mapActions';

vi.mock('$lib/constants', () => ({ WEBUI_API_BASE_URL: '/api/v1', WEBUI_BASE_URL: '' }));
vi.mock('$lib/apis/automations', () => ({ getAutomationContextMap: vi.fn() }));

const id = '11111111-1111-4111-8111-111111111111';
const chatId = '22222222-2222-4222-8222-222222222222';
let ownerSequence = 0;
let owner: string;
let doc: AutomationResponse;
let rows: any[];
let snapshot: AutomationContextMap;
let taskIds: string[];
let states: Record<string, MapActionState>;
let controllers: ReturnType<typeof createAutomationMapActions>[];
let fetchMock: ReturnType<typeof vi.fn>;
let confirmMock: ReturnType<typeof vi.fn>;
let notice: ReturnType<typeof vi.fn>;
let refresh: ReturnType<typeof vi.fn>;

const response = (value: unknown, status = 200) =>
	new Response(JSON.stringify(value), {
		status,
		headers: { 'content-type': 'application/json' }
	});
const currentAgent = () => snapshot.agents[0];
const mutations = (method: string) =>
	fetchMock.mock.calls.filter((call) => call[1]?.method === method);
const deferred = <T>() => {
	let resolve!: (value: T) => void;
	const promise = new Promise<T>((done) => {
		resolve = done;
	});
	return { promise, resolve };
};
const controller = (ownerId = owner) => {
	const value = createAutomationMapActions({
		ownerId,
		token: () => 'synthetic-test-token',
		onChange: (value) => {
			states = value;
		},
		onNotice: notice,
		onRefresh: refresh
	});
	controllers.push(value);
	return value;
};

beforeEach(() => {
	vi.useFakeTimers();
	owner = 'fixture-owner-' + ++ownerSequence;
	doc = {
		id,
		user_id: owner,
		name: 'Fixture agent',
		folder_id: null,
		data: { prompt: 'Read fixture only', model_id: 'fixture', rrule: 'FREQ=DAILY' },
		meta: {},
		is_active: true,
		last_run_at: null,
		next_run_at: null,
		created_at: 1,
		updated_at: 1,
		last_run: null,
		next_runs: null
	};
	rows = [];
	taskIds = [];
	states = {};
	controllers = [];
	notice = vi.fn();
	refresh = vi.fn(async () => {});
	confirmMock = vi.fn(() => true);
	snapshot = {
		contexts: [{ id: null, name: 'Unassigned context' }],
		agents: [
			{
				id: 'automation:' + id,
				name: doc.name,
				kind: 'scheduled',
				context_id: null,
				status: 'idle',
				last_activity: null,
				next_run: null,
				model: 'fixture',
				enabled: true,
				href: '/automations/' + id,
				chat_href: null,
				last_error: false
			}
		],
		edges: [],
		generated_at: 1000,
		stale_hours: 24
	};
	vi.mocked(getAutomationContextMap).mockReset();
	vi.mocked(getAutomationContextMap).mockImplementation(async () => snapshot);
	vi.stubGlobal('document', {
		hidden: false,
		addEventListener: vi.fn(),
		removeEventListener: vi.fn()
	});
	vi.stubGlobal('window', { confirm: confirmMock });
	fetchMock = vi.fn(async (url: string, options: RequestInit) => {
		const method = options.method ?? 'GET';
		if (url === '/api/v1/automations/' + id && method === 'GET') return response(doc);
		if (url.endsWith('/runs?limit=1') && method === 'GET') return response(rows);
		if (url.endsWith('/run') && method === 'POST') return response(doc);
		if (url.endsWith('/delete') && method === 'DELETE') return response(true);
		if (url === '/api/tasks/chat/' + chatId && method === 'GET')
			return response({ task_ids: taskIds });
		if (url === '/api/v1/chats/' + chatId && method === 'GET') {
			return response({
				user_id: owner,
				chat: {
					history: { currentId: 'reply', messages: { reply: { role: 'assistant', done: true } } }
				}
			});
		}
		throw new Error('Unexpected fixture request: ' + method + ' ' + url);
	});
	vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
	for (const value of controllers) value.dispose();
	vi.clearAllTimers();
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('guarded automation map actions', () => {
	it('matches the backend owner, governed and ERP predicates without blocking ordinary stale edits', () => {
		expect(automationMutationBlockReason(doc, owner)).toBeNull();
		expect(automationMutationBlockReason(doc, 'another-owner')).toContain('ownership');
		expect(
			automationMutationBlockReason({ ...doc, meta: { governance_managed: true } }, owner)
		).toContain('Project');
		expect(
			automationMutationBlockReason(
				{ ...doc, meta: { erp_task: 'TASK-fixture', erp_managed: true } },
				owner
			)
		).toContain('ERP');
		expect(
			automationMutationBlockReason(
				{ ...doc, id: 'erp-fixture', meta: { erp_task: 'TASK-fixture' } },
				owner
			)
		).toContain('ERP');
		expect(
			automationMutationBlockReason(
				{ ...doc, id: 'erp-fixture', meta: { erp_task: 'TASK-fixture', erp_managed: false } },
				owner
			)
		).toBeNull();
		expect(automationMutationBlockReason({ ...doc, is_stale: true }, owner)).toBeNull();
	});

	it.each(['foreign', 'governed', 'erp'])(
		'sends no mutation when fresh ownership is %s',
		async (kind) => {
			if (kind === 'foreign') doc.user_id = 'another-owner';
			else
				doc.meta =
					kind === 'governed'
						? { governance_managed: true }
						: { erp_task: 'TASK-fixture', erp_managed: true };
			const actions = controller();
			await actions.play(id, doc.name);
			await actions.remove(id, doc.name);
			expect(mutations('POST')).toHaveLength(0);
			expect(mutations('DELETE')).toHaveLength(0);
			expect(confirmMock).not.toHaveBeenCalled();
		}
	);

	it.each(['map', 'run', 'chat'])('does not start over an active %s observation', async (kind) => {
		if (kind === 'map') currentAgent().status = 'running';
		if (kind === 'run')
			rows = [{ id: 'existing-run', automation_id: id, status: 'queued', chat_id: null }];
		if (kind === 'chat') {
			currentAgent().chat_href = '/c/' + chatId;
			taskIds = ['active-task'];
		}
		await controller().play(id, doc.name);
		expect(mutations('POST')).toHaveLength(0);
		expect(states[id].phase).toBe('watching');
		expect(states[id].submitted).toBe(false);
	});

	it('keeps one original POST under a double click', async () => {
		const actions = controller();
		await Promise.all([actions.play(id, doc.name), actions.play(id, doc.name)]);
		expect(mutations('POST')).toHaveLength(1);
		expect(states[id].phase).toBe('accepted');
	});

	it('retains lost-response uncertainty across a route and observes later runs without attribution or replay', async () => {
		const original = fetchMock.getMockImplementation()!;
		fetchMock.mockImplementation(async (url, options) => {
			if (options.method === 'POST') throw new TypeError('Synthetic connection loss after send');
			return original(url, options);
		});
		rows = [{ id: 'baseline-run', automation_id: id, status: 'success', chat_id: null }];
		const first = controller();
		await first.play(id, doc.name);
		expect(states[id].baselineRunId).toBe('baseline-run');
		expect(states[id].phase).toBe('uncertain');
		first.dispose();
		const next = controller();
		expect(states[id].phase).toBe('uncertain'); // Initial shared snapshot.
		rows = [{ id: 'independent-later-run', automation_id: id, status: 'success', chat_id: null }];
		await vi.advanceTimersByTimeAsync(3000);
		expect(states[id].observedRunId).toBe('independent-later-run');
		expect(states[id].phase).toBe('uncertain');
		await next.play(id, doc.name);
		expect(mutations('POST')).toHaveLength(1);
		expect(
			notice.mock.calls.some(([text]) => /completed|our run|original run finished/i.test(text))
		).toBe(false);
	});

	it('does not settle an acknowledged request from an unrelated terminal run', async () => {
		const actions = controller();
		await actions.play(id, doc.name);
		rows = [{ id: 'unrelated-terminal-run', automation_id: id, status: 'success', chat_id: null }];
		await vi.advanceTimersByTimeAsync(3000);
		expect(states[id].phase).toBe('accepted');
		await actions.play(id, doc.name);
		expect(mutations('POST')).toHaveLength(1);
	});

	it('requires deletion confirmation and rereads the running guard after the dialog', async () => {
		confirmMock.mockImplementation(() => {
			currentAgent().status = 'running';
			return true;
		});
		await controller().remove(id, doc.name);
		expect(confirmMock).toHaveBeenCalledOnce();
		expect(vi.mocked(getAutomationContextMap)).toHaveBeenCalledTimes(2);
		expect(mutations('DELETE')).toHaveLength(0);
		expect(states[id]).toBeUndefined();
	});

	it('does not delete after a cancelled confirmation', async () => {
		confirmMock.mockReturnValue(false);
		await controller().remove(id, doc.name);
		expect(mutations('DELETE')).toHaveLength(0);
		expect(states[id]).toBeUndefined();
	});

	it('accepts only true as the original deletion acknowledgement', async () => {
		const original = fetchMock.getMockImplementation()!;
		fetchMock.mockImplementation(async (url, options) =>
			options.method === 'DELETE' ? response({ deleted: true }) : original(url, options)
		);
		const first = controller();
		await first.remove(id, doc.name);
		expect(states[id].phase).toBe('uncertain');
		first.dispose();
		const next = controller();
		await next.remove(id, doc.name);
		await vi.advanceTimersByTimeAsync(6000);
		expect(mutations('DELETE')).toHaveLength(1);
		expect(states[id].phase).toBe('uncertain');
	});

	it('confirms one DELETE and refreshes its original map instead of changing unrelated cards', async () => {
		const actions = controller();
		await Promise.all([actions.remove(id, doc.name), actions.remove(id, doc.name)]);
		expect(mutations('DELETE')).toHaveLength(1);
		expect(states[id].phase).toBe('deleted');
		expect(refresh).toHaveBeenCalledOnce();
	});

	it('aborts disposed preflight reads without sending an action', async () => {
		const started = deferred<void>();
		const original = fetchMock.getMockImplementation()!;
		fetchMock.mockImplementation((url, options) => {
			if (url === '/api/v1/automations/' + id) {
				started.resolve(undefined);
				return new Promise((_resolve, reject) => {
					options.signal?.addEventListener('abort', () =>
						reject(new DOMException('Disposed', 'AbortError'))
					);
				});
			}
			return original(url, options);
		});
		const first = controller();
		const running = first.play(id, doc.name);
		await started.promise;
		first.dispose();
		controller(); // Mount the successor before the old aborted request finishes.
		expect(states[id].phase).toBe('checking');
		await running;
		expect(states[id]).toBeUndefined();
		expect(mutations('POST')).toHaveLength(0);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('preserves uncertainty if disposal aborts an already submitted POST', async () => {
		const submitted = deferred<void>();
		const original = fetchMock.getMockImplementation()!;
		fetchMock.mockImplementation((url, options) => {
			if (options.method === 'POST') {
				submitted.resolve(undefined);
				return new Promise((_resolve, reject) => {
					options.signal?.addEventListener('abort', () =>
						reject(new DOMException('Disposed', 'AbortError'))
					);
				});
			}
			return original(url, options);
		});
		const first = controller();
		const running = first.play(id, doc.name);
		await submitted.promise;
		first.dispose();
		await running;
		const next = controller();
		expect(states[id].phase).toBe('uncertain');
		await next.play(id, doc.name);
		expect(mutations('POST')).toHaveLength(1);
	});

	it('broadcasts to an already-mounted same-owner controller and keeps its polling alive', async () => {
		const first = controller();
		const secondChanges = vi.fn();
		const second = createAutomationMapActions({
			ownerId: owner,
			token: () => 'synthetic-test-token',
			onChange: secondChanges,
			onNotice: vi.fn(),
			onRefresh: vi.fn()
		});
		controllers.push(second);
		expect(secondChanges).toHaveBeenLastCalledWith({});
		await first.play(id, doc.name);
		expect(secondChanges.mock.calls.at(-1)?.[0][id].phase).toBe('accepted');
		first.dispose();
		const before = vi.mocked(getAutomationContextMap).mock.calls.length;
		await vi.advanceTimersByTimeAsync(3000);
		expect(vi.mocked(getAutomationContextMap).mock.calls.length).toBeGreaterThan(before);
		expect(mutations('POST')).toHaveLength(1);
	});

	it('keeps watching the pinned existing run when a different latest row becomes terminal', async () => {
		rows = [{ id: 'original-existing-run', automation_id: id, status: 'running', chat_id: null }];
		await controller().play(id, doc.name);
		expect(states[id].phase).toBe('watching');
		rows = [{ id: 'unrelated-run', automation_id: id, status: 'success', chat_id: null }];
		await vi.advanceTimersByTimeAsync(3000);
		expect(states[id].phase).toBe('watching');
		expect(states[id].baselineRunId).toBe('original-existing-run');
		rows = [{ id: 'original-existing-run', automation_id: id, status: 'success', chat_id: null }];
		await vi.advanceTimersByTimeAsync(3000);
		expect(states[id]).toBeUndefined();
		expect(mutations('POST')).toHaveLength(0);
	});

	it('does not share a previous owner lock with another account', async () => {
		const first = controller();
		await first.play(id, doc.name);
		first.dispose();
		controller('other-account');
		expect(states).toEqual({});
	});

	it('stops readback polling on dispose and never polls a hidden page', async () => {
		const actions = controller();
		await actions.play(id, doc.name);
		const before = vi.mocked(getAutomationContextMap).mock.calls.length;
		(document as any).hidden = true;
		await vi.advanceTimersByTimeAsync(6000);
		expect(vi.mocked(getAutomationContextMap)).toHaveBeenCalledTimes(before);
		actions.dispose();
		expect(vi.getTimerCount()).toBe(0);
	});
});
