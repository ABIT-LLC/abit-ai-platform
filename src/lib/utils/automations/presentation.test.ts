import { describe, expect, it } from 'vitest';
import type { AutomationData, AutomationResponse, AutomationRunModel } from '$lib/apis/automations';
import {
	automationAttachmentBlockReason,
	automationDataForAttachmentCapability,
	automationRunHref,
	automationTaskHref,
	describeAutomationRun,
	redactAutomationReason,
	supportsAutomationAttachments
} from './presentation';

const now = 1_800_000_000_000;
const run = (status: string, extra: Partial<AutomationRunModel> = {}): AutomationRunModel => ({
	id: 'saved-original',
	automation_id: 'agent',
	chat_id: null,
	status,
	error: null,
	created_at: (now - 1000) * 1_000_000,
	...extra
});

describe('saved automation activity', () => {
	it('does not turn an old running record into stopped or accepted work', () => {
		const info = describeAutomationRun(
			run('running', { created_at: (now - 3_600_001) * 1_000_000 }),
			now
		);
		expect(info.label).toBe('Needs status check');
		expect(info.next).toContain('original run');
		expect(info.reason).toContain('has not been confirmed');
	});
	it('keeps a completed run separate from task review and acceptance', () => {
		const info = describeAutomationRun(run('success'), now);
		expect(info.reason).toContain('review and acceptance');
		expect(info.next).toContain('independent review');
	});
	it('retains an unknown saved state without treating it as failure or completion', () => {
		expect(describeAutomationRun(run('provider-ack-lost'), now).label).toBe('Status unconfirmed');
		expect(describeAutomationRun(null, now).label).toBe('No saved runs');
	});
	it('redacts header, JSON, assignment and URL credentials before rendering reasons', () => {
		const raw =
			'Bearer abc.def-123 {"api_key":"dont-show","password":"also-secret"} secret=hidden https://name:pass@example.invalid';
		const safe = redactAutomationReason(raw);
		for (const value of ['abc.def-123', 'dont-show', 'also-secret', 'hidden', 'name:pass'])
			expect(safe).not.toContain(value);
		expect(safe).toContain('[redacted]');
	});
	it('only links saved conversations to local chat or channel routes', () => {
		expect(automationRunHref(run('success', { chat_id: 'channel:room-1' }))).toBe(
			'/channels/room-1'
		);
		expect(automationRunHref(run('success', { chat_id: 'chat-1' }))).toBe('/c/chat-1');
		expect(automationRunHref(run('success', { chat_id: 'https://outside.invalid' }))).toBeNull();
		expect(automationRunHref(run('success', { chat_id: '../private' }))).toBeNull();
	});
	it('uses the recorded ERP task and rejects invalid task metadata', () => {
		const agent = { name: 'TASK-OLD', meta: { erp_task: 'TASK-2026-06519' } } as AutomationResponse;
		expect(automationTaskHref(agent)).toBe('https://erp.abit.ai/desk/task/TASK-2026-06519');
		expect(automationTaskHref({ ...agent, meta: { erp_task: 'javascript:bad' } })).toBeNull();
	});
});

describe('automation attachment capability', () => {
	const data: AutomationData = {
		prompt: 'Keep the original text',
		model_id: 'fixture-model',
		rrule: 'FREQ=DAILY',
		continue_previous_chat: true,
		fallback_model_id: 'saved-fallback',
		target: { type: 'chat' }
	};

	it('requires the literal true capability from the responding backend', () => {
		expect(supportsAutomationAttachments(true)).toBe(true);
		for (const value of [undefined, null, false, 0, 1, 'true', 'false', {}, []]) {
			expect(supportsAutomationAttachments(value)).toBe(false);
		}
	});

	it('omits the attachment property for ordinary text-only creates on old or unloaded servers', () => {
		for (const capability of [undefined, null, false]) {
			const formData = automationDataForAttachmentCapability(data, [], capability);
			expect(formData).toEqual(data);
			expect(Object.hasOwn(formData, 'attachments')).toBe(false);
			expect(JSON.parse(JSON.stringify(formData))).not.toHaveProperty('attachments');
			expect(automationAttachmentBlockReason(capability, undefined, [], false)).toBeNull();
		}
	});

	it('omits an empty saved attachment list while preserving all other edit fields', () => {
		const saved: AutomationData = { ...data, attachments: [] };
		const original = structuredClone(saved);
		const formData = automationDataForAttachmentCapability(saved, [], undefined);
		expect(formData).toEqual(data);
		expect(formData).not.toHaveProperty('attachments');
		expect(saved).toEqual(original);
	});

	it('holds saved or cloned nonempty attachments even when the current selection was cleared', () => {
		const saved: AutomationData = { ...data, attachments: [{ id: 'saved-file' }] };
		const original = structuredClone(saved);
		for (const capability of [undefined, false]) {
			const reason = automationAttachmentBlockReason(capability, saved.attachments, [], false);
			expect(reason).toContain('Saving is paused');
			expect(reason).toContain('preserve');
			expect(() => automationDataForAttachmentCapability(saved, [], capability)).toThrow(reason!);
		}
		expect(saved).toEqual(original);
		for (const malformed of [{ id: 'opaque-reference' }, [null], [{ id: '' }]]) {
			const malformedSaved = { ...data, attachments: malformed } as unknown as AutomationData;
			for (const capability of [undefined, true]) {
				expect(() => automationDataForAttachmentCapability(malformedSaved, [], capability)).toThrow(
					'Saved attachment details could not be read'
				);
			}
			expect(malformedSaved.attachments).toBe(malformed);
		}
	});

	it('holds newly selected files instead of silently submitting a text-only draft', () => {
		const selected = [{ id: 'selected-file' }];
		expect(() => automationDataForAttachmentCapability(data, selected, false)).toThrow(
			'preserve the existing or selected files'
		);
		expect(selected).toEqual([{ id: 'selected-file' }]);
		expect(data).not.toHaveProperty('attachments');
	});

	it('holds a pending upload after capability loss even before it receives a file ID', () => {
		expect(automationAttachmentBlockReason(false, undefined, [], true)).toContain(
			'Saving is paused'
		);
		expect(() => automationDataForAttachmentCapability(data, [], undefined, true)).toThrow(
			'preserve the existing or selected files'
		);
	});

	it('submits only selected IDs and permits explicit removal when support is confirmed', () => {
		const saved: AutomationData = { ...data, attachments: [{ id: 'saved-file' }] };
		const selected = [{ id: 'new-file', clientPreview: 'not-sent' }];
		expect(automationDataForAttachmentCapability(saved, selected, true)).toEqual({
			...data,
			attachments: [{ id: 'new-file' }]
		});
		expect(automationDataForAttachmentCapability(saved, [], true)).toEqual({
			...data,
			attachments: []
		});
		expect(saved.attachments).toEqual([{ id: 'saved-file' }]);
		expect(selected[0].clientPreview).toBe('not-sent');
	});

	it('rechecks current capability at submission rather than reusing an earlier enabled state', () => {
		const selected = [{ id: 'draft-file' }];
		expect(automationDataForAttachmentCapability(data, selected, true).attachments).toEqual(
			selected
		);
		for (const current of [undefined, false, 'true']) {
			expect(() => automationDataForAttachmentCapability(data, selected, current)).toThrow(
				'This server does not support automation attachments'
			);
		}
		expect(selected).toEqual([{ id: 'draft-file' }]);
	});
});
