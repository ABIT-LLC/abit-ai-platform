import { describe, expect, it } from 'vitest';
import type { AutomationResponse, AutomationRunModel } from '$lib/apis/automations';
import {
	automationRunHref,
	automationTaskHref,
	describeAutomationRun,
	redactAutomationReason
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
