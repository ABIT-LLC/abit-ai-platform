import type {
	AutomationAttachment,
	AutomationData,
	AutomationResponse,
	AutomationRunModel
} from '$lib/apis/automations';

export type RunPresentation = {
	label: string;
	reason: string;
	next: string;
	tone: 'success' | 'error' | 'waiting' | 'neutral';
};

export const redactAutomationReason = (value: unknown): string =>
	String(value ?? '')
		.replace(/<[^>]*>/g, ' ')
		.replace(/\\n/g, '\n')
		.replace(/(bearer\s+)[\w.~-]+/gi, '$1[redacted]')
		.replace(
			/((?:["']?)(?:token|password|secret|api[_-]?key|authorization)(?:["']?)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}]+)/gi,
			'$1[redacted]'
		)
		.replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/gi, '$1[redacted]@')
		.trim();

export const describeAutomationRun = (
	run: AutomationRunModel | null | undefined,
	now = Date.now()
): RunPresentation => {
	if (!run)
		return {
			label: 'No saved runs',
			reason: 'No execution record has been saved for this agent.',
			next: 'Review its schedule and permissions before starting work.',
			tone: 'neutral'
		};
	const state = String(run.status ?? '').toLowerCase();
	// The response has no heartbeat or lease. Age asks for reconciliation; it
	// cannot establish whether a provider is active, stopped, or safe to retry.
	const oldRunning =
		state === 'running' &&
		Number.isFinite(run.created_at) &&
		now - run.created_at / 1_000_000 > 3_600_000;
	if (oldRunning)
		return {
			label: 'Needs status check',
			reason: 'The saved record still says Running. Current execution has not been confirmed.',
			next: 'Reconcile the original run before retrying. Do not start a duplicate.',
			tone: 'waiting'
		};
	const labels: Record<string, string> = {
		running: 'Running · saved record',
		queued: 'Queued',
		pending: 'Queued',
		success: 'Run finished',
		error: 'Failed',
		failed: 'Failed',
		deferred: 'Waiting',
		cancelled: 'Stopped',
		canceled: 'Stopped',
		blocked: 'Blocked'
	};
	const defaults: Record<string, string> = {
		running: 'The saved execution record reports a run in progress.',
		queued: 'The run is waiting to start.',
		pending: 'The run is waiting to start.',
		success: 'The run finished. Task completion still requires its review and acceptance checks.',
		error: 'The run ended with an error, but no explanation was saved.',
		failed: 'The run ended with an error, but no explanation was saved.',
		deferred: 'This attempt was postponed. It did not start a new execution.',
		blocked: 'The run cannot continue until its blocker is resolved.',
		cancelled: 'The saved run is marked stopped.',
		canceled: 'The saved run is marked stopped.'
	};
	const needsReview = ['deferred', 'error', 'failed', 'blocked', 'cancelled', 'canceled'].includes(
		state
	);
	return {
		label: labels[state] ?? 'Status unconfirmed',
		reason: (
			redactAutomationReason(run.error) ||
			defaults[state] ||
			'A reliable execution status is not available.'
		).slice(0, 350),
		next: needsReview
			? 'Review the original run and resolve its blocker before retrying. Do not start a duplicate.'
			: state === 'success'
				? 'Check the linked task for its next step or independent review.'
				: ['running', 'queued', 'pending'].includes(state)
					? 'Wait for the next saved update.'
					: 'Refresh and reconcile the original status before starting another run.',
		tone: ['error', 'failed', 'blocked'].includes(state)
			? 'error'
			: state === 'success'
				? 'success'
				: labels[state]
					? 'waiting'
					: 'neutral'
	};
};

export const automationTaskHref = (automation: AutomationResponse): string | null => {
	const recorded = automation.meta?.erp_task;
	const task =
		typeof recorded === 'string'
			? recorded
			: automation.name.match(/\bTASK-[A-Za-z0-9-]{1,64}\b/)?.[0];
	return task && /^TASK-[A-Za-z0-9-]{1,64}$/.test(task)
		? 'https://erp.abit.ai/desk/task/' + encodeURIComponent(task)
		: null;
};

export const automationRunHref = (run: AutomationRunModel): string | null => {
	const id = run.chat_id;
	if (!id) return null;
	if (/^channel:[a-z0-9_-]{1,128}$/i.test(id))
		return '/channels/' + encodeURIComponent(id.slice(8));
	return /^[a-z0-9_-]{1,128}$/i.test(id) ? '/c/' + encodeURIComponent(id) : null;
};

// This is a capability of the responding backend, not an app-version guess or
// a permission grant. Old or unloaded /api/config responses must stay text-only.
export const supportsAutomationAttachments = (capability: unknown): boolean => capability === true;

export const automationAttachmentBlockReason = (
	capability: unknown,
	savedAttachments: unknown,
	selectedAttachments: readonly AutomationAttachment[],
	pendingAttachments: boolean
): string | null => {
	const malformedSavedAttachments =
		savedAttachments != null &&
		(!Array.isArray(savedAttachments) ||
			savedAttachments.some(
				(attachment) =>
					!attachment ||
					typeof attachment !== 'object' ||
					Array.isArray(attachment) ||
					typeof attachment.id !== 'string' ||
					!attachment.id
			));
	if (malformedSavedAttachments) {
		return 'Saved attachment details could not be read. Saving is paused to preserve them.';
	}
	if (supportsAutomationAttachments(capability)) return null;
	const hasSavedAttachments =
		savedAttachments != null && (!Array.isArray(savedAttachments) || savedAttachments.length > 0);
	return hasSavedAttachments || selectedAttachments.length > 0 || pendingAttachments
		? 'This server does not support automation attachments. Saving is paused to preserve the existing or selected files.'
		: null;
};

export const automationDataForAttachmentCapability = (
	data: AutomationData,
	selectedAttachments: readonly AutomationAttachment[],
	capability: unknown,
	pendingAttachments = false
): AutomationData => {
	const blocked = automationAttachmentBlockReason(
		capability,
		data.attachments,
		selectedAttachments,
		pendingAttachments
	);
	if (blocked) throw new Error(blocked);
	// Omit the property entirely for older servers: they do not validate or run
	// attachments. Never strip nonempty saved/clone/draft data to enable a save.
	const { attachments: _savedAttachments, ...textData } = data;
	return supportsAutomationAttachments(capability)
		? { ...textData, attachments: selectedAttachments.map(({ id }) => ({ id })) }
		: textData;
};
