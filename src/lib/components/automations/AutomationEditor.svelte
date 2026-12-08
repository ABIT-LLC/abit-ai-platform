<script context="module" lang="ts">
	// Retain an unconfirmed non-idempotent toggle across route/component changes.
	const schedulingRequests = new Map<string, 'requesting' | 'unconfirmed'>();
</script>

<script lang="ts">
	import { onMount, getContext } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { goto } from '$app/navigation';

	import dayjs from 'dayjs';
	import localizedFormat from 'dayjs/plugin/localizedFormat';
	import type i18nType from '$lib/i18n';

	import { WEBUI_NAME, channels, folders, user } from '$lib/stores';
	import {
		automationMutationBlockReason,
		createAutomationMapActions,
		type MapActionState
	} from '$lib/utils/automations/mapActions';
	import {
		describeAutomationRun,
		redactAutomationReason,
		automationTaskHref,
		automationRunHref
	} from '$lib/utils/automations/presentation';
	import { getFolders } from '$lib/apis/folders';
	import { getChannels } from '$lib/apis/channels';

	import {
		getAutomationById,
		toggleAutomationById,
		getAutomationRuns,
		type AutomationResponse,
		type AutomationRunModel
	} from '$lib/apis/automations';

	import AutomationModal from '$lib/components/AutomationModal.svelte';
	import AutomationItemHeaderActions from '$lib/components/automations/AutomationItemHeaderActions.svelte';
	import Spinner from '$lib/components/common/Spinner.svelte';
	import ArrowRight from '$lib/components/icons/ArrowRight.svelte';

	dayjs.extend(localizedFormat);

	const i18n: typeof i18nType = getContext('i18n');
	const automationsLayout: any = getContext('automationsLayout');

	export let automation: AutomationResponse;

	let is_active = automation.is_active;

	let loading = false;
	let showEditModal = false;

	let runs: AutomationRunModel[] = [];
	let runsLoading = false;
	let hasMoreRuns = true;
	let runsPage = 0;
	let foldersLoaded = false;
	let channelsLoaded = false;
	let disposed = false;
	let detailRefreshing = false;
	let readError = '';
	let lastReadAt: number | null = null;
	let observedAutomationId = '';
	let mounted = false;
	let togglePending = false;
	let toggleUnconfirmed = false;
	let actionStates: Record<string, MapActionState> = {};
	let actions: ReturnType<typeof createAutomationMapActions> | undefined;
	$: mutationBlock = automationMutationBlockReason(automation, $user?.id ?? '');
	$: actionState = actionStates[automation.id];
	$: loading = !!actionState && ['checking', 'requesting'].includes(actionState.phase);
	$: latest = describeAutomationRun(runs[0] ?? automation.last_run);
	$: taskHref = automationTaskHref(automation);
	$: actionMessage = !actionState
		? ''
		: {
				checking: 'Checking the original agent and run state…',
				requesting: 'Request submitted. Waiting for its response…',
				accepted: 'Run request acknowledged. Completion has not been confirmed.',
				watching: 'An existing execution was found. No new request was sent.',
				uncertain:
					'The request outcome is unconfirmed. Review the original records before another action.',
				deleted: 'The deletion response was confirmed.'
			}[actionState.phase];

	const ensureFolders = async () => {
		if (foldersLoaded || ($folders ?? []).length > 0) return;
		const res = await getFolders(localStorage.token).catch(() => null);
		if (res) folders.set(res);
		foldersLoaded = true;
	};

	const ensureChannels = async () => {
		if (channelsLoaded || ($channels ?? []).length > 0) return;
		const res = await getChannels(localStorage.token).catch(() => null);
		if (res) channels.set(res);
		channelsLoaded = true;
	};

	const getFolderName = (folderId: string | null): string =>
		folderId
			? (($folders ?? []).find((folder) => folder.id === folderId)?.name ?? $i18n.t('None'))
			: $i18n.t('None');

	const getDestinationName = (): string => {
		if (
			automation.meta?.erp_task &&
			(automation.meta?.erp_managed === true ||
				(automation.id.startsWith('erp-') && automation.meta?.erp_managed !== false))
		) {
			return (
				automation.meta?.erp_run?.destination?.name ??
				$i18n.t('Select a ChatGPT Project on the ERP task')
			);
		}
		const target = automation.data.target;
		if (target?.type === 'channel') {
			const channel = ($channels ?? []).find((channel) => channel.id === target.channel_id);
			return channel?.name ? `#${channel.name}` : $i18n.t('Channel');
		}
		return automation.folder_id
			? `${$i18n.t('Folder')}: ${getFolderName(automation.folder_id)}`
			: $i18n.t('New chat');
	};

	const formatTime = (ts: number | null): string => {
		if (!ts) return '-';
		return new Date(ts / 1_000_000).toLocaleString(undefined, {
			month: 'short',
			day: 'numeric',
			hour: '2-digit',
			minute: '2-digit'
		});
	};

	const formatNextRun = (ts: number | null): string => {
		if (!ts) return $i18n.t('Not scheduled');
		const d = dayjs(ts / 1_000_000);
		if (d.isSame(dayjs(), 'day')) return `${$i18n.t('Today at')} ${d.format('LT')}`;
		return d.format('L LT');
	};

	const formatSchedule = (rrule: string): string => {
		const match = rrule.match(/DTSTART[^:]*:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})/i);
		if (/COUNT=1(?!\d)/.test(rrule)) {
			if (match) {
				const d = new Date(`${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}`);
				return `${$i18n.t('Once')} · ${d.toLocaleDateString(undefined, {
					month: 'short',
					day: 'numeric'
				})} ${d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`;
			}
			return $i18n.t('Once');
		}

		const parts: Record<string, string> = {};
		rrule
			.split(/\s+/)
			.filter((line) => !line.toUpperCase().startsWith('DTSTART'))
			.join('')
			.replace('RRULE:', '')
			.split(';')
			.forEach((part) => {
				const [key, value] = part.split('=');
				if (key && value) parts[key] = value;
			});

		const freq = parts.FREQ || '';
		const hour = parseInt(parts.BYHOUR || match?.[4] || '0');
		const minute = (parts.BYMINUTE || match?.[5] || '0').padStart(2, '0');
		const interval = parseInt(parts.INTERVAL || '1');
		const ampm = hour >= 12 ? 'PM' : 'AM';
		const hour12 = hour % 12 || 12;
		const time = `${hour12}:${minute} ${ampm}`;

		if (freq === 'MINUTELY')
			return interval === 1
				? $i18n.t('Every minute')
				: $i18n.t('Every {{count}} minutes', { count: interval });
		if (freq === 'HOURLY')
			return interval === 1
				? $i18n.t('Hourly')
				: $i18n.t('Every {{count}} hours', { count: interval });
		if (freq === 'DAILY') return `${$i18n.t('Daily at')} ${time}`;
		if (freq === 'WEEKLY')
			return parts.BYDAY
				? `${parts.BYDAY} ${$i18n.t('at')} ${time}`
				: `${$i18n.t('Weekly at')} ${time}`;
		if (freq === 'MONTHLY')
			return `${$i18n.t('Monthly')} ${parts.BYMONTHDAY ?? '1'} ${$i18n.t('at')} ${time}`;

		return rrule;
	};

	const toggleHandler = async () => {
		const ownerId = $user?.id ?? '';
		const id = automation.id;
		const key = ownerId + ':' + id;
		if (
			mutationBlock ||
			automation.is_stale ||
			togglePending ||
			schedulingRequests.has(key) ||
			actionState
		)
			return;
		schedulingRequests.set(key, 'requesting');
		togglePending = true;
		try {
			const res = await toggleAutomationById(localStorage.token, id);
			if (!res || res.id !== id || res.user_id !== ownerId)
				throw new Error('The scheduling response could not be confirmed');
			schedulingRequests.delete(key);
			if (!disposed && automation.id === id && $user?.id === ownerId) {
				automation = res;
				is_active = res.is_active;
			}
		} catch {
			// A toggle cannot be replayed safely. Keep its original owner/id lock
			// even when this page unmounts before the response arrives.
			schedulingRequests.set(key, 'unconfirmed');
			if (!disposed && automation.id === id && $user?.id === ownerId) {
				toggleUnconfirmed = true;
				toast.error(
					$i18n.t('Scheduling change unconfirmed. Refresh the saved state before another action.')
				);
				await refreshDetail();
			}
		} finally {
			if (!disposed && automation.id === id && $user?.id === ownerId) togglePending = false;
		}
	};

	const runNowHandler = async () => {
		if (mutationBlock || !actions) return;
		await actions.play(automation.id, automation.name);
	};

	const deleteHandler = async () => {
		if (mutationBlock || !actions) return;
		await actions.remove(automation.id, automation.name);
	};

	const editSavedHandler = async () => {
		await refreshDetail();
	};

	const refreshDetail = async () => {
		if (disposed || detailRefreshing) return;
		const id = automation.id;
		detailRefreshing = true;
		try {
			const [updated, recent] = await Promise.all([
				getAutomationById(localStorage.token, id),
				getAutomationRuns(localStorage.token, id, 0, 50)
			]);
			if (!updated || updated.id !== id || !Array.isArray(recent))
				throw new Error('Incomplete status response');
			if (disposed || automation.id !== id) return;
			automation = updated;
			is_active = updated.is_active;
			const schedulingState = schedulingRequests.get(($user?.id ?? '') + ':' + id);
			togglePending = schedulingState === 'requesting';
			toggleUnconfirmed = schedulingState === 'unconfirmed';
			const ids = new Set(recent.map((run: AutomationRunModel) => run.id));
			runs = [...recent, ...runs.filter((run) => !ids.has(run.id))];
			if (runsPage === 0) {
				runsPage = 1;
				hasMoreRuns = recent.length === 50;
			}
			readError = '';
			lastReadAt = Date.now();
		} catch {
			if (!disposed && automation.id === id)
				readError = $i18n.t('Status could not be refreshed. The last saved view is retained.');
		} finally {
			detailRefreshing = false;
			if (!disposed && automation.id !== id) void refreshDetail();
		}
	};

	const loadRuns = async (loadMore = false) => {
		if (disposed || runsLoading || (!hasMoreRuns && loadMore)) return;
		const id = automation.id;
		runsLoading = true;

		if (!loadMore) {
			runsPage = 0;
			hasMoreRuns = true;
		}

		try {
			const fetchedRuns = await getAutomationRuns(localStorage.token, id, runsPage * 50, 50);
			if (!Array.isArray(fetchedRuns)) throw new Error('Incomplete history response');
			if (disposed || automation.id !== id) return;
			if (loadMore) {
				const existing = new Set(runs.map((run) => run.id));
				runs = [...runs, ...fetchedRuns.filter((run: AutomationRunModel) => !existing.has(run.id))];
			} else {
				runs = fetchedRuns;
			}

			if (fetchedRuns.length < 50) {
				hasMoreRuns = false;
			}
			runsPage++;
		} catch {
			if (!disposed && automation.id === id)
				readError = $i18n.t('Run history could not be refreshed. Existing records are retained.');
		} finally {
			runsLoading = false;
		}
	};

	const onScroll = (e: Event) => {
		const target = e.target as HTMLElement;
		if (target.scrollTop + target.clientHeight >= target.scrollHeight - 50) {
			if (!runsLoading && hasMoreRuns) {
				loadRuns(true);
			}
		}
	};

	onMount(() => {
		mounted = true;
		togglePending =
			schedulingRequests.get(($user?.id ?? '') + ':' + automation.id) === 'requesting';
		toggleUnconfirmed =
			schedulingRequests.get(($user?.id ?? '') + ':' + automation.id) === 'unconfirmed';
		actions = createAutomationMapActions({
			ownerId: $user?.id ?? '',
			token: () => localStorage.token,
			onChange: (states) => {
				if (!disposed) {
					actionStates = states;
					if (states[automation.id]?.phase === 'deleted') void goto('/automations');
				}
			},
			onNotice: (message, error) => (error ? toast.error(message) : toast.info(message)),
			onRefresh: () => {
				void refreshDetail();
			}
		});
		void Promise.all([ensureFolders(), ensureChannels()]);
		const visibleRefresh = () => {
			if (!document.hidden) void refreshDetail();
		};
		const poll = setInterval(visibleRefresh, 15_000);
		document.addEventListener('visibilitychange', visibleRefresh);
		visibleRefresh();
		return () => {
			disposed = true;
			mounted = false;
			actions?.dispose();
			clearInterval(poll);
			document.removeEventListener('visibilitychange', visibleRefresh);
			automationsLayout?.setHeader({ itemName: '', actions: null, actionProps: {} });
		};
	});

	$: if (mounted && automation.id !== observedAutomationId) {
		observedAutomationId = automation.id;
		runs = [];
		runsPage = 0;
		hasMoreRuns = true;
		readError = '';
		lastReadAt = null;
		togglePending =
			schedulingRequests.get(($user?.id ?? '') + ':' + automation.id) === 'requesting';
		toggleUnconfirmed =
			schedulingRequests.get(($user?.id ?? '') + ':' + automation.id) === 'unconfirmed';
		is_active = automation.is_active;
		void refreshDetail();
	}

	$: if (automation) {
		automationsLayout?.setHeader({
			itemName: automation.name,
			actions: AutomationItemHeaderActions,
			actionProps: {
				isActive: is_active,
				loading: loading || togglePending,
				mutationBlock,
				runDisabled:
					!!actionState ||
					!!mutationBlock ||
					!!automation.is_stale ||
					togglePending ||
					toggleUnconfirmed,
				deleteDisabled: !!actionState || !!mutationBlock || togglePending || toggleUnconfirmed,
				toggleDisabled:
					!!actionState ||
					!!mutationBlock ||
					!!automation.is_stale ||
					togglePending ||
					toggleUnconfirmed,
				editDisabled: !!mutationBlock || !!actionState || togglePending || toggleUnconfirmed,
				toggleHandler,
				runNowHandler,
				editHandler: () => {
					if (!mutationBlock && !actionState) showEditModal = true;
				},
				deleteHandler
			}
		});
	}
</script>

<svelte:head>
	<!-- LICENSE covers this Open WebUI browser-title identifier.
	Do not alter, remove, obscure, or replace it except as LICENSE permits:
	https://docs.openwebui.com/license. -->
	<title>{automation.name || $i18n.t('Automation')} / {$WEBUI_NAME}</title>
</svelte:head>

<AutomationModal bind:show={showEditModal} {automation} on:save={editSavedHandler} />

<div class="h-full overflow-y-auto scrollbar-hidden">
	{#if mutationBlock}
		<p class="mx-4 my-2 text-xs text-amber-700 dark:text-amber-300">{mutationBlock}</p>
	{/if}
	{#if actionMessage}
		<div role="status" class="mx-4 my-2 rounded-lg border border-amber-400/40 p-3 text-xs">
			<p>{actionMessage}</p>
			{#if actionState?.observedRunId}<p>
					{$i18n.t('Later saved run observed:')}
					{actionState.observedRunId}. {$i18n.t(
						'Its link to this request has not been established.'
					)}
				</p>{/if}
		</div>
	{/if}
	{#if toggleUnconfirmed}
		<p role="alert" class="mx-4 my-2 text-xs text-amber-700 dark:text-amber-300">
			{$i18n.t(
				'The scheduling request has no confirmed response. The saved state is shown; the request has not been repeated.'
			)}
		</p>
	{/if}
	<div class="pb-1 px-1">
		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Scheduling')}
			</span>
			<span
				class="flex min-w-0 items-center gap-1.5 text-xs {is_active
					? 'text-emerald-700 dark:text-emerald-400'
					: 'text-gray-600 dark:text-gray-400'}"
			>
				<svg class="size-1.5 shrink-0" viewBox="0 0 6 6" fill="currentColor" aria-hidden="true">
					<circle cx="3" cy="3" r="3" />
				</svg>
				{automation.meta?.governance_managed === true
					? $i18n.t('API controlled')
					: automation.is_stale
						? $i18n.t('Attempt limit reached')
						: is_active
							? $i18n.t('Enabled')
							: $i18n.t('Paused')}
			</span>
		</div>

		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Schedule')}
			</span>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300">
				{formatSchedule(automation.data.rrule)}
			</span>
		</div>

		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Destination')}
			</span>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300">
				{getDestinationName()}
			</span>
		</div>

		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Model')}
			</span>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300">
				{automation.data.model_id}
			</span>
		</div>

		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500"
				>{$i18n.t('Attempts used')}</span
			>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300"
				>{automation.attempts_used ?? 0} / {automation.attempt_limit || $i18n.t('Unlimited')}</span
			>
		</div>
		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500"
				>{$i18n.t('Conversation')}</span
			>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300"
				>{automation.data.target?.type === 'channel'
					? $i18n.t('Channel')
					: automation.data.continue_previous_chat === false
						? $i18n.t('Separate chat for each run')
						: $i18n.t('Continue the saved chat')}</span
			>
		</div>
		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500"
				>{$i18n.t('Saved secondary')}</span
			>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300"
				>{automation.data.fallback_model_id || $i18n.t('None')}</span
			>
		</div>
		<p class="px-3 pb-1 text-[0.6875rem] text-gray-500">
			{$i18n.t(
				'Automatic fallback is not enabled. Pausing scheduling does not stop an execution already in progress.'
			)}
		</p>
		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Next run')}
			</span>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300">
				{formatNextRun(automation.next_runs?.[0] ?? automation.next_run_at)}
			</span>
		</div>

		<div class="flex h-7 items-center px-3">
			<span class="w-24 shrink-0 text-[0.6875rem] text-gray-400 dark:text-gray-500">
				{$i18n.t('Last run')}
			</span>
			<span class="min-w-0 truncate text-xs text-gray-700 dark:text-gray-300">
				{automation.last_run_at ? formatNextRun(automation.last_run_at) : $i18n.t('Never')}
			</span>
		</div>
	</div>

	<hr class="my-1.5 border-gray-50/60 dark:border-gray-850/25" />

	<details class="px-4 py-2">
		<summary class="mb-2 cursor-pointer text-xs text-gray-500"
			>{$i18n.t('Agent instructions')}</summary
		>
		<div
			class="whitespace-pre-wrap font-mono text-xs leading-relaxed text-gray-700 dark:text-gray-300"
		>
			{automation.data.prompt}
		</div>
	</details>

	<hr class="my-1.5 border-gray-50/60 dark:border-gray-850/25" />

	<section
		aria-label={$i18n.t('Agent activity')}
		class="mx-4 my-3 rounded-xl border border-gray-200 p-4 text-xs dark:border-gray-700"
	>
		<div class="flex items-center justify-between gap-2">
			<h2
				class="font-semibold {latest.tone === 'error'
					? 'text-red-600 dark:text-red-400'
					: latest.tone === 'success'
						? 'text-emerald-700 dark:text-emerald-400'
						: 'text-gray-800 dark:text-gray-200'}"
			>
				{$i18n.t(latest.label)}
			</h2>
			<button
				type="button"
				class="underline disabled:opacity-50"
				disabled={detailRefreshing}
				on:click={refreshDetail}>{$i18n.t('Refresh status')}</button
			>
		</div>
		<p class="mt-2 whitespace-pre-wrap">{latest.reason}</p>
		<p class="mt-2">{$i18n.t('Next action:')} {$i18n.t(latest.next)}</p>
		{#if lastReadAt}<p class="mt-2 text-[0.6875rem] text-gray-500">
				{$i18n.t('Read at')}
				{new Date(lastReadAt).toLocaleTimeString()}
			</p>{/if}
		{#if readError}<p role="status" class="mt-2 text-amber-700 dark:text-amber-300">
				{readError}
			</p>{/if}
		{#if taskHref}<a
				class="mt-2 inline-block underline"
				href={taskHref}
				target="_blank"
				rel="noopener noreferrer">{$i18n.t('Open ERP task and next action')}</a
			>{/if}
	</section>

	<div class="px-4 py-2">
		<div class="mb-1 text-[0.6875rem] text-gray-400 dark:text-gray-500">{$i18n.t('Runs')}</div>
		<div class="overflow-y-auto scrollbar-hidden" on:scroll={onScroll}>
			{#if runsLoading && runs.length === 0}
				<div class="flex justify-center py-8">
					<Spinner className="size-4" />
				</div>
			{:else if runs.length === 0}
				<div class="py-2 text-[0.6875rem] text-gray-400 dark:text-gray-600">
					{$i18n.t('No runs yet')}
				</div>
			{:else}
				<div>
					{#each runs as run (run.id)}
						{@const info = describeAutomationRun(run)}
						{@const href = automationRunHref(run)}
						<article class="border-t border-gray-100 py-3 text-xs dark:border-gray-800">
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="font-medium {info.tone === 'error'
										? 'text-red-600 dark:text-red-400'
										: info.tone === 'success'
											? 'text-emerald-700 dark:text-emerald-400'
											: 'text-gray-700 dark:text-gray-300'}">{$i18n.t(info.label)}</span
								>
								<span class="text-gray-500">{formatTime(run.created_at)}</span>
								{#if run.cycle != null}<span class="text-gray-500"
										>{$i18n.t('Cycle')} {run.cycle}</span
									>{/if}
								{#if run.attempt_number != null}<span class="text-gray-500"
										>{$i18n.t('Attempt')} {run.attempt_number}</span
									>{/if}
							</div>
							<p class="mt-1 whitespace-pre-wrap break-words">{info.reason}</p>
							{#if run.error}
								<details class="mt-1">
									<summary class="cursor-pointer text-gray-500">{$i18n.t('Saved details')}</summary>
									<pre
										class="mt-1 whitespace-pre-wrap break-words font-mono text-[0.6875rem]">{redactAutomationReason(
											run.error
										).slice(0, 12000)}</pre>
								</details>
							{/if}
							{#if href}<a class="mt-1 inline-flex items-center gap-1 underline" {href}
									>{run.chat_id?.startsWith('channel:')
										? $i18n.t('View channel')
										: $i18n.t('View chat')}<ArrowRight className="size-2.5" strokeWidth="2" /></a
								>{/if}
						</article>
					{/each}

					{#if runsLoading && runs.length > 0}
						<div class="flex justify-center py-4">
							<Spinner className="size-4" />
						</div>
					{/if}
				</div>
			{/if}
		</div>
	</div>
</div>
