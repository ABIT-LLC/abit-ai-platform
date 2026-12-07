<script lang="ts">
	import { onMount } from 'svelte';
	import { getAutomationDailyActivity, type AutomationDailyActivity } from '$lib/apis/automations';

	let timezone = 'UTC';
	let chosenDay = '';
	let today = '';
	let data: AutomationDailyActivity | null = null;
	let expanded = false;
	let loading = false;
	let error = '';
	let copyLabel = 'Copy';
	let requestNumber = 0;
	let disposed = false;
	let request: AbortController | undefined;
	let copyTimer: ReturnType<typeof setTimeout> | undefined;

	const dayInZone = () => {
		const parts = Object.fromEntries(
			new Intl.DateTimeFormat('en', {
				timeZone: timezone,
				year: 'numeric',
				month: '2-digit',
				day: '2-digit'
			})
				.formatToParts(new Date())
				.filter((part) => part.type !== 'literal')
				.map((part) => [part.type, part.value])
		);
		return parts.year + '-' + parts.month + '-' + parts.day;
	};
	const shiftDay = (day: string, delta: number) => {
		const date = new Date(day + 'T12:00:00Z');
		date.setUTCDate(date.getUTCDate() + delta);
		return date.toISOString().slice(0, 10);
	};
	const timeLabel = (seconds: number) =>
		new Intl.DateTimeFormat(undefined, {
			timeZone: timezone,
			hour: 'numeric',
			minute: '2-digit'
		}).format(new Date(seconds * 1000));
	const safeChat = (href: string | null) =>
		href && /^\/c\/[A-Za-z0-9_-]+$/.test(href) ? href : undefined;

	$: ordered = [...(data?.agents ?? [])].sort(
		(a, b) =>
			Number(b.last_status === 'error') - Number(a.last_status === 'error') || b.last_at - a.last_at
	);
	$: shown = expanded ? ordered : ordered.slice(0, 8);

	async function load() {
		if (disposed || !chosenDay || document.hidden) return;
		request?.abort();
		const current = ++requestNumber;
		request = new AbortController();
		loading = true;
		error = '';
		copyLabel = 'Copy';
		const day = chosenDay;
		if (data?.date !== day || data?.timezone !== timezone) data = null;
		try {
			const result = await getAutomationDailyActivity(
				localStorage.token,
				day,
				timezone,
				request.signal
			);
			if (!disposed && current === requestNumber) data = result;
		} catch (failure) {
			if (
				!disposed &&
				current === requestNumber &&
				!(failure instanceof DOMException && failure.name === 'AbortError')
			) {
				error = failure instanceof Error ? failure.message : 'Unable to load daily activity.';
			}
		} finally {
			if (!disposed && current === requestNumber) loading = false;
		}
	}
	function chooseDay(day: string) {
		if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return;
		const parsed = new Date(day + 'T12:00:00Z');
		if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== day) return;
		today = dayInZone();
		chosenDay = day > today ? today : day;
		expanded = false;
		void load();
	}
	async function copySummary() {
		if (!data || error || loading) return;
		const lines = [
			'Daily automation activity — ' + data.date + ' (' + data.timezone + ')',
			data.totals.runs +
				' runs; ' +
				data.totals.succeeded +
				' successful; ' +
				data.totals.failed +
				' failed; ' +
				data.totals.agents +
				' agents'
		];
		for (const agent of data.agents) {
			lines.push(agent.name + ': ' + agent.runs + ' runs, ' + agent.failed + ' failed');
			for (const note of agent.reported_updates.slice(0, 2)) lines.push('  • ' + note.text);
			if (!agent.reported_updates.length) lines.push('  • No detailed update recorded');
		}
		lines.push(data.note);
		if (data.truncated) lines.push('This day exceeded the 3,000-run display limit.');
		try {
			await navigator.clipboard.writeText(lines.join('\n'));
			if (!disposed) {
				copyLabel = 'Copied';
				clearTimeout(copyTimer);
				copyTimer = setTimeout(() => {
					copyLabel = 'Copy';
				}, 1200);
			}
		} catch {
			if (!disposed) copyLabel = 'Copy unavailable';
		}
	}

	onMount(() => {
		timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
		today = dayInZone();
		chosenDay = today;
		void load();
		const visibility = () => {
			if (document.hidden) {
				++requestNumber;
				request?.abort();
				loading = false;
			} else {
				today = dayInZone();
				if (!data || chosenDay === today) void load();
			}
		};
		document.addEventListener('visibilitychange', visibility);
		return () => {
			disposed = true;
			++requestNumber;
			request?.abort();
			clearTimeout(copyTimer);
			document.removeEventListener('visibilitychange', visibility);
		};
	});
</script>

<section id="abit-day-activity" aria-label="Daily automation activity summary">
	<div class="daily-heading">
		<div>
			<div class="eyebrow">Automation activity</div>
			<h2>Daily summary</h2>
		</div>
		<div class="daily-controls">
			<button
				type="button"
				title="Previous day"
				disabled={!chosenDay}
				on:click={() => chooseDay(shiftDay(chosenDay, -1))}>‹ Previous</button
			>
			<input
				type="date"
				value={chosenDay}
				max={today}
				aria-label="Summary date"
				on:change={(event) => {
					chooseDay(event.currentTarget.value);
					event.currentTarget.value = chosenDay;
				}}
			/>
			<button
				type="button"
				title="Next day"
				disabled={!chosenDay || chosenDay >= today}
				on:click={() => chooseDay(shiftDay(chosenDay, 1))}>Next ›</button
			>
			<button
				type="button"
				disabled={loading || !chosenDay}
				on:click={() => {
					void load();
				}}>Refresh</button
			>
			<button
				type="button"
				title="Copy the daily activity summary"
				disabled={!data || loading || !!error}
				on:click={() => {
					void copySummary();
				}}>{copyLabel}</button
			>
		</div>
	</div>
	<p class="timezone">{timezone}</p>

	<div aria-live="polite" aria-busy={loading}>
		{#if loading && !data}<p class="empty">Loading daily activity…</p>{/if}
		{#if error}
			<p class="readback-error" role="alert">
				{error}
				{data ? 'Showing the last retrieved summary.' : ''}
			</p>
		{/if}
		{#if data}
			<div class="daily-counts">
				{#each [{ value: data.totals.runs, label: 'Runs' }, { value: data.totals.succeeded, label: 'Succeeded' }, { value: data.totals.failed, label: 'Failed' }, { value: data.totals.agents, label: 'Agents active' }] as count}
					<div><strong>{count.value}</strong><span>{count.label}</span></div>
				{/each}
			</div>
			{#if !ordered.length}
				<p class="empty">No automation runs recorded for this date.</p>
			{:else}
				{#each shown as agent (agent.id)}
					<article class="daily-agent">
						<div class="agent-heading">
							<a href={'/automations/' + encodeURIComponent(agent.id)}>{agent.name}</a>
							<div class="run-info">
								{agent.runs} runs · {agent.succeeded} succeeded ·
								<span class:error-text={agent.last_status === 'error'}>{agent.failed} failed</span>
								· last {timeLabel(agent.last_at)}
							</div>
						</div>
						{#each agent.reported_updates.slice(0, expanded ? 2 : 1) as note}
							<p class="reported-update">
								<span class="reported-label">Agent-reported:</span>
								{note.text}
								{#if safeChat(note.chat_href)}
									<a href={safeChat(note.chat_href)}> · View {timeLabel(note.at)}</a>
								{/if}
							</p>
						{:else}
							<p class="reported-update">No detailed result recorded for this day.</p>
						{/each}
						{#if agent.last_status === 'error'}
							<p class="reported-update error-text">
								Latest run error: {agent.last_error || 'Execution error'}
							</p>
						{/if}
					</article>
				{/each}
				{#if ordered.length > 8}
					<button
						type="button"
						class="show-more"
						on:click={() => {
							expanded = !expanded;
						}}
					>
						{expanded ? 'Show fewer agents' : 'Show all ' + ordered.length + ' active agents'}
					</button>
				{/if}
			{/if}
			{#if data.truncated}<p class="daily-note">
					This day exceeded the 3,000-run display limit.
				</p>{/if}
			<p class="daily-note">
				Based on recorded automation runs and agent-reported updates. A successful run does not
				independently verify external tasks.
			</p>
		{/if}
	</div>
</section>

<style>
	#abit-day-activity {
		color: inherit;
		margin: 18px 12px 6px;
		padding: 18px 20px;
		border: 1px solid #e5e7eb;
		border-radius: 16px;
		background: #fff;
		box-shadow: 0 3px 13px #11182708;
	}
	.daily-heading,
	.daily-controls,
	.agent-heading {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		flex-wrap: wrap;
	}
	.eyebrow {
		font-size: 10px;
		text-transform: uppercase;
		letter-spacing: 0.08em;
		font-weight: 700;
		color: #71717a;
	}
	h2 {
		font-size: 19px;
		line-height: 1.5;
		font-weight: 650;
		margin: 2px 0 0;
	}
	.daily-controls {
		justify-content: flex-start;
		gap: 7px;
	}
	button,
	input {
		font: inherit;
		font-size: 12px;
		border-radius: 8px;
		border: 1px solid #d4d4d8;
		background: transparent;
		color: inherit;
		padding: 7px 10px;
	}
	button {
		cursor: pointer;
	}
	button:hover:not(:disabled) {
		background: #f4f4f5;
	}
	button:focus-visible,
	input:focus-visible,
	a:focus-visible {
		outline: 2px solid #2563eb;
		outline-offset: 2px;
	}
	button:disabled {
		opacity: 0.42;
		cursor: default;
	}
	.timezone,
	.daily-note {
		font-size: 11px;
		color: #71717a;
		line-height: 1.5;
	}
	.timezone {
		margin-top: 6px;
	}
	.daily-counts {
		display: flex;
		gap: 8px;
		flex-wrap: wrap;
		margin: 15px 0;
	}
	.daily-counts > div {
		padding: 9px 13px;
		border-radius: 10px;
		background: #f4f4f5;
		min-width: 95px;
	}
	.daily-counts strong {
		display: block;
		font-size: 19px;
		font-variant-numeric: tabular-nums;
	}
	.daily-counts span {
		font-size: 11px;
		color: #71717a;
	}
	.daily-agent {
		padding: 11px 0;
		border-top: 1px solid #e8e8ec;
	}
	.agent-heading {
		align-items: start;
	}
	.agent-heading > a {
		font-size: 13px;
		font-weight: 600;
		color: inherit;
		text-decoration: none;
	}
	a:hover {
		text-decoration: underline;
	}
	.run-info {
		font-size: 11px;
		color: #71717a;
	}
	.reported-update {
		font-size: 12px;
		line-height: 1.6;
		margin-top: 6px;
		color: #52525b;
		overflow-wrap: anywhere;
		white-space: pre-wrap;
	}
	.reported-label {
		font-weight: 600;
	}
	.reported-update a {
		color: inherit;
		text-decoration: underline;
		text-decoration-color: #a1a1aa;
	}
	.daily-note {
		margin-top: 12px;
	}
	.error-text {
		color: #b45309;
	}
	.readback-error {
		color: #b45309;
		font-size: 12px;
		margin-top: 12px;
	}
	.empty {
		color: #71717a;
		font-size: 13px;
		margin-top: 14px;
	}
	.show-more {
		margin-top: 10px;
	}
	:global(.dark) #abit-day-activity {
		background: #171717;
		border-color: #3f3f46;
		box-shadow: none;
	}
	:global(.dark) button:hover:not(:disabled) {
		background: #303036;
	}
	:global(.dark) button,
	:global(.dark) input {
		border-color: #52525b;
	}
	:global(.dark) .daily-counts > div {
		background: #262629;
	}
	:global(.dark) .daily-agent {
		border-top-color: #39393f;
	}
	:global(.dark) .reported-update {
		color: #b4b4bd;
	}
	:global(.dark) .error-text,
	:global(.dark) .readback-error {
		color: #fbbf24;
	}
	@media (max-width: 640px) {
		#abit-day-activity {
			margin-inline: 4px;
			padding: 14px;
		}
		.agent-heading {
			display: block;
		}
		.run-info {
			margin-top: 3px;
		}
	}
</style>
