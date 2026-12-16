<script lang="ts">
	import { onMount } from 'svelte';
	import {
		getAutomationContextMap,
		type AutomationActivityState,
		type AutomationContextMap,
		type AutomationMapAgent,
		type AutomationMapContext,
		type AutomationMapEdge
	} from '$lib/apis/automations';
	import {
		automationMapActionId,
		createAutomationMapActions,
		type MapActionState
	} from '$lib/utils/automations/mapActions';

	export let ownerId: string;

	let snapshot: AutomationContextMap | null = null;
	let loading = false;
	let error = '';
	let visible = true;
	let search = '';
	let contextFilter = 'all';
	let statusFilter: AutomationActivityState | 'all' = 'all';
	let staleHours = 24;
	let viewportWidth = 900;
	let zoom = 1;
	let requestNumber = 0;
	let disposed = false;
	let request: AbortController | undefined;
	let pollTimer: ReturnType<typeof setTimeout> | undefined;
	let actions: ReturnType<typeof createAutomationMapActions> | undefined;
	let actionStates: Record<string, MapActionState> = {};
	let actionNotice = '';
	let actionError = false;

	const states: AutomationActivityState[] = ['running', 'idle', 'stale', 'disabled'];
	const labels: Record<AutomationActivityState, string> = {
		running: 'Running',
		idle: 'Idle',
		stale: 'Stale',
		disabled: 'Disabled'
	};
	const colors: Record<AutomationActivityState, string> = {
		running: '#16a34a',
		idle: '#64748b',
		stale: '#dc2626',
		disabled: '#94a3b8'
	};
	const contextKey = (id: string | null) => (id === null ? 'unassigned' : 'context:' + id);
	const safeHref = (value: string | null) =>
		value && /^\/(?:automations|c)\/[A-Za-z0-9_-]+$/.test(value) ? value : undefined;
	const dateLabel = (seconds: number | null) =>
		seconds ? new Date(seconds * 1000).toLocaleString() : 'Never';
	const relativeTime = (seconds: number | null, observedAt: number) => {
		if (!seconds) return 'Never run';
		const age = Math.max(0, Math.floor(observedAt - seconds));
		return age < 60
			? 'Just now'
			: age < 3600
				? Math.floor(age / 60) + 'm ago'
				: age < 86400
					? Math.floor(age / 3600) + 'h ago'
					: Math.floor(age / 86400) + 'd ago';
	};

	$: scheduled = snapshot?.agents.filter((agent) => agent.kind === 'scheduled') ?? [];
	$: contexts =
		snapshot?.contexts.filter((context) =>
			scheduled.some((agent) => agent.context_id === context.id)
		) ?? [];
	$: filtered = scheduled.filter(
		(agent) =>
			(contextFilter === 'all' || contextKey(agent.context_id) === contextFilter) &&
			(statusFilter === 'all' || agent.status === statusFilter) &&
			(!search.trim() ||
				(agent.name + ' ' + agent.model).toLowerCase().includes(search.trim().toLowerCase()))
	);
	$: counts = Object.fromEntries(
		states.map((state) => [state, scheduled.filter((agent) => agent.status === state).length])
	) as Record<AutomationActivityState, number>;
	$: unknown = !!error || !visible || (!!snapshot && snapshot.stale_hours !== staleHours);
	$: columns = Math.max(1, Math.min(4, Math.floor((viewportWidth / zoom - 48) / 292)));
	$: canvasWidth = Math.max(340, viewportWidth / zoom);
	$: cardWidth = (canvasWidth - 48 - (columns - 1) * 24) / columns;
	$: layout = placeAgents(contexts, filtered, columns, cardWidth);
	$: positions = new Map(layout.nodes.map((node) => [node.agent.id, node]));
	$: edges =
		snapshot?.edges.filter((edge) => positions.has(edge.source) && positions.has(edge.target)) ??
		[];

	function placeAgents(
		groups: AutomationMapContext[],
		agents: AutomationMapAgent[],
		columnCount: number,
		width: number
	) {
		let y = 0;
		const placedGroups: (AutomationMapContext & { y: number; height: number; count: number })[] =
			[];
		const nodes: { agent: AutomationMapAgent; x: number; y: number }[] = [];
		for (const group of groups) {
			const members = agents.filter((agent) => agent.context_id === group.id);
			if (!members.length) continue;
			const height = 78 + Math.ceil(members.length / columnCount) * 174 + 12;
			placedGroups.push({ ...group, y, height, count: members.length });
			members.forEach((agent, index) =>
				nodes.push({
					agent,
					x: 24 + (index % columnCount) * (width + 24),
					y: y + 78 + Math.floor(index / columnCount) * 174
				})
			);
			y += height + 24;
		}
		return { groups: placedGroups, nodes, height: y };
	}
	function edgePath(edge: AutomationMapEdge) {
		const source = positions.get(edge.source);
		const target = positions.get(edge.target);
		if (!source || !target) return '';
		const x1 = source.x + cardWidth / 2;
		const y1 = source.y + 148;
		const x2 = target.x + cardWidth / 2;
		const y2 = target.y;
		const bend = Math.max(32, Math.abs(y2 - y1) / 2);
		return (
			'M ' +
			x1 +
			' ' +
			y1 +
			' C ' +
			x1 +
			' ' +
			(y1 + bend) +
			', ' +
			x2 +
			' ' +
			(y2 - bend) +
			', ' +
			x2 +
			' ' +
			y2
		);
	}
	function schedule() {
		clearTimeout(pollTimer);
		if (!disposed && visible)
			pollTimer = setTimeout(() => {
				void refresh();
			}, 10000);
	}
	async function refresh() {
		if (disposed || !visible) return;
		clearTimeout(pollTimer);
		request?.abort();
		const current = ++requestNumber;
		request = new AbortController();
		loading = true;
		try {
			const value = await getAutomationContextMap(localStorage.token, staleHours, request.signal);
			if (!disposed && current === requestNumber) {
				snapshot = value;
				error = '';
			}
		} catch (failure) {
			if (
				!disposed &&
				current === requestNumber &&
				!(failure instanceof DOMException && failure.name === 'AbortError')
			) {
				error = failure instanceof Error ? failure.message : 'Unable to refresh the agent map.';
			}
		} finally {
			if (!disposed && current === requestNumber) {
				loading = false;
				schedule();
			}
		}
	}

	onMount(() => {
		visible = !document.hidden;
		actions = createAutomationMapActions({
			ownerId,
			token: () => localStorage.token,
			onChange: (value) => {
				actionStates = value;
			},
			onNotice: (message, failed = false) => {
				actionNotice = message;
				actionError = failed;
			},
			onRefresh: () => {
				void refresh();
			}
		});
		const visibility = () => {
			visible = !document.hidden;
			if (visible) void refresh();
			else {
				clearTimeout(pollTimer);
				++requestNumber;
				request?.abort();
				loading = false;
			}
		};
		document.addEventListener('visibilitychange', visibility);
		void refresh();
		return () => {
			disposed = true;
			++requestNumber;
			clearTimeout(pollTimer);
			request?.abort();
			actions?.dispose();
			document.removeEventListener('visibilitychange', visibility);
		};
	});
</script>

<section class="context-map" data-testid="context-map" aria-label="Agent map">
	<header class="map-heading">
		<div>
			<div class="eyebrow">Workspace overview</div>
			<h1>Agentic Governance</h1>
			<p>Scheduled agents, their recorded activity and communication.</p>
		</div>
		<div class="live-label" role="status">
			<span class:online={!unknown && !!snapshot}></span>
			{!visible
				? 'Updates paused'
				: error
					? 'Updates unavailable'
					: loading
						? 'Refreshing'
						: 'Live · every 10s'}
		</div>
	</header>

	<div class="metrics" aria-label="Recorded agent states">
		<button
			type="button"
			class:chosen={statusFilter === 'all'}
			on:click={() => {
				statusFilter = 'all';
			}}
		>
			<strong>{scheduled.length}</strong><span>Agents</span>
		</button>
		{#each states as state}
			<button
				type="button"
				class:chosen={statusFilter === state}
				aria-pressed={statusFilter === state}
				on:click={() => {
					statusFilter = statusFilter === state ? 'all' : state;
				}}
			>
				<strong style:color={unknown ? '#64748b' : colors[state]}>{counts[state]}</strong>
				<span><i style:background={unknown ? '#64748b' : colors[state]}></i>{labels[state]}</span>
			</button>
		{/each}
	</div>

	<div class="map-toolbar">
		<input
			aria-label="Search agents"
			placeholder="Search agents or models"
			bind:value={search}
			maxlength="500"
		/>
		<select aria-label="Filter by context" bind:value={contextFilter}>
			<option value="all">All contexts</option>
			{#each contexts as context (contextKey(context.id))}
				<option value={contextKey(context.id)}>{context.name}</option>
			{/each}
		</select>
		<label
			>Stale after
			<select
				bind:value={staleHours}
				on:change={() => {
					void refresh();
				}}
			>
				<option value={1}>1 hour</option>
				<option value={24}>24 hours</option>
				<option value={168}>7 days</option>
				<option value={720}>30 days</option>
			</select>
		</label>
		<div class="zoom-controls" aria-label="Map zoom">
			<button
				type="button"
				aria-label="Zoom out"
				disabled={zoom <= 0.6}
				on:click={() => {
					zoom = Math.max(0.6, Math.round((zoom - 0.1) * 10) / 10);
				}}>−</button
			>
			<button
				type="button"
				aria-label="Reset zoom"
				on:click={() => {
					zoom = 1;
				}}>{Math.round(zoom * 100)}%</button
			>
			<button
				type="button"
				aria-label="Zoom in"
				disabled={zoom >= 1.4}
				on:click={() => {
					zoom = Math.min(1.4, Math.round((zoom + 0.1) * 10) / 10);
				}}>+</button
			>
		</div>
		<button
			type="button"
			disabled={loading || !visible}
			on:click={() => {
				void refresh();
			}}>Refresh</button
		>
	</div>

	{#if error}
		<p class="map-warning" role="alert">
			{error}
			{snapshot ? 'Showing the last snapshot; current activity is unconfirmed.' : ''}
		</p>
	{/if}
	{#if actionNotice}
		<p class="map-notice" class:map-warning={actionError} role="status">{actionNotice}</p>
	{/if}

	<div class="map-caption">
		<span>Contexts · Scheduled agents</span>
		{#if snapshot}<span title={dateLabel(snapshot.generated_at)}
				>Snapshot: {dateLabel(snapshot.generated_at)}</span
			>{/if}
	</div>
	<div class="map-viewport" bind:clientWidth={viewportWidth}>
		{#if !snapshot && !error}
			<p class="empty">Loading recorded activity…</p>
		{:else if snapshot && !filtered.length}
			<p class="empty">
				{scheduled.length
					? 'No agents match these filters.'
					: 'No scheduled agents are recorded for this account.'}
			</p>
		{:else if snapshot}
			<div
				class="map-scale"
				style:height={layout.height * zoom + 'px'}
				style:width={canvasWidth * zoom + 'px'}
			>
				<div
					class="map-canvas"
					style:width={canvasWidth + 'px'}
					style:height={layout.height + 'px'}
					style:transform={'scale(' + zoom + ')'}
				>
					{#each layout.groups as group (contextKey(group.id))}
						<div
							class="context-group"
							style:top={group.y + 'px'}
							style:height={group.height + 'px'}
						>
							<h2>{group.name}</h2>
							<span>{group.count} {group.count === 1 ? 'agent' : 'agents'}</span>
						</div>
					{/each}
					<svg
						class="communication-edges"
						width={canvasWidth}
						height={layout.height}
						aria-hidden="true"
					>
						<defs>
							<marker
								id="automation-map-arrow"
								markerWidth="7"
								markerHeight="7"
								refX="6"
								refY="3.5"
								orient="auto"
							>
								<path d="M0 0 L7 3.5 L0 7" fill="currentColor" />
							</marker>
						</defs>
						{#each edges as edge}
							<path d={edgePath(edge)} marker-end="url(#automation-map-arrow)"
								><title>{edge.label}</title></path
							>
						{/each}
					</svg>
					{#each layout.nodes as node (node.agent.id)}
						{@const agent = node.agent}
						{@const actionId = automationMapActionId(agent)}
						{@const action = actionId ? actionStates[actionId] : undefined}
						<article
							class="agent-card"
							data-agent-status={unknown ? 'unknown' : agent.status}
							style:left={node.x + 'px'}
							style:top={node.y + 'px'}
							style:width={cardWidth + 'px'}
						>
							<div class="agent-state" style:color={unknown ? '#64748b' : colors[agent.status]}>
								<i class:running={agent.status === 'running' && !unknown}></i>
								{unknown ? 'Unknown' : labels[agent.status]}
							</div>
							<a class="agent-name" href={safeHref(agent.href)} title={agent.name}>{agent.name}</a>
							<div class="agent-model" title={agent.model}>{agent.model || 'Scheduled agent'}</div>
							<div class="agent-footer">
								<span title={'Last activity: ' + dateLabel(agent.last_activity)}>
									{relativeTime(agent.last_activity, snapshot.generated_at)}
								</span>
								<a href={safeHref(agent.chat_href || agent.href)}
									>{agent.chat_href ? 'Open chat' : 'Configure'} ↗</a
								>
							</div>
							{#if actionId}
								<div class="agent-actions">
									<span
										class="action-state"
										title={action?.observedRunId
											? 'Later observed run: ' + action.observedRunId
											: undefined}
									>
										{action?.phase === 'uncertain'
											? 'Unconfirmed · review activity'
											: action?.phase === 'accepted'
												? 'Start requested'
												: action?.phase === 'deleted'
													? 'Deletion confirmed'
													: action?.phase === 'watching'
														? 'Already running'
														: ''}
									</span>
									<button
										type="button"
										data-testid="agent-play"
										aria-label={'Play ' + agent.name}
										aria-busy={action?.phase === 'requesting'}
										title={action
											? 'A request is pending; review the agent activity'
											: agent.status === 'disabled'
												? 'Run once; its schedule stays disabled'
												: 'Run this agent now'}
										disabled={!actions || unknown || agent.status === 'running' || !!action}
										on:click={() => {
											void actions?.play(actionId, agent.name);
										}}>{action || agent.status === 'running' ? '◷' : '▶'}</button
									>
									<button
										type="button"
										data-testid="agent-delete"
										aria-label={'Delete ' + agent.name}
										title="Delete agent and run history with confirmation"
										disabled={!actions || unknown || agent.status === 'running' || !!action}
										on:click={() => {
											void actions?.remove(actionId, agent.name);
										}}
									>
										<svg
											viewBox="0 0 24 24"
											width="16"
											height="16"
											fill="none"
											stroke="currentColor"
											stroke-width="1.8"
											stroke-linecap="round"
											stroke-linejoin="round"
											aria-hidden="true"
										>
											<path d="M3 6h18M9 6V4h6v2M5 6l1 14h12l1-14M10 10v6M14 10v6" />
										</svg>
									</button>
								</div>
							{/if}
						</article>
					{/each}
				</div>
			</div>
		{/if}
	</div>

	{#if snapshot && !edges.length}
		<p class="map-note">
			No recorded agent communication appears in this view. Sharing a context does not imply
			communication.
		</p>
	{:else if edges.length}
		<details class="map-note">
			<summary>Recorded communications ({edges.length})</summary>
			<ul>
				{#each edges as edge}
					<li>
						{positions.get(edge.source)?.agent.name} → {positions.get(edge.target)?.agent.name}: {edge.label}
					</li>
				{/each}
			</ul>
		</details>
	{/if}
</section>

<style>
	.context-map {
		color: inherit;
		padding: 16px 12px 24px;
	}
	.map-heading,
	.map-toolbar,
	.map-caption,
	.agent-footer,
	.agent-actions {
		display: flex;
		align-items: center;
		gap: 10px;
	}
	.map-heading {
		justify-content: space-between;
		flex-wrap: wrap;
		margin-bottom: 18px;
	}
	.eyebrow {
		color: #71717a;
		font-size: 10px;
		font-weight: 700;
		letter-spacing: 0.1em;
		text-transform: uppercase;
	}
	h1 {
		font-size: 24px;
		font-weight: 650;
		margin: 3px 0;
	}
	.map-heading p,
	.map-note {
		color: #71717a;
		font-size: 12px;
	}
	.live-label {
		display: flex;
		align-items: center;
		gap: 6px;
		color: #71717a;
		font-size: 11px;
	}
	.live-label > span,
	.agent-state i,
	.metrics i {
		display: inline-block;
		width: 7px;
		height: 7px;
		border-radius: 50%;
		background: currentColor;
	}
	.live-label > span.online {
		background: #16a34a;
	}
	.metrics {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin-bottom: 14px;
	}
	button,
	input,
	select {
		font: inherit;
		color: inherit;
		background: transparent;
		border: 1px solid #d4d4d8;
		border-radius: 8px;
	}
	button {
		cursor: pointer;
	}
	button:disabled {
		cursor: default;
		opacity: 0.45;
	}
	button:focus-visible,
	input:focus-visible,
	select:focus-visible,
	a:focus-visible,
	summary:focus-visible {
		outline: 2px solid #3b82f6;
		outline-offset: 2px;
	}
	button:hover:not(:disabled) {
		background: #f4f4f5;
	}
	.metrics button {
		padding: 10px 16px;
		text-align: left;
		min-width: 95px;
	}
	.metrics button.chosen {
		border-color: #64748b;
		background: #f1f5f9;
	}
	.metrics strong {
		display: block;
		font-size: 22px;
		font-variant-numeric: tabular-nums;
	}
	.metrics span {
		display: flex;
		align-items: center;
		gap: 6px;
		font-size: 11px;
		color: #71717a;
	}
	.map-toolbar {
		flex-wrap: wrap;
		margin-bottom: 14px;
	}
	.map-toolbar input,
	.map-toolbar select,
	.map-toolbar button {
		padding: 7px 10px;
		font-size: 12px;
	}
	.map-toolbar input {
		flex: 1 1 180px;
		min-width: 140px;
	}
	.map-toolbar label {
		display: flex;
		gap: 6px;
		align-items: center;
		font-size: 11px;
	}
	.zoom-controls {
		display: flex;
		gap: 3px;
	}
	.map-warning {
		padding: 10px 12px;
		border-radius: 8px;
		background: #fffbeb;
		color: #92400e;
		font-size: 12px;
		margin: 10px 0;
	}
	.map-notice {
		font-size: 12px;
		margin: 10px 0;
	}
	.map-caption {
		justify-content: space-between;
		flex-wrap: wrap;
		color: #71717a;
		font-size: 10px;
		margin: 10px 0;
	}
	.map-viewport {
		width: 100%;
		overflow: auto;
		min-height: 100px;
	}
	.map-scale,
	.map-canvas {
		position: relative;
	}
	.map-canvas {
		transform-origin: top left;
	}
	.context-group {
		position: absolute;
		inset-inline: 0;
		border: 1px solid #e2e8f0;
		background: #f8fafc;
		border-radius: 16px;
		padding: 18px 24px;
	}
	.context-group h2 {
		font-size: 14px;
		font-weight: 650;
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.context-group > span {
		color: #71717a;
		font-size: 11px;
	}
	.communication-edges {
		position: absolute;
		top: 0;
		left: 0;
		pointer-events: none;
		color: #94a3b8;
		overflow: visible;
	}
	.communication-edges > path {
		fill: none;
		stroke: currentColor;
		stroke-width: 1.5;
	}
	.agent-card {
		position: absolute;
		height: 148px;
		padding: 12px 14px;
		background: #fff;
		border: 1px solid #e2e8f0;
		border-radius: 12px;
		box-shadow: 0 3px 10px #0f172a08;
	}
	.agent-state {
		display: flex;
		align-items: center;
		gap: 5px;
		font-size: 10px;
		margin-bottom: 4px;
	}
	.agent-state i.running {
		box-shadow: 0 0 0 3px #16a34a18;
	}
	.agent-name {
		display: block;
		font-size: 13px;
		font-weight: 650;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		color: inherit;
	}
	a:hover {
		text-decoration: underline;
	}
	.agent-model {
		color: #71717a;
		font-size: 10px;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		margin-top: 3px;
	}
	.agent-footer {
		justify-content: space-between;
		font-size: 10px;
		margin-top: 8px;
		color: #64748b;
	}
	.agent-actions {
		justify-content: flex-end;
		gap: 4px;
		margin-top: 5px;
	}
	.agent-actions button {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: 28px;
		height: 26px;
		border: 0;
		color: #64748b;
	}
	.action-state {
		font-size: 9px;
		color: #71717a;
		margin-right: auto;
	}
	.empty {
		padding: 32px 12px;
		color: #71717a;
		font-size: 13px;
	}
	.map-note {
		margin-top: 10px;
	}
	.map-note ul {
		padding-left: 18px;
		list-style: disc;
		margin-top: 6px;
	}
	:global(.dark) .context-group {
		background: #18181b;
		border-color: #3f3f46;
	}
	:global(.dark) .agent-card {
		background: #242427;
		border-color: #3f3f46;
	}
	:global(.dark) button,
	:global(.dark) input,
	:global(.dark) select {
		border-color: #52525b;
	}
	:global(.dark) button:hover:not(:disabled),
	:global(.dark) .metrics button.chosen {
		background: #303036;
	}
	:global(.dark) .map-warning {
		background: #422006;
		color: #fde68a;
	}
	:global(.dark) .agent-footer,
	:global(.dark) .agent-actions button,
	:global(.dark) .agent-model,
	:global(.dark) .action-state,
	:global(.dark) .map-note {
		color: #a1a1aa;
	}
	@media (max-width: 640px) {
		.context-map {
			padding: 12px 4px;
		}
		.metrics button {
			padding: 8px 10px;
			min-width: 74px;
		}
		h1 {
			font-size: 21px;
		}
	}
</style>
