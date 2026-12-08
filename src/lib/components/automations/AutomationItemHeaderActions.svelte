<script lang="ts">
	import { getContext } from 'svelte';

	import Spinner from '$lib/components/common/Spinner.svelte';
	import Switch from '$lib/components/common/Switch.svelte';
	import Tooltip from '$lib/components/common/Tooltip.svelte';
	import GarbageBin from '$lib/components/icons/GarbageBin.svelte';
	import Pencil from '$lib/components/icons/Pencil.svelte';
	import Play from '$lib/components/icons/Play.svelte';
	import type i18nType from '$lib/i18n';

	const i18n: typeof i18nType = getContext('i18n');

	export let isActive = true;
	export let loading = false;
	export let mutationBlock: string | null = null;
	export let runDisabled = false;
	export let deleteDisabled = false;
	export let editDisabled = false;
	export let toggleDisabled = false;
	export let toggleHandler = () => {};
	export let runNowHandler = () => {};
	export let editHandler = () => {};
	export let deleteHandler = () => {};
</script>

<div class="ml-auto flex shrink-0 items-center">
	<Tooltip
		content={mutationBlock ??
			(isActive ? $i18n.t('Scheduling enabled') : $i18n.t('Scheduling paused'))}
	>
		<fieldset
			disabled={toggleDisabled}
			class="flex h-7 items-center border-0 px-1 mr-1 disabled:opacity-50"
		>
			<Switch
				state={isActive}
				on:change={toggleHandler}
				ariaLabel={isActive ? $i18n.t('Pause future scheduling') : $i18n.t('Enable scheduling')}
			/>
		</fieldset>
	</Tooltip>

	<Tooltip content={mutationBlock ?? $i18n.t('Run now')}>
		<button
			class="flex size-7 items-center justify-center text-gray-400 transition disabled:opacity-60"
			on:click={runNowHandler}
			type="button"
			disabled={loading || runDisabled}
			aria-label={$i18n.t('Run now')}
		>
			{#if loading}
				<Spinner className="size-3" />
			{:else}
				<Play className="size-3.5" strokeWidth="1.5" />
			{/if}
		</button>
	</Tooltip>

	<Tooltip content={mutationBlock ?? $i18n.t('Edit')}>
		<button
			class="flex size-7 items-center justify-center text-gray-400 transition"
			on:click={editHandler}
			disabled={editDisabled}
			type="button"
			aria-label={$i18n.t('Edit')}
		>
			<Pencil className="size-3.5" strokeWidth="1.7" />
		</button>
	</Tooltip>

	<Tooltip content={mutationBlock ?? $i18n.t('Delete')}>
		<button
			class="flex size-7 items-center justify-center text-gray-400 transition"
			on:click={deleteHandler}
			disabled={deleteDisabled}
			type="button"
			aria-label={$i18n.t('Delete')}
		>
			<GarbageBin className="size-3.5" />
		</button>
	</Tooltip>
</div>
