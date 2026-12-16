<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { user, config } from '$lib/stores';
	import { getAutomationById, type AutomationResponse } from '$lib/apis/automations';
	import AutomationEditor from '$lib/components/automations/AutomationEditor.svelte';
	import Spinner from '$lib/components/common/Spinner.svelte';

	let automation: AutomationResponse | null = null;
	let loaded = false;
	let mounted = false;
	let disposed = false;
	let requestVersion = 0;
	let requestedScope = '';
	$: automationId = $page.params.id;
	$: scope = JSON.stringify([$user?.id ?? '', automationId ?? '']);

	const loadAutomation = async (ownerId: string, id: string) => {
		const version = ++requestVersion;
		loaded = false;
		automation = null;
		if (
			!ownerId ||
			!($config?.features as any)?.enable_automations ||
			($user?.role !== 'admin' && !($user?.permissions?.features?.automations ?? false))
		) {
			void goto('/');
			return;
		}
		if (!id) {
			void goto('/automations');
			return;
		}
		try {
			const res = await getAutomationById(localStorage.token, id);
			if (disposed || version !== requestVersion || $user?.id !== ownerId || automationId !== id)
				return;
			if (!res || res.id !== id || res.user_id !== ownerId) throw new Error('Agent unavailable');
			automation = res;
			loaded = true;
		} catch {
			if (!disposed && version === requestVersion && $user?.id === ownerId && automationId === id) {
				toast.error('Unable to load this agent');
				void goto('/automations');
			}
		}
	};

	onMount(() => {
		mounted = true;
		return () => {
			disposed = true;
			mounted = false;
			requestVersion += 1;
		};
	});

	$: if (mounted && scope !== requestedScope) {
		requestedScope = scope;
		void loadAutomation($user?.id ?? '', automationId);
	}
</script>

{#if loaded && automation && automation.user_id === $user?.id && automation.id === automationId}
	{#key requestedScope}
		<AutomationEditor {automation} />
	{/key}
{:else}
	<div class="flex h-full w-full items-center justify-center">
		<Spinner className="size-5" />
	</div>
{/if}
