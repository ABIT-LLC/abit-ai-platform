<script lang="ts">
	import { createEventDispatcher, getContext, tick } from 'svelte';
	import { toast } from 'svelte-sonner';

	import AutomationAttachments from '$lib/components/automations/AutomationAttachments.svelte';
	import type { AutomationAttachment } from '$lib/apis/automations';
	import Modal from '$lib/components/common/Modal.svelte';
	import XMark from '$lib/components/icons/XMark.svelte';
	import Spinner from '$lib/components/common/Spinner.svelte';

	import ScheduleDropdown from '$lib/components/automations/ScheduleDropdown.svelte';
	import ModelDropdown from '$lib/components/automations/ModelDropdown.svelte';
	import DestinationDropdown from '$lib/components/automations/DestinationDropdown.svelte';
	import { getFolders } from '$lib/apis/folders';
	import { getChannels } from '$lib/apis/channels';
	import { channels, config, folders, models, user } from '$lib/stores';
	import { automationMutationBlockReason } from '$lib/utils/automations/mapActions';
	import {
		automationAttachmentBlockReason,
		automationDataForAttachmentCapability,
		supportsAutomationAttachments
	} from '$lib/utils/automations/presentation';

	import {
		createAutomation,
		updateAutomationById,
		type AutomationForm,
		type AutomationResponse
	} from '$lib/apis/automations';

	const i18n = getContext('i18n');
	const dispatch = createEventDispatcher();

	export let show = false;
	export let automation: AutomationResponse | null = null;
	export let cloneFrom: AutomationResponse | null = null;

	let attachments: AutomationAttachment[] = [];
	let attachmentsBlocked = false;
	let attachmentInput: AutomationAttachments;
	let attachmentPanelMounted = false;
	$: attachmentSupport = supportsAutomationAttachments(
		$config?.features?.supports_automation_attachments
	);
	// Retain selected/pending items across capability changes while this modal
	// stays open. An unsupported initial response must not start file loading.
	$: if (!show) attachmentPanelMounted = false;
	else if (attachmentSupport) attachmentPanelMounted = true;
	$: attachmentCapabilityBlock = automationAttachmentBlockReason(
		$config?.features?.supports_automation_attachments,
		(automation ?? cloneFrom)?.data.attachments,
		attachments,
		attachmentsBlocked
	);
	let initVersion = 0;
	let name = '';
	let prompt = '';
	let model_id = '';
	let fallback_model_id = '';
	let continue_previous_chat = true;
	let attempt_limit = 0;
	let saveUnconfirmed = false;
	let unconfirmedName = '';
	$: mutationBlock =
		automation || cloneFrom
			? automationMutationBlockReason((automation ?? cloneFrom)!, $user?.id ?? '')
			: null;
	$: fallbackModels = ($models ?? []).filter((model) => !(model?.info?.meta?.hidden ?? false));
	let folder_id = '';
	let target_type: 'chat' | 'channel' = 'chat';
	let channel_id = '';
	let is_active = true;

	let loading = false;
	let foldersLoaded = false;
	let channelsLoaded = false;

	// Schedule dropdown ref
	let scheduleDropdown: ScheduleDropdown;

	const addAttachmentFiles = (files: File[]) => {
		if (!supportsAutomationAttachments($config?.features?.supports_automation_attachments)) {
			toast.error($i18n.t('File attachments are not available on this server.'));
			return;
		}
		if (loading || saveUnconfirmed || mutationBlock) return;
		attachmentInput?.addFiles(files);
	};

	const submitHandler = async () => {
		if (loading || attachmentsBlocked || saveUnconfirmed || mutationBlock) return;
		if (!Number.isSafeInteger(attempt_limit) || attempt_limit < 0) {
			toast.error($i18n.t('Attempt limit must be a whole number of zero or more'));
			return;
		}
		if (!name.trim() || !prompt.trim() || !model_id.trim()) {
			toast.error($i18n.t('Name, prompt, and model are required'));
			return;
		}
		if (target_type === 'channel' && !channel_id) {
			toast.error($i18n.t('Channel is required'));
			return;
		}
		if (scheduleDropdown?.frequency === 'ONCE') {
			const scheduled = new Date(`${scheduleDropdown.onceDate}T${scheduleDropdown.onceTime}`);
			if (scheduled <= new Date()) {
				toast.error($i18n.t('Scheduled time must be in the future'));
				return;
			}
		}
		loading = true;
		let submitted = false;
		try {
			const form: AutomationForm = {
				name: name.trim(),
				folder_id: target_type === 'channel' ? null : folder_id || null,
				meta: automation?.meta ?? undefined,
				attempt_limit,
				data: automationDataForAttachmentCapability(
					{
						...(automation?.data ?? cloneFrom?.data ?? {}),
						fallback_model_id: fallback_model_id.trim() || null,
						continue_previous_chat,
						prompt: prompt.trim(),
						model_id: model_id.trim(),
						rrule: scheduleDropdown.buildRrule(),
						target: target_type === 'channel' ? { type: 'channel', channel_id } : { type: 'chat' }
					},
					attachments,
					$config?.features?.supports_automation_attachments,
					attachmentsBlocked
				),
				is_active
			};

			// A lost response may follow a committed save. Never retry this POST
			// automatically or report success without its original response.
			submitted = true;
			const saved = automation
				? await updateAutomationById(localStorage.token, automation.id, form)
				: await createAutomation(localStorage.token, form);
			if (!saved?.id || (automation && saved.id !== automation.id)) {
				throw new Error('The save response could not be confirmed');
			}
			toast.success($i18n.t(automation ? 'Automation updated' : 'Automation created'));
			show = false;
			dispatch('save', { id: saved.id });
		} catch (e: any) {
			if (submitted) {
				saveUnconfirmed = true;
				unconfirmedName = name.trim();
				toast.error(
					$i18n.t('Save outcome unconfirmed. Review the agent list before another save.')
				);
			} else {
				toast.error(e?.detail ?? String(e));
			}
		} finally {
			loading = false;
		}
	};

	const init = async () => {
		const version = ++initVersion;
		const savedAttachments = (automation ?? cloneFrom)?.data.attachments;
		// Keep the untouched source data for the preservation guard, even if a
		// malformed older response cannot supply renderable attachment IDs.
		attachments = Array.isArray(savedAttachments)
			? savedAttachments
					.filter(
						(attachment) =>
							attachment && typeof attachment.id === 'string' && attachment.id.length > 0
					)
					.map(({ id }) => ({ id }))
			: [];
		attachmentsBlocked = false;
		await tick();
		if (!foldersLoaded && ($folders ?? []).length === 0) {
			const res = await getFolders(localStorage.token).catch(() => null);
			if (res) folders.set(res);
			foldersLoaded = true;
		}
		if (!channelsLoaded && ($channels ?? []).length === 0) {
			const res = await getChannels(localStorage.token).catch(() => null);
			if (res) channels.set(res);
			channelsLoaded = true;
		}

		if (!show || version !== initVersion) return;
		const source = automation ?? cloneFrom;
		fallback_model_id = source?.data.fallback_model_id ?? '';
		continue_previous_chat = source?.data.continue_previous_chat ?? true;
		attempt_limit = source?.attempt_limit ?? 0;
		if (automation) {
			name = automation.name;
			prompt = automation.data.prompt;
			model_id = automation.data.model_id;
			folder_id = automation.folder_id ?? '';
			target_type = automation.data.target?.type === 'channel' ? 'channel' : 'chat';
			channel_id = automation.data.target?.channel_id ?? '';
			is_active = automation.is_active;
			if (scheduleDropdown) {
				scheduleDropdown.parseRrule(automation.data.rrule);
			}
		} else if (cloneFrom) {
			name = cloneFrom.name;
			prompt = cloneFrom.data.prompt;
			model_id = cloneFrom.data.model_id;
			folder_id = ($folders ?? []).some((folder) => folder.id === cloneFrom.folder_id)
				? (cloneFrom.folder_id ?? '')
				: '';
			target_type = cloneFrom.data.target?.type === 'channel' ? 'channel' : 'chat';
			channel_id = ($channels ?? []).some(
				(channel) => channel.id === cloneFrom.data.target?.channel_id
			)
				? (cloneFrom.data.target?.channel_id ?? '')
				: '';
			is_active = true;
			if (scheduleDropdown) {
				scheduleDropdown.parseRrule(cloneFrom.data.rrule);
			}
		} else {
			name = '';
			prompt = '';
			model_id = '';
			folder_id = '';
			target_type = 'chat';
			channel_id = '';
			is_active = true;
		}
	};

	$: if (show) {
		init();
	} else {
		initVersion += 1;
	}
</script>

<Modal size="md" bind:show>
	<div>
		<!-- Header -->
		<div class="flex justify-between dark:text-gray-100 px-4 pt-3 pb-1">
			<input
				class="w-full text-sm font-medium bg-transparent outline-hidden placeholder:text-gray-300 dark:placeholder:text-gray-700"
				type="text"
				bind:value={name}
				placeholder={$i18n.t('Automation title')}
			/>
			<button
				class="self-center shrink-0 ml-2"
				aria-label={$i18n.t('Close')}
				on:click={() => (show = false)}
			>
				<XMark className="size-4" />
			</button>
		</div>

		{#if mutationBlock}
			<p
				role="status"
				class="mx-5 my-2 rounded-lg bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-100"
			>
				{mutationBlock}
			</p>
		{/if}
		{#if saveUnconfirmed}
			<div
				role="alert"
				class="mx-5 my-2 rounded-lg bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-100"
			>
				<p>
					{$i18n.t('The save for “{{name}}” has no confirmed response. It may already be saved.', {
						name: unconfirmedName
					})}
				</p>
				<a class="underline" href="/automations" on:click={() => (show = false)}
					>{$i18n.t('Review agents before saving again')}</a
				>
			</div>
		{/if}

		<!-- Prompt -->
		<div class="px-5 pb-2">
			<div class="mb-1 text-xs text-gray-500">{$i18n.t('Instructions')}</div>
			<textarea
				class="w-full text-sm bg-transparent outline-hidden placeholder:text-gray-300 dark:placeholder:text-gray-700 resize-none min-h-[12rem]"
				bind:value={prompt}
				on:dragover={(event) => {
					if (event.dataTransfer?.types.includes('Files')) event.preventDefault();
				}}
				on:drop={(event) => {
					if (event.dataTransfer?.files?.length) {
						event.preventDefault();
						addAttachmentFiles(Array.from(event.dataTransfer.files));
					}
				}}
				on:paste={(event) => {
					const files = Array.from(event.clipboardData?.items ?? [])
						.filter((item) => item.kind === 'file')
						.map((item) => item.getAsFile())
						.filter((file): file is File => file !== null);
					if (files.length) {
						if (!event.clipboardData?.getData('text/plain')) event.preventDefault();
						addAttachmentFiles(files);
					}
				}}
				rows={8}
				placeholder={$i18n.t('Enter prompt here.')}
			></textarea>
		</div>

		{#if show && attachmentPanelMounted}
			<div hidden={!attachmentSupport}>
				<AutomationAttachments
					bind:this={attachmentInput}
					bind:attachments
					bind:blocked={attachmentsBlocked}
					disabled={loading || saveUnconfirmed || !!mutationBlock || !attachmentSupport}
				/>
			</div>
		{/if}
		{#if attachmentCapabilityBlock}
			<p
				role="alert"
				class="mx-5 mb-3 rounded-lg bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-100"
			>
				{$i18n.t(attachmentCapabilityBlock)}
			</p>
		{/if}

		<div class="space-y-3 px-5 pb-3 text-xs text-gray-700 dark:text-gray-300">
			<div class="flex items-center justify-between gap-3">
				<label for="automation-attempt-limit">{$i18n.t('Attempt limit')}</label>
				<input
					id="automation-attempt-limit"
					type="number"
					min="0"
					max={Number.MAX_SAFE_INTEGER}
					step="1"
					bind:value={attempt_limit}
					class="w-28 rounded-lg border border-gray-200 bg-transparent px-2 py-1.5 dark:border-gray-700"
					disabled={loading || !!mutationBlock}
				/>
			</div>
			<p class="text-[0.6875rem] text-gray-500">
				{$i18n.t(
					'Zero allows unlimited scheduled attempts. Changing the limit does not reset attempts already used.'
				)}
			</p>
			{#if target_type === 'chat'}
				<label class="flex items-center justify-between gap-3">
					<span>{$i18n.t('Continue in the same chat')}</span>
					<input
						type="checkbox"
						bind:checked={continue_previous_chat}
						disabled={loading || !!mutationBlock}
					/>
				</label>
				<p class="text-[0.6875rem] text-gray-500">
					{continue_previous_chat
						? $i18n.t('Later runs continue the saved conversation.')
						: $i18n.t('Each run creates a separate conversation.')}
				</p>
			{/if}
			<div class="flex items-center justify-between gap-3">
				<label for="automation-secondary-model">{$i18n.t('Saved secondary model')}</label>
				<select
					id="automation-secondary-model"
					bind:value={fallback_model_id}
					disabled={loading || !!mutationBlock}
					class="min-w-0 max-w-[65%] rounded-lg border border-gray-200 bg-transparent px-2 py-1.5 dark:border-gray-700"
				>
					<option value="">{$i18n.t('None')}</option>
					{#if fallback_model_id && !fallbackModels.some((model) => model.id === fallback_model_id)}
						<option value={fallback_model_id}>{fallback_model_id}</option>
					{/if}
					{#each fallbackModels as model (model.id)}<option value={model.id}
							>{model.name || model.id}</option
						>{/each}
				</select>
			</div>
			<p class="text-[0.6875rem] text-gray-500">
				{$i18n.t(
					'This preference is saved. Automatic fallback is not enabled for the current execution path.'
				)}
			</p>
		</div>

		<!-- Bottom toolbar -->
		<div
			class="flex flex-col sm:flex-row sm:items-center sm:justify-between px-4 pb-3.5 pt-1 gap-2"
		>
			<div class="flex items-center gap-0.5 flex-wrap min-w-0 sm:flex-1">
				<ScheduleDropdown bind:this={scheduleDropdown} side="top" align="start" />

				<ModelDropdown bind:model_id side="top" align="start" />

				<DestinationDropdown
					bind:target_type
					bind:channel_id
					bind:folder_id
					folders={$folders}
					channels={$channels}
					side="top"
					align="start"
				/>
			</div>

			<div class="flex items-center justify-end gap-2 shrink-0">
				<button
					class="px-3 py-1 text-xs text-gray-500 hover:text-gray-700 dark:hover:text-gray-200 transition"
					type="button"
					on:click={() => (show = false)}
				>
					{$i18n.t('Cancel')}
				</button>
				<button
					class="px-3.5 py-1.5 text-sm font-normal bg-black hover:bg-gray-900 text-white dark:bg-white dark:text-black dark:hover:bg-gray-100 transition rounded-full flex items-center gap-2 {loading
						? 'cursor-not-allowed'
						: ''}"
					on:click={submitHandler}
					type="button"
					disabled={loading ||
						attachmentsBlocked ||
						saveUnconfirmed ||
						!!mutationBlock ||
						!!attachmentCapabilityBlock}
				>
					{automation ? $i18n.t('Save') : $i18n.t('Create')}
					{#if loading}
						<span class="shrink-0"><Spinner /></span>
					{/if}
				</button>
			</div>
		</div>
	</div>
</Modal>
