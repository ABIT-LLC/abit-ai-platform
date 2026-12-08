type ProjectConnectorTool = {
	id: string;
	authenticated?: boolean;
};

// These are configured server info.id values. The tools API adds the
// server: or server:mcp: prefix and returns only tools visible to this user.
const LINUX_SERVER_ID = 'abit-dev-linux';
const DEV02_SERVER_ID = 'development-server-dev-02';

export const withProjectConnectorDefault = (
	instructions: unknown,
	tools: readonly ProjectConnectorTool[],
	selectedToolIds: string[]
): string[] => {
	if (typeof instructions !== 'string') return selectedToolIds;

	// Linux instructions take precedence over retained Windows migration notes.
	const wantsLinux = /\bABIT-DEV-LINUX\b/i.test(instructions);
	const wantsDev02 =
		/development\s+server\s+dev-?02|dev-?02\s+(mcp\s+)?connector|use\s+dev-?02/i.test(instructions);
	const serverId = wantsLinux ? LINUX_SERVER_ID : wantsDev02 ? DEV02_SERVER_ID : null;
	if (!serverId) return selectedToolIds;

	const tool = tools.find(
		(tool) =>
			(tool.id === `server:mcp:${serverId}` || tool.id === `server:${serverId}`) &&
			tool.authenticated !== false
	);
	if (!tool || selectedToolIds.includes(tool.id)) return selectedToolIds;

	// Keep explicit user/model choices; add only this project's available default.
	return [...selectedToolIds, tool.id];
};
