'use strict';

/**
 * Pure helper functions for the built-in Aither CodeGraph & awgit extension.
 * Zero vscode runtime imports so tests run cleanly under both Bun and Node.
 */

const MCP_GATEWAY_HOSTS = new Set(['mcp.aitherium.com', 'gateway.aitherium.com']);
const MCP_GATEWAY_LOCAL_PORT = '8182';

function normalizeRepoPath(p) {
	return String(p || '')
		.trim()
		.replace(/\\/g, '/')
		.replace(/^(\.\/)+/, '');
}

function isHttpUrl(raw) {
	try {
		const u = new URL(String(raw || '').trim());
		return u.protocol === 'http:' || u.protocol === 'https:';
	} catch {
		return false;
	}
}

function isMcpGatewayUrl(raw, extraUrls = []) {
	let parsed;
	try {
		parsed = new URL(String(raw || '').trim());
	} catch {
		return false;
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		return false;
	}
	const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
	const port = parsed.port || '';
	const isLocal = host === '127.0.0.1' || host === 'localhost' || host === '::1';
	for (const extra of extraUrls) {
		try {
			const other = new URL(String(extra || '').trim());
			const oHost = other.hostname.toLowerCase().replace(/^\[|\]$/g, '');
			const oPort = other.port || '';
			if (oPort) {
				if (host === oHost && port === oPort) return true;
			} else if (!isLocal && host === oHost) {
				return true;
			}
		} catch {
			// ignore malformed extra URL
		}
	}
	if (isLocal) {
		return port === MCP_GATEWAY_LOCAL_PORT;
	}
	return MCP_GATEWAY_HOSTS.has(host);
}

/**
 * Parse `awgit lease list --json`, `awgit lease list` plain text
 * (`<lease_id> <status> <actor> <kind> <target> until <expires_ts>`),
 * or legacy `<path> (<holder>)` lines.
 */
function parseAwgitLeaseOutput(raw) {
	const text = String(raw || '').trim();
	if (!text) return [];

	if (text.startsWith('[')) {
		try {
			const arr = JSON.parse(text);
			if (Array.isArray(arr)) {
				const leases = [];
				for (const item of arr) {
					if (!item || typeof item !== 'object') continue;
					if (item.status && String(item.status).toLowerCase() !== 'active') continue;
					const target = normalizeRepoPath(item.target || item.path || '');
					if (!target) continue;
					const holder = String(item.actor || item.holder || '').trim() || 'unknown';
					leases.push({
						path: target,
						holder,
						...(item.lease_id ? { leaseId: String(item.lease_id) } : {}),
						...(item.kind ? { kind: String(item.kind) } : {}),
					});
				}
				return leases;
			}
		} catch {
			// fall through to line parser
		}
	}

	const leases = [];
	for (const line of text.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('No active') || trimmed.startsWith('vcs:')) {
			continue;
		}
		// Real `awgit lease list` text format:
		// `<lease_id> <status> <actor> <kind> <target> until <expires_ts>`
		const parts = trimmed.split(/\s+/);
		if (
			parts.length >= 7 &&
			parts[parts.length - 2] === 'until' &&
			['active', 'expired', 'revoked', 'released'].includes(parts[1])
		) {
			if (parts[1] !== 'active') continue;
			const target = normalizeRepoPath(parts.slice(4, -2).join(' '));
			if (target) {
				leases.push({ path: target, holder: parts[2], leaseId: parts[0], kind: parts[3] });
				continue;
			}
		}
		const match = trimmed.match(/^([^\s]+)\s+\(([^)]+)\)/);
		if (match) {
			leases.push({ path: normalizeRepoPath(match[1]), holder: match[2].trim() });
		} else if (trimmed.includes('/')) {
			leases.push({ path: normalizeRepoPath(trimmed.split(/\s+/)[0]), holder: 'unknown' });
		}
	}
	return leases;
}

function buildBlobCommitArgs({ base = 'HEAD', branch, message, paths, push = true }) {
	if (!message || !String(message).trim()) {
		throw new Error('commit message is required');
	}
	const cleanBase = String(base || '').trim();
	if (!cleanBase || cleanBase.startsWith('-')) {
		throw new Error('base ref must be a non-empty ref not starting with "-"');
	}
	const cleanPaths = (paths || []).map(p => normalizeRepoPath(p)).filter(Boolean);
	if (cleanPaths.length === 0) {
		throw new Error('at least one explicit path is required (never pathspec-less commit)');
	}
	for (const p of cleanPaths) {
		if (p.startsWith('-')) {
			throw new Error(`refusing option-like pathspec: ${p}`);
		}
	}
	const args = ['blob-commit', '--base', cleanBase];
	const cleanBranch = branch !== undefined && branch !== null ? String(branch).trim() : '';
	if (cleanBranch) {
		if (cleanBranch.startsWith('-')) {
			throw new Error('branch name must not start with "-"');
		}
		args.push('--branch', cleanBranch, '--advance', '--advance-retries', '3');
	}
	if (push) {
		args.push('--push');
	}
	args.push('-m', String(message).trim(), '--', ...cleanPaths);
	return args;
}

function buildCodeGraphQuery(symbol, filePath) {
	return {
		query: String(symbol || '').trim(),
		file_path: filePath ? normalizeRepoPath(filePath) : undefined,
		modalities: ['codegraph', 'tsvector'],
		limit: 12,
	};
}

function buildAwgraphQueryArgs(symbol, workspaceRoot, { limit = 12, hints } = {}) {
	const cleanSymbol = String(symbol || '').trim();
	if (!cleanSymbol) {
		throw new Error('symbol query is required');
	}
	const args = ['query', '-k', String(Math.max(1, Number(limit) || 12)), '--path', String(workspaceRoot || '.'), '--json'];
	const cleanHints = String(hints || '').trim();
	if (cleanHints) {
		args.push('--hints', cleanHints);
	}
	args.push('--', cleanSymbol);
	return args;
}

function buildAwgraphCallersArgs(symbol, workspaceRoot) {
	const cleanSymbol = String(symbol || '').trim();
	if (!cleanSymbol) {
		throw new Error('symbol name is required');
	}
	return ['callers', '--path', String(workspaceRoot || '.'), '--json', '--', cleanSymbol];
}

function parseAwgraphOutput(raw) {
	const text = String(raw || '').trim();
	if (!text) return [];
	const parsed = JSON.parse(text);
	const rows = Array.isArray(parsed)
		? parsed
		: Array.isArray(parsed?.results)
			? parsed.results
			: Array.isArray(parsed?.hits)
				? parsed.hits
				: [];
	const out = [];
	for (const row of rows) {
		if (!row || typeof row !== 'object') continue;
		const name = String(row.name || row.symbol || '').trim();
		if (!name) continue;
		const rawLine = row.line ?? row.start_line;
		const lineNum = Number.isInteger(rawLine) && rawLine > 0 ? rawLine : undefined;
		out.push({
			name,
			kind: String(row.type || row.kind || 'symbol'),
			path: normalizeRepoPath(row.path || row.file || ''),
			...(lineNum !== undefined ? { line: lineNum } : {}),
		});
	}
	return out;
}

function formatLeaseBadge(leases, relativePath) {
	const needle = normalizeRepoPath(relativePath);
	const hit = (leases || []).find(l => normalizeRepoPath(l.path) === needle);
	if (!hit) return 'awgit: free';
	return `awgit: leased (${hit.holder})`;
}

module.exports = {
	normalizeRepoPath,
	isHttpUrl,
	isMcpGatewayUrl,
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
	buildAwgraphQueryArgs,
	buildAwgraphCallersArgs,
	parseAwgraphOutput,
	formatLeaseBadge,
};
