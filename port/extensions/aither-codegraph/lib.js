'use strict';

/**
 * Pure helper functions for the built-in Aither CodeGraph & awgit extension.
 * Zero vscode runtime imports so tests run cleanly under both Bun and Node.
 */

function parseAwgitLeaseOutput(raw) {
	const leases = [];
	for (const line of String(raw || '').split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('No active')) continue;
		const match = trimmed.match(/^([^\s]+)\s+\(([^)]+)\)/);
		if (match) {
			leases.push({ path: match[1], holder: match[2] });
		} else if (trimmed.includes('/')) {
			leases.push({ path: trimmed.split(/\s+/)[0], holder: 'unknown' });
		}
	}
	return leases;
}

function buildBlobCommitArgs({ base = 'origin/develop', branch = 'develop', message, paths }) {
	if (!message || !String(message).trim()) {
		throw new Error('commit message is required');
	}
	const cleanPaths = (paths || []).map(p => String(p || '').trim()).filter(Boolean);
	if (cleanPaths.length === 0) {
		throw new Error('at least one explicit path is required (never pathspec-less commit)');
	}
	return [
		'blob-commit',
		'--base', base,
		'--branch', branch,
		'--advance',
		'--advance-retries', '3',
		'--push',
		'-m', String(message).trim(),
		...cleanPaths,
	];
}

function buildCodeGraphQuery(symbol, filePath) {
	return {
		query: String(symbol || '').trim(),
		file_path: filePath ? String(filePath) : undefined,
		modalities: ['codegraph', 'tsvector'],
		limit: 12,
	};
}

function formatLeaseBadge(leases, relativePath) {
	const hit = (leases || []).find(l => l.path === relativePath);
	if (!hit) return 'awgit: free';
	return `awgit: leased (${hit.holder})`;
}

module.exports = {
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
	formatLeaseBadge,
};
