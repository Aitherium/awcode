import { describe, expect, test } from 'bun:test';
import {
	isHttpUrl,
	isMcpGatewayUrl,
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
	buildAwgraphQueryArgs,
	buildAwgraphCallersArgs,
	parseAwgraphOutput,
	formatLeaseBadge,
} from './lib';

describe('aither-codegraph extension helpers', () => {
	test('parses awgit lease JSON, real CLI text, and legacy lines', () => {
		const jsonLeases = parseAwgitLeaseOutput(JSON.stringify([
			{ lease_id: 'lz_1', status: 'active', actor: 'alice', kind: 'path', target: 'src/proxy.ts' },
			{ lease_id: 'lz_2', status: 'released', actor: 'bob', kind: 'path', target: 'src/old.ts' },
		]));
		expect(jsonLeases).toEqual([
			{ path: 'src/proxy.ts', holder: 'alice', leaseId: 'lz_1', kind: 'path' },
		]);
		expect(formatLeaseBadge(jsonLeases, '.\\src\\proxy.ts')).toBe('awgit: leased (alice)');

		const textLeases = parseAwgitLeaseOutput(
			'lz_9 active agent-7 path native/crates/aither/src/router.rs until 2026-12-31T00:00:00Z\n' +
			'lz_10 expired agent-8 path old.rs until 2026-12-30T00:00:00Z\n',
		);
		expect(textLeases).toEqual([
			{ path: 'native/crates/aither/src/router.rs', holder: 'agent-7', leaseId: 'lz_9', kind: 'path' },
		]);

		const legacy = parseAwgitLeaseOutput(
			'src/proxy.ts (agent-1)\nsrc/lib/auth.ts (agent-2)\n# comment\n',
		);
		expect(legacy).toEqual([
			{ path: 'src/proxy.ts', holder: 'agent-1' },
			{ path: 'src/lib/auth.ts', holder: 'agent-2' },
		]);
		expect(formatLeaseBadge(legacy, 'src/proxy.ts')).toBe('awgit: leased (agent-1)');
		expect(formatLeaseBadge(legacy, 'src/other.ts')).toBe('awgit: free');
	});

	test('enforces explicit paths and blocks flag injection in buildBlobCommitArgs', () => {
		expect(() => buildBlobCommitArgs({ message: 'test', paths: [] })).toThrow();
		expect(() => buildBlobCommitArgs({ message: 'test', paths: ['--allow-shrink'] })).toThrow();
		expect(() => buildBlobCommitArgs({ base: '--evil', message: 'test', paths: ['a.rs'] })).toThrow();

		const args = buildBlobCommitArgs({
			base: 'origin/develop',
			branch: 'develop',
			message: 'feat(aither): test commit',
			paths: ['native/crates/aither/src/lib.rs'],
		});
		expect(args[0]).toBe('blob-commit');
		expect(args).toContain('--push');
		expect(args.at(-2)).toBe('--');
		expect(args.at(-1)).toBe('native/crates/aither/src/lib.rs');

		const localOnly = buildBlobCommitArgs({
			base: 'HEAD',
			message: 'fix(aither): local commit',
			paths: ['a.rs'],
			push: false,
		});
		expect(localOnly).not.toContain('--push');
		expect(localOnly).not.toContain('--branch');
	});

	test('builds typed CodeGraph HTTP and offline awgraph CLI queries', () => {
		const q = buildCodeGraphQuery('RouterClient', 'native/crates/aither/src/router.rs');
		expect(q.query).toBe('RouterClient');
		expect(q.modalities).toContain('codegraph');

		const cliArgs = buildAwgraphQueryArgs('RouterClient', '/repo', {
			limit: 12,
			hints: 'native/crates/aither/src/router.rs',
		});
		expect(cliArgs[0]).toBe('query');
		expect(cliArgs).toContain('--json');
		expect(cliArgs.at(-1)).toBe('RouterClient');

		const callersArgs = buildAwgraphCallersArgs('RouterClient', '/repo');
		expect(callersArgs[0]).toBe('callers');
		expect(callersArgs.at(-1)).toBe('RouterClient');

		const hits = parseAwgraphOutput(JSON.stringify([
			{ name: 'RouterClient', type: 'struct', path: 'native/crates/aither/src/router.rs', line: 91 },
		]));
		expect(hits).toEqual([
			{ name: 'RouterClient', kind: 'struct', path: 'native/crates/aither/src/router.rs', line: 91 },
		]);
	});

	test('guards HTTP schemes and MCP-only gateway URLs', () => {
		expect(isHttpUrl('https://api.aitherium.com')).toBe(true);
		expect(isHttpUrl('file:///etc/passwd')).toBe(false);
		expect(isMcpGatewayUrl('http://127.0.0.1:8182')).toBe(true);
		expect(isMcpGatewayUrl('https://mcp.aitherium.com/mcp')).toBe(true);
		expect(isMcpGatewayUrl('https://gateway.aitherium.com')).toBe(true);
		expect(isMcpGatewayUrl('http://127.0.0.1:8150')).toBe(false);
	});
});
