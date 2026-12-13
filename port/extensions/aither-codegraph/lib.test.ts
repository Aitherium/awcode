import { describe, expect, test } from 'bun:test';
import {
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
	formatLeaseBadge,
} from './lib';

describe('aither-codegraph extension helpers', () => {
	test('parses awgit lease output lines', () => {
		const leases = parseAwgitLeaseOutput(
			'src/proxy.ts (agent-1)\nsrc/lib/auth.ts (agent-2)\n# comment\n',
		);
		expect(leases).toEqual([
			{ path: 'src/proxy.ts', holder: 'agent-1' },
			{ path: 'src/lib/auth.ts', holder: 'agent-2' },
		]);
		expect(formatLeaseBadge(leases, 'src/proxy.ts')).toBe('awgit: leased (agent-1)');
		expect(formatLeaseBadge(leases, 'src/other.ts')).toBe('awgit: free');
	});

	test('enforces explicit paths in buildBlobCommitArgs', () => {
		expect(() => buildBlobCommitArgs({ message: 'test', paths: [] })).toThrow();
		const args = buildBlobCommitArgs({
			base: 'origin/develop',
			branch: 'develop',
			message: 'feat(aither): test commit',
			paths: ['native/crates/aither/src/lib.rs'],
		});
		expect(args[0]).toBe('blob-commit');
		expect(args).toContain('--push');
		expect(args.at(-1)).toBe('native/crates/aither/src/lib.rs');
	});

	test('builds typed CodeGraph retrieval payload', () => {
		const q = buildCodeGraphQuery('RouterClient', 'native/crates/aither/src/router.rs');
		expect(q.query).toBe('RouterClient');
		expect(q.modalities).toContain('codegraph');
	});
});
