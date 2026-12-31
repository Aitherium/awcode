'use strict';

const cp = require('child_process');
const path = require('path');
const vscode = require('vscode');
const {
	isHttpUrl,
	isMcpGatewayUrl,
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
	buildAwgraphQueryArgs,
	buildAwgraphCallersArgs,
	parseAwgraphOutput,
	formatLeaseBadge,
} = require('./lib');

function runCli(bin, args, cwd) {
	return new Promise((resolve, reject) => {
		cp.execFile(bin, args, { cwd, timeout: 15000 }, (err, stdout, stderr) => {
			if (err) {
				reject(new Error((stderr || err.message || String(err)).trim()));
				return;
			}
			resolve(String(stdout || ''));
		});
	});
}

function activeWorkspaceRoot() {
	const folders = vscode.workspace.workspaceFolders;
	return folders && folders.length > 0 ? folders[0].uri.fsPath : process.cwd();
}

async function detectGitRef(cwd) {
	let branch;
	try {
		const out = (await runCli('git', ['rev-parse', '--abbrev-ref', 'HEAD'], cwd)).trim();
		if (out && out !== 'HEAD') {
			branch = out;
		}
	} catch {
		branch = undefined;
	}
	let base = 'HEAD';
	if (branch) {
		try {
			const upstream = (await runCli('git', ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}'], cwd)).trim();
			if (upstream) {
				base = upstream;
			}
		} catch {
			base = 'HEAD';
		}
	}
	return { base, branch };
}

async function openCodeGraphHits(hits, label, cwd) {
	if (!hits || hits.length === 0) {
		vscode.window.showInformationMessage(`CodeGraph: 0 matches for "${label}".`);
		return;
	}
	const items = hits.map(hit => ({
		label: `${hit.name}`,
		description: hit.path ? `${hit.path}${hit.line ? `:${hit.line}` : ''}` : hit.kind,
		detail: hit.kind,
		hit,
	}));
	const picked = await vscode.window.showQuickPick(items, {
		placeHolder: `CodeGraph: ${hits.length} match(es) for "${label}"`,
	});
	if (!picked || !picked.hit.path) return;
	const targetPath = path.isAbsolute(picked.hit.path) ? picked.hit.path : path.join(cwd, picked.hit.path);
	const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(targetPath));
	const editor = await vscode.window.showTextDocument(doc);
	if (picked.hit.line && picked.hit.line > 0) {
		const pos = new vscode.Position(picked.hit.line - 1, 0);
		editor.selection = new vscode.Selection(pos, pos);
		editor.revealRange(new vscode.Range(pos, pos));
	}
}

exports.activate = context => {
	const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 95);
	statusBar.text = '$(shield) awgit: ready';
	statusBar.tooltip = 'awcode — awgit concurrent-worktree lease guard';
	statusBar.command = 'aither.awgit.leaseStatus';
	statusBar.show();
	context.subscriptions.push(statusBar);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.awgit.leaseStatus', async () => {
			const cwd = activeWorkspaceRoot();
			try {
				let out;
				try {
					out = await runCli('awgit', ['lease', 'list', '--json'], cwd);
				} catch {
					out = await runCli('awgit', ['lease', 'list'], cwd);
				}
				const leases = parseAwgitLeaseOutput(out);
				const activeFile = vscode.window.activeTextEditor
					? vscode.workspace.asRelativePath(vscode.window.activeTextEditor.document.uri)
					: '';
				statusBar.text = `$(shield) ${formatLeaseBadge(leases, activeFile)}`;
				vscode.window.showInformationMessage(
					leases.length === 0
						? 'awgit: no active file leases in this workspace.'
						: `awgit: ${leases.length} active lease(s) — ${leases.slice(0, 4).map(l => `${l.path} (${l.holder})`).join(', ')}`,
				);
			} catch (err) {
				statusBar.text = '$(warning) awgit: unavailable';
				vscode.window.showWarningMessage(`awgit lease check failed: ${err.message}`);
			}
		}),
	);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.awgit.safeCommit', async () => {
			const editor = vscode.window.activeTextEditor;
			if (!editor) {
				vscode.window.showWarningMessage('Open a file before running awgit blob-commit.');
				return;
			}
			const relPath = vscode.workspace.asRelativePath(editor.document.uri);
			const message = await vscode.window.showInputBox({
				prompt: `awgit blob-commit message for ${relPath}`,
				placeHolder: 'feat(scope): describe change',
			});
			if (!message) return;
			const cwd = activeWorkspaceRoot();
			try {
				const { base, branch } = await detectGitRef(cwd);
				const args = buildBlobCommitArgs({ base, branch, message, paths: [relPath], push: false });
				const out = await runCli('awgit', args, cwd);
				vscode.window.showInformationMessage(`awgit blob-commit succeeded: ${out.trim().slice(0, 140)}`);
			} catch (err) {
				vscode.window.showErrorMessage(`awgit blob-commit failed: ${err.message}`);
			}
		}),
	);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.codegraph.lookupSymbol', async () => {
			const editor = vscode.window.activeTextEditor;
			const wordRange = editor ? editor.document.getWordRangeAtPosition(editor.selection.active) : undefined;
			const defaultSym = editor && wordRange ? editor.document.getText(wordRange) : '';
			const symbol = await vscode.window.showInputBox({
				prompt: 'CodeGraph symbol lookup',
				value: defaultSym,
			});
			if (!symbol) return;
			const cwd = activeWorkspaceRoot();
			const relFile = editor ? vscode.workspace.asRelativePath(editor.document.uri) : undefined;

			// Prefer explicit non-MCP HTTP retrieval service when configured, else fall back to offline `awgraph`.
			const rawRetrieval = (process.env.AITHER_RETRIEVAL_URL || '').trim().replace(/\/$/, '');
			const extraMcp = [process.env.AITHER_MCP_URL, process.env.AITHER_MCP_GATEWAY_URL].filter(Boolean);
			if (rawRetrieval && isHttpUrl(rawRetrieval) && !isMcpGatewayUrl(rawRetrieval, extraMcp)) {
				const payload = buildCodeGraphQuery(symbol, relFile);
				try {
					const res = await fetch(`${rawRetrieval}/api/v1/retrieval/query`, {
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: JSON.stringify(payload),
						signal: AbortSignal.timeout(10000),
					});
					if (res.ok) {
						const hits = parseAwgraphOutput(await res.text());
						await openCodeGraphHits(hits, symbol, cwd);
						return;
					}
				} catch {
					// fall through to offline awgraph CLI
				}
			}

			try {
				const args = buildAwgraphQueryArgs(symbol, cwd, { limit: 12, hints: relFile });
				const out = await runCli('awgraph', args, cwd);
				const hits = parseAwgraphOutput(out);
				await openCodeGraphHits(hits, symbol, cwd);
			} catch (err) {
				vscode.window.showWarningMessage(`CodeGraph query failed: ${err.message}`);
			}
		}),
	);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.codegraph.callers', async () => {
			const editor = vscode.window.activeTextEditor;
			const wordRange = editor ? editor.document.getWordRangeAtPosition(editor.selection.active) : undefined;
			const defaultSym = editor && wordRange ? editor.document.getText(wordRange) : '';
			const symbol = await vscode.window.showInputBox({
				prompt: 'CodeGraph callers lookup (awgraph callers)',
				value: defaultSym,
			});
			if (!symbol) return;
			const cwd = activeWorkspaceRoot();
			try {
				const args = buildAwgraphCallersArgs(symbol, cwd);
				const out = await runCli('awgraph', args, cwd);
				const hits = parseAwgraphOutput(out);
				await openCodeGraphHits(hits, `callers(${symbol})`, cwd);
			} catch (err) {
				vscode.window.showWarningMessage(`CodeGraph callers lookup failed: ${err.message}`);
			}
		}),
	);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.packs.uprizeHealth', async () => {
			const url = (process.env.UPRIZE_URL || 'https://app.aitherium.com').trim().replace(/\/$/, '');
			if (!isHttpUrl(url)) {
				vscode.window.showWarningMessage('UprizeOS health probe refused non-HTTP(S) UPRIZE_URL.');
				return;
			}
			try {
				const res = await fetch(`${url}/api/uprize/integrations`, {
					signal: AbortSignal.timeout(10000),
				});
				if (!res.ok) throw new Error(`HTTP ${res.status}`);
				const data = await res.json();
				vscode.window.showInformationMessage(
					`UprizeOS (${url}): ZeroAuthy=${data?.zeroauthy?.healthy ? 'UP' : 'DOWN'} · SalesCompel=${data?.salescompel?.healthy ? 'UP' : 'DOWN'}`,
				);
			} catch (err) {
				vscode.window.showWarningMessage(`UprizeOS health probe failed: ${err.message}`);
			}
		}),
	);
};
