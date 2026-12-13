'use strict';

const cp = require('child_process');
const vscode = require('vscode');
const {
	parseAwgitLeaseOutput,
	buildBlobCommitArgs,
	buildCodeGraphQuery,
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

exports.activate = context => {
	const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 95);
	statusBar.text = '$(shield) awgit: ready';
	statusBar.tooltip = 'Aither Code — awgit concurrent-worktree lease guard';
	statusBar.command = 'aither.awgit.leaseStatus';
	statusBar.show();
	context.subscriptions.push(statusBar);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.awgit.leaseStatus', async () => {
			const cwd = activeWorkspaceRoot();
			try {
				const out = await runCli('awgit', ['lease', 'list'], cwd);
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
				const args = buildBlobCommitArgs({ message, paths: [relPath] });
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
			const baseUrl = (process.env.AITHER_RETRIEVAL_URL || 'http://127.0.0.1:8182').replace(/\/$/, '');
			const payload = buildCodeGraphQuery(symbol, editor ? vscode.workspace.asRelativePath(editor.document.uri) : undefined);
			try {
				const res = await fetch(`${baseUrl}/api/v1/retrieval/query`, {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(payload),
				});
				if (!res.ok) throw new Error(`HTTP ${res.status}`);
				const data = await res.json();
				const hits = Array.isArray(data.results) ? data.results.length : 0;
				vscode.window.showInformationMessage(`CodeGraph: ${hits} match(es) for "${symbol}"`);
			} catch (err) {
				vscode.window.showWarningMessage(`CodeGraph query failed: ${err.message}`);
			}
		}),
	);

	context.subscriptions.push(
		vscode.commands.registerCommand('aither.packs.uprizeHealth', async () => {
			const url = (process.env.UPRIZE_URL || 'https://occupysaas.aitherium.com').replace(/\/$/, '');
			try {
				const res = await fetch(`${url}/api/uprize/integrations`);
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
