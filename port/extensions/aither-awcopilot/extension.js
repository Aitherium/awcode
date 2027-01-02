'use strict';

const cp = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
	BRIDGE_CHANNEL,
	DEFAULT_CONTEXT_BUS_URL,
	DEFAULT_ROUTER_URL,
	DEFAULT_AWZEAL_URL,
	resolveOsTier,
	resolveAwshShell,
	resolveOpencopilotBin,
	localShieldInspect,
	normalizeShieldResult,
	buildIdeBridgeArgs,
	parseGuardOutput,
	localStaticGuard,
	buildFimPayload,
	cleanFimCompletion,
	normalizeRepoPath,
	isHttpUrl,
	isLoopbackUrl,
	isAllowedTierEndpoint,
	buildLoopbackAuthHeaders,
	validateDecisionChoice,
	isMcpGatewayUrl,
	isSafeExternalHttpsUrl,
	resolveSafeWorkspacePath,
	parseAwcodeUri,
	buildContextBusPayload,
	parseAwgitLeaseOutput,
	findLeaseConflicts,
	buildSafeBlobCommitArgs,
	loadHarnessBearerToken,
	loadSafeAuthSession,
	readLocalDecisionCards,
	createBridgeDispatcher,
	createWebviewNonce,
	buildWebviewHtml,
} = require('./lib');

const PREVIEW_SCHEME = 'awcopilot-preview';
const MAX_TERMINAL_LOG_LINES = 80;

function getConfig() {
	return vscode.workspace.getConfiguration('aither.awcopilot');
}

function activeWorkspaceRoot() {
	const folders = vscode.workspace.workspaceFolders;
	return folders && folders.length > 0 ? folders[0].uri.fsPath : process.cwd();
}

function execFileWithStdin(bin, args, { cwd, stdinText = '', timeoutMs = 8000, signal = null } = {}) {
	return new Promise((resolve, reject) => {
		const child = cp.spawn(bin, args, { cwd, stdio: ['pipe', 'pipe', 'pipe'] });
		let stdout = '';
		let stderr = '';
		let settled = false;
		const finish = (err, res) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			if (signal && onAbort) signal.removeEventListener('abort', onAbort);
			if (err) reject(err);
			else resolve(res);
		};
		const timer = setTimeout(() => {
			try { child.kill('SIGTERM'); } catch { /* ignore */ }
			finish(new Error(`${bin} timed out after ${timeoutMs}ms`));
		}, timeoutMs);
		const onAbort = () => {
			try { child.kill('SIGTERM'); } catch { /* ignore */ }
			finish(new Error('aborted'));
		};
		if (signal) {
			if (signal.aborted) {
				onAbort();
				return;
			}
			signal.addEventListener('abort', onAbort, { once: true });
		}
		child.stdout.on('data', chunk => { stdout += String(chunk); });
		child.stderr.on('data', chunk => { stderr += String(chunk); });
		child.on('error', err => finish(err));
		child.on('close', code => finish(null, { code: code ?? 0, stdout, stderr }));
		try {
			if (stdinText) child.stdin.write(stdinText);
			child.stdin.end();
		} catch {
			// ignore broken pipe
		}
	});
}

async function detectGitInfo(cwd) {
	let branch = '';
	let diff = '';
	try {
		const br = await execFileWithStdin('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd, timeoutMs: 3000 });
		if (br.code === 0) branch = br.stdout.trim();
	} catch {
		branch = '';
	}
	try {
		const df = await execFileWithStdin('git', ['diff', '--no-color', '--unified=2'], { cwd, timeoutMs: 4000 });
		if (df.code === 0) diff = df.stdout.slice(0, 12000);
	} catch {
		diff = '';
	}
	return { branch, diff };
}

async function queryCodeGraph(symbol, cwd, mode = 'callers') {
	const clean = String(symbol || '').trim();
	if (!clean) return [];
	const args = mode === 'query'
		? ['query', '-k', '10', '--path', cwd, '--json', '--', clean]
		: ['callers', '--path', cwd, '--json', '--', clean];
	try {
		const res = await execFileWithStdin('awgraph', args, { cwd, timeoutMs: 4000 });
		if (res.code !== 0 || !res.stdout.trim()) return [];
		const parsed = JSON.parse(res.stdout.trim());
		const rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.results) ? parsed.results : []);
		return rows.slice(0, 12).map(r => ({
			name: String(r.name || r.symbol || ''),
			kind: String(r.type || r.kind || 'symbol'),
			path: normalizeRepoPath(r.path || r.file || ''),
			line: Number(r.line || r.start_line) || 1,
		})).filter(r => r.name);
	} catch {
		return [];
	}
}

async function runOpencopilotShield(text, { kind = 'prompt', tool = '', args = null, osTier = 'aitheros' } = {}) {
	const cfg = getConfig();
	const bin = resolveOpencopilotBin({ configuredBin: cfg.get('opencopilotBin', '') });
	const cliArgs = buildIdeBridgeArgs('shield', { tool });
	const stdinPayload = JSON.stringify({
		text: String(text || ''),
		kind,
		tool: tool || undefined,
		args: args || undefined,
		arguments: args || undefined,
		osTier,
		redact: true,
	});
	try {
		const res = await execFileWithStdin(bin, cliArgs, {
			cwd: activeWorkspaceRoot(),
			stdinText: stdinPayload,
			timeoutMs: 4500,
		});
		const out = res.stdout.trim();
		if (out && out.startsWith('{')) {
			const parsed = JSON.parse(out);
			if (res.code === 1 && parsed.allowed === undefined && parsed.blocked === undefined) {
				parsed.allowed = false;
				parsed.blocked = true;
			}
			return normalizeShieldResult(parsed, text);
		}
	} catch {
		// fall back to deterministic fail-closed local JS shield
	}
	return localShieldInspect(text, { kind, tool, args });
}

async function runOpencopilotGuard({ filePath = '', content = null, diff = null, cwd = activeWorkspaceRoot() } = {}) {
	const cfg = getConfig();
	const bin = resolveOpencopilotBin({ configuredBin: cfg.get('opencopilotBin', '') });
	const relFile = filePath ? normalizeRepoPath(path.relative(cwd, filePath)) : '';
	try {
		const cliArgs = buildIdeBridgeArgs('guard', {
			format: 'sarif',
			file: filePath || undefined,
			diff: diff || undefined,
		});
		const res = await execFileWithStdin(bin, cliArgs, {
			cwd,
			timeoutMs: 10000,
		});
		if (res.stdout.trim().startsWith('{') || res.stdout.trim().startsWith('[')) {
			return {
				ok: true,
				source: 'opencopilot-ide-bridge',
				findings: parseGuardOutput(res.stdout, relFile),
			};
		}
	} catch {
		// fall back to local static guard
	}
	let scanText = content;
	if (scanText === null && filePath && fs.existsSync(filePath)) {
		try { scanText = fs.readFileSync(filePath, 'utf8'); } catch { scanText = ''; }
	}
	return {
		ok: true,
		source: 'local-guard-fallback',
		findings: localStaticGuard(scanText || '', relFile || filePath),
	};
}

async function runInlineFim(payload, { signal, tierPolicy = null } = {}) {
	const cfg = getConfig();
	const policy = tierPolicy || resolveOsTier().policy;
	const bin = resolveOpencopilotBin({ configuredBin: cfg.get('opencopilotBin', '') });
	const cliArgs = buildIdeBridgeArgs('fim', { preset: payload.preset, maxTokens: payload.maxTokens });
	try {
		const res = await execFileWithStdin(bin, cliArgs, {
			cwd: activeWorkspaceRoot(),
			stdinText: JSON.stringify(payload),
			timeoutMs: 3200,
			signal,
		});
		if (res.code === 0 && res.stdout.trim().startsWith('{')) {
			const parsed = JSON.parse(res.stdout.trim());
			const comp = cleanFimCompletion(parsed.completion || parsed.text || '');
			if (comp) return comp;
		}
	} catch {
		if (signal && signal.aborted) return '';
	}

	// Direct HTTP fallback: AitherRouter (:8150) -> awzeal-d (:10000), strictly loopback-only on HearthOS
	const candidates = [
		String(cfg.get('routerUrl', DEFAULT_ROUTER_URL) || DEFAULT_ROUTER_URL).trim().replace(/\/$/, ''),
		String(cfg.get('awzealUrl', DEFAULT_AWZEAL_URL) || DEFAULT_AWZEAL_URL).trim().replace(/\/$/, ''),
	].filter(u => isAllowedTierEndpoint(u, policy, { rejectMcpGateway: true }));

	for (const base of candidates) {
		if (signal && signal.aborted) return '';
		try {
			const resp = await fetch(`${base}/v1/completions`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					model: payload.preset === 'hybrid-deepseek' ? 'aitherzeal-35b' : 'aither-sovereign-fim',
					prompt: payload.prefix,
					suffix: payload.suffix,
					max_tokens: payload.maxTokens,
					temperature: 0.1,
					stop: ['\n\n\n'],
				}),
				signal: signal || AbortSignal.timeout(2500),
			});
			if (!resp.ok) continue;
			const data = await resp.json();
			const raw = data?.choices?.[0]?.text || data?.completion || '';
			const cleaned = cleanFimCompletion(raw);
			if (cleaned) return cleaned;
		} catch {
			// try next fallback engine
		}
	}
	return '';
}

async function runChatTurn(prompt, contextObj, tierInfo) {
	const cfg = getConfig();
	const routerBase = String(cfg.get('routerUrl', DEFAULT_ROUTER_URL) || DEFAULT_ROUTER_URL).trim().replace(/\/$/, '');
	const awzealBase = String(cfg.get('awzealUrl', DEFAULT_AWZEAL_URL) || DEFAULT_AWZEAL_URL).trim().replace(/\/$/, '');
	const bases = [routerBase, awzealBase].filter(u => isAllowedTierEndpoint(u, tierInfo.policy, { rejectMcpGateway: true }));
	const sysCtx = `awcode workspace=${contextObj.repo || 'workspace'} branch=${contextObj.branch || 'HEAD'} file=${contextObj.activeFile || 'none'} tier=${tierInfo.policy.label}`;

	for (const base of bases) {
		try {
			const res = await fetch(`${base}/v1/chat/completions`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					model: tierInfo.policy.localOnly ? 'aither-sovereign' : 'aitherzeal-35b',
					messages: [
						{ role: 'system', content: `You are Aither awcopilot inside awcode (${sysCtx}). Keep responses concise and actionable.` },
						{ role: 'user', content: prompt },
					],
					max_tokens: 512,
					temperature: 0.2,
				}),
				signal: AbortSignal.timeout(12000),
			});
			if (!res.ok) continue;
			const data = await res.json();
			const reply = data?.choices?.[0]?.message?.content;
			if (reply) return { reply: String(reply), model: String(data?.model || base) };
		} catch {
			// try next local engine
		}
	}
	return {
		reply: `Shield verified (${tierInfo.policy.label}). No local router (:8150) or awzeal-d (:10000) responded — start awzeal or AitherRouter for live completions.`,
		model: 'offline-local',
	};
}

function toVscodeSeverity(sev) {
	if (sev === 'error') return vscode.DiagnosticSeverity.Error;
	if (sev === 'warning') return vscode.DiagnosticSeverity.Warning;
	return vscode.DiagnosticSeverity.Information;
}

exports.activate = context => {
	const cfg = getConfig();
	let tierInfo = resolveOsTier();
	const previewDocs = new Map();
	const previewEmitter = new vscode.EventEmitter();
	const findingsByUri = new Map();
	const terminalLines = [];
	const diagnostics = vscode.languages.createDiagnosticCollection('opencopilot-guard');

	context.subscriptions.push(diagnostics, previewEmitter);

	// 1. Virtual diff preview document provider (`awcopilot-preview:`)
	context.subscriptions.push(
		vscode.workspace.registerTextDocumentContentProvider(PREVIEW_SCHEME, {
			onDidChange: previewEmitter.event,
			provideTextDocumentContent(uri) {
				return previewDocs.get(uri.toString()) || '';
			},
		}),
	);

	// Status bar pill showing active 4-tier OS scope + shield readiness
	const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 98);
	const updateStatusBar = () => {
		tierInfo = resolveOsTier();
		statusBar.text = `$(sparkle) awcopilot · ${tierInfo.policy.glyph} ${tierInfo.policy.label}`;
		statusBar.tooltip = `awcopilot (${tierInfo.policy.label}${tierInfo.platformAdmin ? ' · admin' : ''}) — Click to open sidebar`;
		statusBar.command = 'aither.awcopilot.openSidebar';
		statusBar.show();
	};
	updateStatusBar();
	context.subscriptions.push(statusBar);

	// Helper: collect rich workspace snapshot for sidebar + :8362 context bus
	async function collectWorkspaceContext() {
		const cwd = activeWorkspaceRoot();
		const editor = vscode.window.activeTextEditor;
		const activeFile = editor ? normalizeRepoPath(vscode.workspace.asRelativePath(editor.document.uri)) : '';
		const language = editor ? editor.document.languageId : '';
		const cursor = editor
			? { line: editor.selection.active.line + 1, column: editor.selection.active.character + 1 }
			: { line: 1, column: 1 };
		const selection = editor && !editor.selection.isEmpty
			? editor.document.getText(editor.selection).slice(0, 6000)
			: '';
		const content = editor ? editor.document.getText().slice(0, 24000) : '';

		const diagList = [];
		for (const [uri, items] of vscode.languages.getDiagnostics()) {
			const rel = normalizeRepoPath(vscode.workspace.asRelativePath(uri));
			for (const d of items) {
				diagList.push({
					file: rel,
					line: d.range.start.line + 1,
					column: d.range.start.character + 1,
					severity: d.severity === vscode.DiagnosticSeverity.Error ? 'error' : (d.severity === vscode.DiagnosticSeverity.Warning ? 'warning' : 'info'),
					message: d.message,
					source: d.source || '',
				});
				if (diagList.length >= 40) break;
			}
			if (diagList.length >= 40) break;
		}

		const git = await detectGitInfo(cwd);
		let sym = '';
		if (editor) {
			const wr = editor.document.getWordRangeAtPosition(editor.selection.active);
			if (wr) sym = editor.document.getText(wr);
		}
		const callers = sym ? await queryCodeGraph(sym, cwd, 'callers') : [];
		tierInfo = resolveOsTier();

		const repoName = path.basename(cwd);
		return {
			workspaceRoot: cwd,
			workspaceName: repoName,
			repo: repoName,
			branch: git.branch,
			activeFile,
			filePath: activeFile,
			language,
			content,
			selection,
			cursor,
			diagnostics: diagList,
			gitDiff: git.diff,
			codegraph: { symbol: sym, callers, callees: [] },
			terminalOutput: terminalLines.slice(-30).join('\n'),
			osTier: tierInfo.tier,
			tierPolicy: tierInfo.policy,
		};
	}

	async function openFileAt(rawFile, line = 1, column = 1) {
		const cwd = activeWorkspaceRoot();
		const { absPath: target } = resolveSafeWorkspacePath(cwd, rawFile);
		const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(target));
		const editor = await vscode.window.showTextDocument(doc, { preview: false });
		const pos = new vscode.Position(Math.max(0, Number(line) - 1), Math.max(0, Number(column) - 1));
		editor.selection = new vscode.Selection(pos, pos);
		editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
		return { ok: true, file: target, line, column };
	}

	async function previewDiffForFile(rawFile, newContent, title) {
		const cwd = activeWorkspaceRoot();
		const { absPath, relPath } = resolveSafeWorkspacePath(cwd, rawFile);
		const leftUri = vscode.Uri.file(absPath);
		const rightUri = vscode.Uri.parse(`${PREVIEW_SCHEME}:${encodeURIComponent(relPath)}?t=${Date.now()}`);
		previewDocs.set(rightUri.toString(), String(newContent ?? ''));
		previewEmitter.fire(rightUri);
		await vscode.commands.executeCommand(
			'vscode.diff',
			leftUri,
			rightUri,
			title || `awcopilot diff: ${relPath}`,
		);
		return { ok: true, file: relPath, previewUri: rightUri.toString() };
	}

	async function applyWorkspaceEdits(entries) {
		const cwd = activeWorkspaceRoot();
		const edit = new vscode.WorkspaceEdit();
		const touched = [];
		for (const item of entries) {
			const fileRef = item.file || item.path;
			const nextContent = item.newContent !== undefined ? item.newContent : item.content;
			const { absPath, relPath } = resolveSafeWorkspacePath(cwd, fileRef);
			const uri = vscode.Uri.file(absPath);
			if (typeof nextContent === 'string') {
				let doc = null;
				try { doc = await vscode.workspace.openTextDocument(uri); } catch { doc = null; }
				if (doc) {
					const fullRange = new vscode.Range(
						new vscode.Position(0, 0),
						doc.lineAt(Math.max(0, doc.lineCount - 1)).range.end,
					);
					edit.replace(uri, fullRange, nextContent);
				} else {
					edit.createFile(uri, { ignoreIfExists: true });
					edit.insert(uri, new vscode.Position(0, 0), nextContent);
				}
				touched.push(relPath);
			} else if (Array.isArray(item.edits)) {
				for (const e of item.edits) {
					const start = new vscode.Position(Math.max(0, (e.startLine || 1) - 1), Math.max(0, (e.startColumn || 1) - 1));
					const end = new vscode.Position(Math.max(0, (e.endLine || e.startLine || 1) - 1), Math.max(0, (e.endColumn || e.startColumn || 1) - 1));
					edit.replace(uri, new vscode.Range(start, end), String(e.newText ?? ''));
				}
				touched.push(relPath);
			}
		}
		const applied = await vscode.workspace.applyEdit(edit);
		return { ok: applied, applied, filesChanged: [...new Set(touched)] };
	}

	async function applyGuardDiagnostics(filePath, findings) {
		const cwd = activeWorkspaceRoot();
		const byUri = new Map();
		for (const f of findings) {
			let target = filePath;
			if (f.file) {
				try {
					target = resolveSafeWorkspacePath(cwd, f.file).absPath;
				} catch {
					continue;
				}
			}
			if (!target) continue;
			const uri = vscode.Uri.file(target);
			const key = uri.toString();
			if (!byUri.has(key)) byUri.set(key, { uri, diags: [], findings: [] });
			const range = new vscode.Range(
				new vscode.Position(Math.max(0, f.line - 1), Math.max(0, (f.column || 1) - 1)),
				new vscode.Position(Math.max(0, (f.endLine || f.line) - 1), Math.max(0, (f.endColumn || (f.column || 1) + 1) - 1)),
			);
			const diag = new vscode.Diagnostic(range, `[${f.ruleId}] ${f.message}`, toVscodeSeverity(f.severity));
			diag.source = 'opencopilot-guard';
			diag.code = f.ruleId;
			byUri.get(key).diags.push(diag);
			byUri.get(key).findings.push({ ...f, range });
		}
		if (filePath && !byUri.has(vscode.Uri.file(filePath).toString())) {
			const uri = vscode.Uri.file(filePath);
			diagnostics.delete(uri);
			findingsByUri.delete(uri.toString());
		}
		for (const [key, entry] of byUri.entries()) {
			diagnostics.set(entry.uri, entry.diags);
			findingsByUri.set(key, entry.findings);
		}
	}

	async function fetchDecisions() {
		const base = String(getConfig().get('contextBusUrl', DEFAULT_CONTEXT_BUS_URL) || DEFAULT_CONTEXT_BUS_URL).trim().replace(/\/$/, '');
		const token = loadHarnessBearerToken();
		if (isAllowedTierEndpoint(base, tierInfo.policy, { rejectMcpGateway: false })) {
			try {
				const headers = buildLoopbackAuthHeaders(base, token);
				const res = await fetch(`${base}/decisions?status=open`, {
					headers,
					signal: AbortSignal.timeout(2000),
				});
				if (res.ok) {
					const data = await res.json();
					const cards = Array.isArray(data) ? data : (Array.isArray(data?.decisions) ? data.decisions : (Array.isArray(data?.cards) ? data.cards : []));
					return { ok: true, source: 'harness', cards };
				}
			} catch {
				// fall back to local ~/.aither/decisions/*.json
			}
		}
		return { ok: true, source: 'local-store', cards: readLocalDecisionCards() };
	}

	async function answerDecision(id, decision, note = '') {
		const cleanId = String(id || '').trim();
		if (!cleanId || /[/\\.]/.test(cleanId)) throw new Error('invalid decision card id');
		const cleanDecision = validateDecisionChoice(decision);
		const base = String(getConfig().get('contextBusUrl', DEFAULT_CONTEXT_BUS_URL) || DEFAULT_CONTEXT_BUS_URL).trim().replace(/\/$/, '');
		if (!isAllowedTierEndpoint(base, tierInfo.policy, { rejectMcpGateway: false })) {
			throw new Error('Blocked decision endpoint by URL or local-only tier policy');
		}
		const token = loadHarnessBearerToken();
		const headers = buildLoopbackAuthHeaders(base, token, { 'Content-Type': 'application/json' });
		const res = await fetch(`${base}/decisions/${encodeURIComponent(cleanId)}/answer`, {
			method: 'POST',
			headers,
			body: JSON.stringify({ decision: cleanDecision, note: String(note || '') }),
			signal: AbortSignal.timeout(4000),
		});
		if (!res.ok) throw new Error(`decisions HTTP ${res.status}`);
		return await res.json();
	}

	// 2. Shared `awcopilot` Sidebar (`WebviewViewProvider`)
	let activeWebviewView = null;

	function postToWebview(event, payload) {
		if (!activeWebviewView) return;
		activeWebviewView.webview.postMessage({
			channel: BRIDGE_CHANNEL,
			type: 'event',
			event,
			payload,
		});
	}

	const bridgeDispatch = createBridgeDispatcher({
		onReady: async () => {
			postToWebview('tier.changed', { osTier: tierInfo.tier, tierPolicy: tierInfo.policy });
			const ctx = await collectWorkspaceContext();
			postToWebview('context.changed', ctx);
			const dec = await fetchDecisions();
			postToWebview('decisions.updated', dec);
		},
		'host.init': async () => {
			const ctx = await collectWorkspaceContext();
			return {
				protocol: 'awcode-copilot/1.0',
				channel: BRIDGE_CHANNEL,
				host: 'awcode',
				version: '0.2.0',
				osTier: tierInfo.tier,
				tierPolicy: tierInfo.policy,
				workspaceRoot: ctx.workspaceRoot,
				workspaceName: ctx.workspaceName,
				repo: ctx.repo,
				branch: ctx.branch,
				activeFile: ctx.activeFile,
				filePath: ctx.filePath,
			};
		},
		'workspace.getContext': async () => collectWorkspaceContext(),
		'workspace.openFile': async p => openFileAt(p.file || p.path, p.line || 1, p.column || p.col || 1),
		'workspace.previewDiff': async p => previewDiffForFile(p.file || p.path, p.newContent !== undefined ? p.newContent : p.content, p.title),
		'workspace.applyEdit': async p => {
			const fileRef = p.file || p.path;
			const nextContent = p.newContent !== undefined ? p.newContent : p.content;
			if (p.previewFirst && fileRef && typeof nextContent === 'string') {
				await previewDiffForFile(fileRef, nextContent, p.title);
			}
			const list = Array.isArray(p.files) ? p.files : [{ file: fileRef, newContent: nextContent, edits: p.edits }];
			return applyWorkspaceEdits(list);
		},
		'workspace.applyMultiFilePatch': async p => {
			const list = Array.isArray(p.files) ? p.files : [];
			if (!list.length) throw new Error('files array required');
			const firstFile = list[0]?.file || list[0]?.path;
			const firstContent = list[0]?.newContent !== undefined ? list[0].newContent : list[0]?.content;
			if (p.previewFirst && firstFile && typeof firstContent === 'string') {
				await previewDiffForFile(firstFile, firstContent, p.title);
			}
			return applyWorkspaceEdits(list);
		},
		'awgit.safeCommit': async p => {
			const cwd = activeWorkspaceRoot();
			const rawPaths = Array.isArray(p.paths) ? p.paths : [];
			const targetPaths = rawPaths.map(item => resolveSafeWorkspacePath(cwd, item).relPath);
			let leases = [];
			try {
				const lOut = await execFileWithStdin('awgit', ['lease', 'list', '--json'], { cwd, timeoutMs: 4000 });
				leases = parseAwgitLeaseOutput(lOut.stdout);
			} catch {
				leases = [];
			}
			const conflicts = findLeaseConflicts(leases, targetPaths, process.env.AITHER_ACTOR || '');
			if (conflicts.length > 0 && !p.force) {
				return {
					ok: false,
					error: `Active awgit lease conflict: ${conflicts.map(c => `${c.path} (${c.holder})`).join(', ')}`,
					conflicts,
				};
			}
			const git = await detectGitInfo(cwd);
			const args = buildSafeBlobCommitArgs({
				base: p.base || 'HEAD',
				branch: p.branch || (git.branch && git.branch !== 'HEAD' ? git.branch : undefined),
				message: p.message,
				paths: targetPaths,
				push: Boolean(p.push),
			});
			const res = await execFileWithStdin('awgit', args, { cwd, timeoutMs: 15000 });
			if (res.code !== 0) {
				return { ok: false, error: (res.stderr || res.stdout || 'awgit blob-commit failed').trim() };
			}
			return { ok: true, output: res.stdout.trim() };
		},
		'codegraph.query': async p => ({
			hits: await queryCodeGraph(p.symbol || p.query, activeWorkspaceRoot(), p.mode || 'callers'),
		}),
		'terminal.run': async p => {
			const cmdText = p.command && String(p.command).trim() ? String(p.command) : '';
			if (cmdText) {
				const verdict = await runOpencopilotShield(cmdText, { kind: 'tool_call', tool: 'terminal.run', osTier: tierInfo.tier });
				if (verdict.blocked) {
					throw new Error(verdict.reason || 'Blocked by opencopilot shield');
				}
			}
			const prof = resolveAwshShell({ configuredBin: getConfig().get('awshBin', '') });
			const term = vscode.window.createTerminal({
				name: p.name || prof.name,
				shellPath: prof.shellPath,
				shellArgs: prof.shellArgs,
				env: prof.env,
			});
			term.show(false);
			if (cmdText) {
				term.sendText(cmdText, true);
			}
			return { ok: true, terminal: prof.name };
		},
		'opencopilot.shield': async p => runOpencopilotShield(p.text || '', {
			kind: p.kind || 'prompt',
			tool: p.tool || '',
			args: p.args || p.arguments || null,
			osTier: tierInfo.tier,
		}),
		'opencopilot.guard': async p => {
			const cwd = activeWorkspaceRoot();
			const editor = vscode.window.activeTextEditor;
			const fileArg = p.file || p.path;
			const filePath = fileArg
				? resolveSafeWorkspacePath(cwd, fileArg).absPath
				: (editor ? editor.document.uri.fsPath : '');
			const res = await runOpencopilotGuard({ filePath, content: p.content ?? null, diff: p.diff ?? null, cwd });
			await applyGuardDiagnostics(filePath, res.findings);
			postToWebview('guard.findings', { file: filePath, findings: res.findings });
			return res;
		},
		'decisions.list': async () => fetchDecisions(),
		'decisions.answer': async p => {
			const r = await answerDecision(p.id, p.decision !== undefined ? p.decision : p.choice, p.note);
			const updated = await fetchDecisions();
			postToWebview('decisions.updated', updated);
			return r;
		},
		'agui.action': async p => {
			const promptText = String(p?.payload?.prompt || p?.prompt || '').trim();
			if (!promptText) return { ok: true, reply: 'Action acknowledged.' };
			const verdict = await runOpencopilotShield(promptText, { kind: 'prompt', osTier: tierInfo.tier });
			if (verdict.blocked) {
				return { ok: false, blocked: true, reply: verdict.reason };
			}
			const ctx = await collectWorkspaceContext();
			const turn = await runChatTurn(verdict.redactedText || promptText, ctx, tierInfo);
			return { ok: true, ...turn };
		},
		'storage.get': async p => {
			const key = String(p.key || '');
			if (key) return { value: context.globalState.get(`awcopilot.${key}`) };
			const keys = Array.isArray(p.keys) ? p.keys : [];
			const out = {};
			for (const k of keys) out[k] = context.globalState.get(`awcopilot.${k}`);
			return out;
		},
		'storage.set': async p => {
			if (p.items && typeof p.items === 'object') {
				for (const [k, v] of Object.entries(p.items)) {
					await context.globalState.update(`awcopilot.${k}`, v);
					postToWebview('storage.changed', { key: k, value: v, items: { [k]: v } });
				}
			} else if (p.key) {
				await context.globalState.update(`awcopilot.${p.key}`, p.value);
				postToWebview('storage.changed', { key: p.key, value: p.value, items: { [p.key]: p.value } });
			}
			return { ok: true };
		},
		'storage.remove': async p => {
			const keys = Array.isArray(p.keys) ? p.keys : (p.key ? [p.key] : []);
			for (const k of keys) await context.globalState.update(`awcopilot.${k}`, undefined);
			return { ok: true };
		},
		'auth.getSession': async () => loadSafeAuthSession(),
		'ui.openExternal': async p => {
			const url = String(p.url || '').trim();
			if (!isSafeExternalHttpsUrl(url)) {
				throw new Error('Only public https:// URLs may be opened externally');
			}
			await vscode.env.openExternal(vscode.Uri.parse(url));
			return { ok: true };
		},
	});

	context.subscriptions.push(
		vscode.window.registerWebviewViewProvider(
			'aither.awcopilot.sidebar',
			{
				resolveWebviewView(webviewView) {
					activeWebviewView = webviewView;
					const mediaRoot = vscode.Uri.joinPath(context.extensionUri, 'media');
					webviewView.webview.options = {
						enableScripts: true,
						localResourceRoots: [mediaRoot],
					};

					// Prefer drop-in awconnect-next `dist-awcode` Vite bundle if bundled; else Obsidian fallback
					const extBundleCandidates = [
						['awconnect', 'awcode-sidepanel.js', 'awcode-sidepanel.css'],
						['awcode', 'assets', 'awcode-sidepanel.js', 'awcode-sidepanel.css'],
					];
					let scriptUri = '';
					let styleUri = '';
					let isExternalBundle = false;
					for (const parts of extBundleCandidates) {
						const jsPath = path.join(context.extensionPath, 'media', ...parts.slice(0, -1));
						const cssPath = path.join(context.extensionPath, 'media', ...parts.slice(0, -2), parts[parts.length - 1]);
						if (fs.existsSync(jsPath)) {
							scriptUri = webviewView.webview.asWebviewUri(vscode.Uri.file(jsPath)).toString();
							if (fs.existsSync(cssPath)) {
								styleUri = webviewView.webview.asWebviewUri(vscode.Uri.file(cssPath)).toString();
							}
							isExternalBundle = true;
							break;
						}
					}
					if (!scriptUri) {
						scriptUri = webviewView.webview.asWebviewUri(vscode.Uri.joinPath(mediaRoot, 'webview-fallback.js')).toString();
						styleUri = webviewView.webview.asWebviewUri(vscode.Uri.joinPath(mediaRoot, 'webview-fallback.css')).toString();
					}

					webviewView.webview.html = buildWebviewHtml({
						cspSource: webviewView.webview.cspSource,
						nonce: createWebviewNonce(),
						scriptUri,
						styleUri,
						isExternalBundle,
						hostMeta: {
							osTier: tierInfo.tier,
							tierLabel: `${tierInfo.policy.glyph} ${tierInfo.policy.label}`,
							tierPolicy: tierInfo.policy,
						},
					});

					webviewView.webview.onDidReceiveMessage(async msg => {
						const reply = await bridgeDispatch(msg);
						if (reply) webviewView.webview.postMessage(reply);
					});
					webviewView.onDidDispose(() => {
						if (activeWebviewView === webviewView) activeWebviewView = null;
					});
				},
			},
			{ webviewOptions: { retainContextWhenHidden: true } },
		),
	);

	// 3. Inline FIM Ghost-Text Provider (`InlineCompletionItemProvider`)
	let fimTimer = null;
	let fimAbort = null;
	context.subscriptions.push(
		vscode.languages.registerInlineCompletionItemProvider({ pattern: '**' }, {
			provideInlineCompletionItems(document, position, _ctx, token) {
				const curCfg = getConfig();
				if (!curCfg.get('enableInlineFim', true)) return [];
				const debounceMs = Math.max(80, Math.min(2000, Number(curCfg.get('fimDebounceMs', 220)) || 220));
				if (fimTimer) clearTimeout(fimTimer);
				if (fimAbort) fimAbort.abort();

				return new Promise(resolve => {
					const ac = new AbortController();
					fimAbort = ac;
					token.onCancellationRequested(() => {
						clearTimeout(fimTimer);
						ac.abort();
						resolve([]);
					});
					fimTimer = setTimeout(async () => {
						if (token.isCancellationRequested) {
							resolve([]);
							return;
						}
						const prefix = document.getText(new vscode.Range(new vscode.Position(0, 0), position));
						const endLine = Math.max(0, document.lineCount - 1);
						const suffix = document.getText(new vscode.Range(position, document.lineAt(endLine).range.end));
						const livePolicy = resolveOsTier().policy;
						const payload = buildFimPayload({
							prefix,
							suffix,
							language: document.languageId,
							file: vscode.workspace.asRelativePath(document.uri),
							preset: curCfg.get('fimPreset', 'sovereign'),
							maxTokens: 128,
							tierPolicy: livePolicy,
						});
						const completion = await runInlineFim(payload, { signal: ac.signal, tierPolicy: livePolicy });
						if (!completion || token.isCancellationRequested) {
							resolve([]);
							return;
						}
						resolve([new vscode.InlineCompletionItem(completion, new vscode.Range(position, position))]);
					}, debounceMs);
				});
			},
		}),
	);

	// 4. `opencopilot guard` on-save + `CodeActionProvider` Quick Fixes
	context.subscriptions.push(
		vscode.workspace.onDidSaveTextDocument(async doc => {
			if (!getConfig().get('guardOnSave', true)) return;
			if (doc.uri.scheme !== 'file') return;
			const res = await runOpencopilotGuard({
				filePath: doc.uri.fsPath,
				content: doc.getText(),
				cwd: activeWorkspaceRoot(),
			});
			await applyGuardDiagnostics(doc.uri.fsPath, res.findings);
			postToWebview('guard.findings', { file: doc.uri.fsPath, findings: res.findings });
		}),
		vscode.languages.registerCodeActionsProvider(
			{ scheme: 'file' },
			{
				provideCodeActions(document, range) {
					const items = findingsByUri.get(document.uri.toString()) || [];
					const actions = [];
					for (const f of items) {
						if (!f.range.intersection(range)) continue;
						if (f.fix && typeof f.fix.replacement === 'string') {
							const act = new vscode.CodeAction(f.fix.title, vscode.CodeActionKind.QuickFix);
							const edit = new vscode.WorkspaceEdit();
							edit.replace(document.uri, f.range, f.fix.replacement);
							act.edit = edit;
							act.isPreferred = true;
							actions.push(act);
						}
						const askAct = new vscode.CodeAction(`Ask awcopilot to fix ${f.ruleId}`, vscode.CodeActionKind.QuickFix);
						askAct.command = {
							command: 'aither.awcopilot.openSidebar',
							title: 'Ask awcopilot',
							arguments: [{ prompt: `Fix opencopilot guard finding ${f.ruleId} at ${f.file}:${f.line} — ${f.message}` }],
						};
						actions.push(askAct);
					}
					return actions;
				},
			},
			{ providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] },
		),
	);

	// 5. Default Integrated Terminal Profile = AitherShell (`awsh`)
	context.subscriptions.push(
		vscode.window.registerTerminalProfileProvider('aither.awsh', {
			provideTerminalProfile() {
				const prof = resolveAwshShell({ configuredBin: getConfig().get('awshBin', '') });
				return new vscode.TerminalProfile({
					name: prof.name,
					shellPath: prof.shellPath,
					shellArgs: prof.shellArgs,
					env: prof.env,
				});
			},
		}),
	);

	if (typeof vscode.window.onDidWriteTerminalData === 'function') {
		try {
			context.subscriptions.push(
				vscode.window.onDidWriteTerminalData(ev => {
					const clean = String(ev.data || '').replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '').trim();
					if (!clean) return;
					terminalLines.push(clean.slice(0, 240));
					if (terminalLines.length > MAX_TERMINAL_LOG_LINES) {
						terminalLines.splice(0, terminalLines.length - MAX_TERMINAL_LOG_LINES);
					}
				}),
			);
		} catch {
			// proposed API not enabled; terminal output ring stays empty cleanly
		}
	}

	// 6. Live `awsh :8362` Context Bus Publisher (debounced, silent-degrade if offline)
	let ctxBusTimer = null;
	const scheduleContextBusPublish = () => {
		if (!getConfig().get('contextBusEnabled', true)) return;
		if (ctxBusTimer) clearTimeout(ctxBusTimer);
		ctxBusTimer = setTimeout(async () => {
			try {
				const ctx = await collectWorkspaceContext();
				postToWebview('context.changed', ctx);
				const base = String(getConfig().get('contextBusUrl', DEFAULT_CONTEXT_BUS_URL) || DEFAULT_CONTEXT_BUS_URL).trim().replace(/\/$/, '');
				if (!isAllowedTierEndpoint(base, tierInfo.policy, { rejectMcpGateway: false })) return;
				const payload = buildContextBusPayload({ ...ctx, contextBusUrl: base });
				const token = loadHarnessBearerToken();
				const headers = buildLoopbackAuthHeaders(base, token, { 'Content-Type': 'application/json' });
				await fetch(`${base}/context`, {
					method: 'POST',
					headers,
					body: JSON.stringify(payload),
					signal: AbortSignal.timeout(1500),
				});
			} catch {
				// Non-blocking: :8362 offline must never disrupt editing
			}
		}, 350);
	};

	context.subscriptions.push(
		vscode.window.onDidChangeActiveTextEditor(() => scheduleContextBusPublish()),
		vscode.window.onDidChangeTextEditorSelection(() => scheduleContextBusPublish()),
		vscode.workspace.onDidSaveTextDocument(() => scheduleContextBusPublish()),
		vscode.languages.onDidChangeDiagnostics(() => scheduleContextBusPublish()),
	);
	scheduleContextBusPublish();

	// 7. `awcode://` URI Handler (`awcode://aitherium.aither-awcopilot/{open,decision,chat,guard}`)
	context.subscriptions.push(
		vscode.window.registerUriHandler({
			async handleUri(uri) {
				const parsed = parseAwcodeUri(uri);
				if (!parsed) return;
				if (parsed.action === 'open' && parsed.file) {
					await openFileAt(parsed.file, parsed.line, parsed.col);
					postToWebview('uri.action', parsed);
				} else if (parsed.action === 'decision') {
					await vscode.commands.executeCommand('workbench.view.extension.aither-awcopilot');
					postToWebview('panel.open', { tab: 'decisions', id: parsed.id });
				} else if (parsed.action === 'chat' && parsed.prompt) {
					await vscode.commands.executeCommand('workbench.view.extension.aither-awcopilot');
					postToWebview('chat.prompt', { prompt: parsed.prompt });
				} else if (parsed.action === 'guard' && parsed.file) {
					const { absPath: target } = resolveSafeWorkspacePath(activeWorkspaceRoot(), parsed.file);
					const res = await runOpencopilotGuard({ filePath: target, cwd: activeWorkspaceRoot() });
					await applyGuardDiagnostics(target, res.findings);
					postToWebview('guard.findings', { file: target, findings: res.findings });
				}
			},
		}),
	);

	// 8. Commands
	context.subscriptions.push(
		vscode.commands.registerCommand('aither.awcopilot.openSidebar', async arg => {
			await vscode.commands.executeCommand('workbench.view.extension.aither-awcopilot');
			if (arg && arg.prompt) {
				postToWebview('chat.prompt', { prompt: String(arg.prompt) });
			}
		}),
		vscode.commands.registerCommand('aither.awcopilot.askSelection', async () => {
			const editor = vscode.window.activeTextEditor;
			const sel = editor && !editor.selection.isEmpty ? editor.document.getText(editor.selection) : '';
			const rel = editor ? vscode.workspace.asRelativePath(editor.document.uri) : '';
			await vscode.commands.executeCommand('workbench.view.extension.aither-awcopilot');
			postToWebview('chat.prompt', {
				prompt: sel
					? `Explain and review this selection from ${rel}:\n\`\`\`\n${sel.slice(0, 3000)}\n\`\`\``
					: `Review active file ${rel}`,
			});
		}),
		vscode.commands.registerCommand('aither.awcopilot.guardActiveFile', async () => {
			const editor = vscode.window.activeTextEditor;
			if (!editor) {
				vscode.window.showWarningMessage('Open a file before running opencopilot guard.');
				return;
			}
			const res = await runOpencopilotGuard({
				filePath: editor.document.uri.fsPath,
				content: editor.document.getText(),
				cwd: activeWorkspaceRoot(),
			});
			await applyGuardDiagnostics(editor.document.uri.fsPath, res.findings);
			postToWebview('guard.findings', { file: editor.document.uri.fsPath, findings: res.findings });
			vscode.window.showInformationMessage(`opencopilot guard (${res.source}): ${res.findings.length} finding(s).`);
		}),
		vscode.commands.registerCommand('aither.awcopilot.guardWorkspaceDiff', async () => {
			const cwd = activeWorkspaceRoot();
			const res = await runOpencopilotGuard({ diff: 'HEAD', cwd });
			await applyGuardDiagnostics('', res.findings);
			postToWebview('guard.findings', { file: '', findings: res.findings });
			vscode.window.showInformationMessage(`opencopilot guard diff (${res.source}): ${res.findings.length} finding(s).`);
		}),
		vscode.commands.registerCommand('aither.awcopilot.shieldPrompt', async () => {
			const text = await vscode.window.showInputBox({ prompt: 'Enter prompt text to inspect with opencopilot shield' });
			if (!text) return;
			const verdict = await runOpencopilotShield(text, { kind: 'prompt', osTier: tierInfo.tier });
			if (verdict.blocked) {
				vscode.window.showErrorMessage(`opencopilot shield BLOCKED: ${verdict.reason}`);
			} else {
				vscode.window.showInformationMessage(`opencopilot shield ALLOWED (redactions=${verdict.redactionCount}): ${verdict.reason}`);
			}
		}),
		vscode.commands.registerCommand('aither.awcopilot.safeCommit', async () => {
			const editor = vscode.window.activeTextEditor;
			if (!editor) {
				vscode.window.showWarningMessage('Open a file before running lease-checked awgit commit.');
				return;
			}
			const rel = normalizeRepoPath(vscode.workspace.asRelativePath(editor.document.uri));
			const msg = await vscode.window.showInputBox({
				prompt: `Lease-checked awgit blob-commit message for ${rel}`,
				placeHolder: 'feat(scope): describe change',
			});
			if (!msg) return;
			const res = await bridgeDispatch({
				channel: BRIDGE_CHANNEL,
				id: 'cmd-commit',
				type: 'awgit.safeCommit',
				payload: { paths: [rel], message: msg, push: false },
			});
			if (res?.ok && res?.result?.ok) {
				vscode.window.showInformationMessage(`awgit commit succeeded: ${res.result.output}`);
			} else {
				vscode.window.showWarningMessage(`awgit commit blocked/failed: ${res?.result?.error || res?.error}`);
			}
		}),
		vscode.commands.registerCommand('aither.awcopilot.openDecisions', async () => {
			await vscode.commands.executeCommand('workbench.view.extension.aither-awcopilot');
			const dec = await fetchDecisions();
			postToWebview('decisions.updated', dec);
			postToWebview('panel.open', { tab: 'decisions' });
		}),
		vscode.commands.registerCommand('aither.awcopilot.openAwshTerminal', () => {
			const prof = resolveAwshShell({ configuredBin: getConfig().get('awshBin', '') });
			const term = vscode.window.createTerminal({
				name: prof.name,
				shellPath: prof.shellPath,
				shellArgs: prof.shellArgs,
				env: prof.env,
			});
			term.show(false);
		}),
		vscode.commands.registerCommand('aither.awcopilot.setDefaultAwshTerminal', async () => {
			const termCfg = vscode.workspace.getConfiguration('terminal.integrated');
			const key = process.platform === 'win32'
				? 'defaultProfile.windows'
				: (process.platform === 'darwin' ? 'defaultProfile.osx' : 'defaultProfile.linux');
			await termCfg.update(key, 'AitherShell (awsh)', vscode.ConfigurationTarget.Global);
			vscode.window.showInformationMessage(`Default integrated terminal set to AitherShell (awsh) (${key}).`);
		}),
		vscode.commands.registerCommand('aither.awcopilot.status', () => {
			updateStatusBar();
			const prof = resolveAwshShell({ configuredBin: getConfig().get('awshBin', '') });
			vscode.window.showInformationMessage(
				`awcopilot v0.2.0 · Tier: ${tierInfo.policy.glyph} ${tierInfo.policy.label} (${tierInfo.source}) · Terminal: ${prof.shellPath} (${prof.resolvedKind})`,
			);
		}),
	);

	// Periodically refresh OS tier status + open Decision Cards when sidebar is open
	const pollTimer = setInterval(async () => {
		const prevTier = tierInfo.tier;
		updateStatusBar();
		if (tierInfo.tier !== prevTier) {
			postToWebview('tier.changed', { osTier: tierInfo.tier, tierPolicy: tierInfo.policy });
		}
		if (activeWebviewView && activeWebviewView.visible) {
			const dec = await fetchDecisions();
			postToWebview('decisions.updated', dec);
		}
	}, 15000);
	context.subscriptions.push({ dispose: () => clearInterval(pollTimer) });
};

exports.deactivate = () => {};
