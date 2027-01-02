(function () {
	'use strict';

	const vscode = typeof acquireVsCodeApi === 'function'
		? acquireVsCodeApi()
		: { postMessage() {}, getState() { return {}; }, setState() {} };

	const HOST = window.__AITHER_AWCODE_HOST__ || {};
	const CHANNEL = HOST.channel || 'aither-awcopilot-bridge.v1';

	let rpcSeq = 0;
	const pending = new Map();

	function rpc(type, payload) {
		return new Promise((resolve, reject) => {
			const id = `req-${++rpcSeq}`;
			pending.set(id, { resolve, reject });
			vscode.postMessage({ channel: CHANNEL, id, type, payload: payload || {} });
		});
	}

	function clearEl(el) {
		while (el.firstChild) el.removeChild(el.firstChild);
	}

	function mk(tag, cls, text) {
		const el = document.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined) el.textContent = String(text);
		return el;
	}

	function buildSandboxedSrcdoc(rawHtml) {
		const csp = "<meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; form-action 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob: https:; font-src data:;\">";
		const cleaned = String(rawHtml || '')
			.replace(/^\s*<!doctype[^>]*>/i, '')
			.replace(/<meta[^>]+http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi, '');
		return '<!doctype html><html><head>' + csp + '</head><body>' + cleaned + '</body></html>';
	}

	const state = {
		tab: 'copilot',
		context: null,
		decisions: [],
		findings: [],
		codegraphHits: [],
		messages: [
			{
				role: 'aither',
				text: 'awcopilot ready in awcode. Prompts pass through opencopilot shield; use tabs for :8362 Decision Cards, Guard findings, CodeGraph, and awgit commits.',
			},
		],
		statusText: 'Ready',
	};

	const root = document.getElementById('root') || document.body;
	const shell = mk('div', 'shell');

	const topbar = mk('header', 'topbar');
	const brand = mk('span', 'brand', 'awcopilot');
	const tierPill = mk('span', 'pill', HOST.tierLabel || 'AitherOS');
	const shieldPill = mk('span', 'pill ok', 'SHIELD');
	const refreshBtn = mk('button', '', '↻');
	refreshBtn.type = 'button';
	refreshBtn.title = 'Refresh workspace context & decisions';
	topbar.append(brand, tierPill, shieldPill, mk('span', 'spacer'), refreshBtn);

	const tabBar = mk('nav', 'tabs');
	const tabDefs = [
		['copilot', 'Copilot'],
		['decisions', 'Decisions'],
		['guard', 'Guard & Graph'],
	];
	const tabButtons = new Map();
	for (const [id, label] of tabDefs) {
		const btn = mk('button', 'tab' + (id === state.tab ? ' active' : ''), label);
		btn.type = 'button';
		btn.addEventListener('click', () => {
			state.tab = id;
			renderTabs();
			renderBody();
		});
		tabButtons.set(id, btn);
		tabBar.appendChild(btn);
	}

	const ctxBar = mk('div', 'ctx-bar', 'Loading workspace context…');
	const bodyEl = mk('main', 'body');

	const composer = mk('form', 'composer');
	const promptInput = document.createElement('textarea');
	promptInput.placeholder = 'Ask awcopilot about active file, run guard, or propose a patch…';
	const compRow = mk('div', 'row');
	const sendBtn = mk('button', 'primary', 'Send (Shielded)');
	sendBtn.type = 'submit';
	const guardBtn = mk('button', '', 'Guard File');
	guardBtn.type = 'button';
	const awshBtn = mk('button', '', 'awsh');
	awshBtn.type = 'button';
	const commitBtn = mk('button', '', 'awgit Commit');
	commitBtn.type = 'button';
	compRow.append(sendBtn, guardBtn, awshBtn, commitBtn);
	composer.append(promptInput, compRow);

	shell.append(topbar, tabBar, ctxBar, bodyEl, composer);
	clearEl(root);
	root.appendChild(shell);

	function renderTabs() {
		for (const [id, btn] of tabButtons.entries()) {
			btn.className = 'tab' + (id === state.tab ? ' active' : '');
			if (id === 'decisions' && state.decisions.length > 0) {
				btn.textContent = `Decisions (${state.decisions.length})`;
			} else if (id === 'guard' && state.findings.length > 0) {
				btn.textContent = `Guard (${state.findings.length})`;
			} else {
				const def = tabDefs.find(t => t[0] === id);
				btn.textContent = def ? def[1] : id;
			}
		}
	}

	function renderContextBar() {
		const c = state.context;
		if (!c) {
			ctxBar.textContent = state.statusText;
			return;
		}
		const loc = c.activeFile ? `${c.activeFile}:${c.cursor?.line || 1}` : (c.repo || 'workspace');
		const br = c.branch ? ` (${c.branch})` : '';
		const dCount = Array.isArray(c.diagnostics) ? c.diagnostics.length : 0;
		ctxBar.textContent = `${loc}${br} · ${dCount} diag · ${c.tierPolicy?.label || c.osTier || 'AitherOS'}`;
		if (c.tierPolicy?.label) {
			tierPill.textContent = `${c.tierPolicy.glyph || ''} ${c.tierPolicy.label}`.trim();
		}
	}

	function renderMessageCard(m) {
		const card = mk('div', 'card');
		const hdr = mk('div', 'row');
		hdr.appendChild(mk('span', 'pill ' + (m.role === 'shield' ? 'err' : (m.role === 'user' ? '' : 'ok')), m.role.toUpperCase()));
		if (m.meta) hdr.appendChild(mk('span', 'muted mono', m.meta));
		card.appendChild(hdr);
		if (m.text) card.appendChild(mk('div', '', m.text));
		if (m.mcpHtml) {
			const frame = document.createElement('iframe');
			frame.className = 'mcp-frame';
			frame.setAttribute('sandbox', 'allow-scripts allow-forms allow-downloads');
			frame.setAttribute('referrerpolicy', 'no-referrer');
			frame.srcdoc = buildSandboxedSrcdoc(m.mcpHtml);
			card.appendChild(frame);
		}
		if (m.patch && m.patch.file && typeof m.patch.newContent === 'string') {
			const actions = mk('div', 'row');
			const prevBtn = mk('button', '', 'Preview Diff');
			prevBtn.type = 'button';
			prevBtn.addEventListener('click', () => {
				void rpc('workspace.previewDiff', { file: m.patch.file, newContent: m.patch.newContent });
			});
			const applyBtn = mk('button', 'primary', 'Apply Edit');
			applyBtn.type = 'button';
			applyBtn.addEventListener('click', () => {
				void rpc('workspace.applyEdit', { file: m.patch.file, newContent: m.patch.newContent });
			});
			actions.append(prevBtn, applyBtn);
			card.appendChild(actions);
		}
		return card;
	}

	function renderBody() {
		clearEl(bodyEl);
		if (state.tab === 'copilot') {
			for (const m of state.messages) {
				bodyEl.appendChild(renderMessageCard(m));
			}
			return;
		}
		if (state.tab === 'decisions') {
			if (!state.decisions.length) {
				const empty = mk('div', 'card');
				empty.appendChild(mk('div', 'card-title', 'No open Decision Cards'));
				empty.appendChild(mk('div', 'muted', 'Human-in-the-loop approvals from :8362/decisions appear here automatically.'));
				bodyEl.appendChild(empty);
				return;
			}
			for (const d of state.decisions) {
				const card = mk('div', 'card');
				card.appendChild(mk('div', 'card-title', d.title || d.id || 'Decision Card'));
				if (d.summary || d.prompt) card.appendChild(mk('div', 'muted', d.summary || d.prompt));
				const acts = mk('div', 'row');
				const okBtn = mk('button', 'primary', 'Approve');
				okBtn.type = 'button';
				okBtn.addEventListener('click', async () => {
					await rpc('decisions.answer', { id: d.id, decision: 'approve' });
					await refreshAll();
				});
				const denyBtn = mk('button', 'danger', 'Deny');
				denyBtn.type = 'button';
				denyBtn.addEventListener('click', async () => {
					await rpc('decisions.answer', { id: d.id, decision: 'deny' });
					await refreshAll();
				});
				acts.append(okBtn, denyBtn);
				card.appendChild(acts);
				bodyEl.appendChild(card);
			}
			return;
		}

		// Guard & CodeGraph tab
		const guardCard = mk('div', 'card');
		guardCard.appendChild(mk('div', 'card-title', `opencopilot guard (${state.findings.length})`));
		if (!state.findings.length) {
			guardCard.appendChild(mk('div', 'muted', 'Clean — 0 active findings. Save a file or click Guard File.'));
		} else {
			for (const f of state.findings) {
				const btn = mk('button', 'link-btn');
				btn.type = 'button';
				btn.append(
					mk('span', '', `${f.ruleId}: ${f.message}`),
					mk('span', 'mono muted', `${f.file}:${f.line}`),
				);
				btn.addEventListener('click', () => {
					void rpc('workspace.openFile', { file: f.file, line: f.line, column: f.column || 1 });
				});
				guardCard.appendChild(btn);
			}
		}
		bodyEl.appendChild(guardCard);

		const graphCard = mk('div', 'card');
		graphCard.appendChild(mk('div', 'card-title', 'CodeGraph Callers & Symbols'));
		const hits = state.codegraphHits.length
			? state.codegraphHits
			: (state.context?.codegraph?.callers || []);
		if (!hits.length) {
			graphCard.appendChild(mk('div', 'muted', 'Place cursor on a symbol and refresh to inspect callers.'));
		} else {
			for (const h of hits.slice(0, 12)) {
				const btn = mk('button', 'link-btn');
				btn.type = 'button';
				btn.append(
					mk('span', '', `${h.name} (${h.kind || 'symbol'})`),
					mk('span', 'mono muted', `${h.path || ''}${h.line ? `:${h.line}` : ''}`),
				);
				btn.addEventListener('click', () => {
					if (h.path) void rpc('workspace.openFile', { file: h.path, line: h.line || 1, column: 1 });
				});
				graphCard.appendChild(btn);
			}
		}
		bodyEl.appendChild(graphCard);
	}

	async function refreshAll() {
		try {
			const [ctx, dec] = await Promise.all([
				rpc('workspace.getContext', {}),
				rpc('decisions.list', {}).catch(() => ({ cards: [] })),
			]);
			state.context = ctx;
			state.decisions = Array.isArray(dec?.cards) ? dec.cards : [];
			renderContextBar();
			renderTabs();
			renderBody();
		} catch (err) {
			state.statusText = `Bridge sync error: ${err?.message || err}`;
			renderContextBar();
		}
	}

	composer.addEventListener('submit', async ev => {
		ev.preventDefault();
		const text = promptInput.value.trim();
		if (!text) return;
		promptInput.value = '';
		state.messages.push({ role: 'user', text });
		renderBody();
		try {
			const verdict = await rpc('opencopilot.shield', { text, kind: 'prompt' });
			if (!verdict || verdict.blocked || verdict.allowed === false) {
				shieldPill.className = 'pill err';
				shieldPill.textContent = 'BLOCKED';
				state.messages.push({
					role: 'shield',
					text: verdict?.reason || 'Blocked by opencopilot shield pre-flight check.',
				});
				renderBody();
				return;
			}
			shieldPill.className = 'pill ok';
			shieldPill.textContent = verdict.redactionCount > 0 ? `REDACTED(${verdict.redactionCount})` : 'SHIELD';
			const res = await rpc('agui.action', {
				surfaceId: 'awcode-sidebar',
				action: 'chat.prompt',
				payload: { prompt: verdict.redactedText || text },
			});
			state.messages.push({
				role: 'aither',
				meta: res?.model || state.context?.tierPolicy?.label || 'sovereign',
				text: res?.reply || 'Prompt processed by awcopilot host bridge.',
				patch: res?.patch || null,
			});
			renderBody();
		} catch (err) {
			state.messages.push({ role: 'shield', text: `Error: ${err?.message || err}` });
			renderBody();
		}
	});

	guardBtn.addEventListener('click', async () => {
		try {
			const res = await rpc('opencopilot.guard', {});
			state.findings = Array.isArray(res?.findings) ? res.findings : [];
			state.tab = 'guard';
			renderTabs();
			renderBody();
		} catch (err) {
			state.messages.push({ role: 'shield', text: `Guard error: ${err?.message || err}` });
			renderBody();
		}
	});

	awshBtn.addEventListener('click', () => {
		void rpc('terminal.run', { command: '', name: 'AitherShell (awsh)' });
	});

	commitBtn.addEventListener('click', async () => {
		const f = state.context?.activeFile;
		if (!f) {
			state.messages.push({ role: 'aither', text: 'Open a file first to run a lease-checked awgit commit.' });
			renderBody();
			return;
		}
		const res = await rpc('awgit.safeCommit', { paths: [f], message: `chore(awcode): update ${f}`, push: false });
		state.messages.push({
			role: res?.ok ? 'aither' : 'shield',
			text: res?.output || res?.error || 'awgit commit finished.',
		});
		renderBody();
	});

	refreshBtn.addEventListener('click', () => void refreshAll());

	window.addEventListener('message', ev => {
		if (ev.origin === 'null' || (ev.source && ev.source !== window && ev.source !== window.parent)) {
			return;
		}
		const msg = ev.data;
		if (!msg || typeof msg !== 'object') return;
		if (msg.channel !== CHANNEL && msg.channel !== 'awcode-copilot') return;
		if (msg.type === 'response' && msg.id && pending.has(msg.id)) {
			const h = pending.get(msg.id);
			pending.delete(msg.id);
			if (msg.ok) h.resolve(msg.result);
			else h.reject(new Error(msg.error || 'RPC error'));
			return;
		}
		if (msg.type === 'event') {
			if (msg.event === 'context.changed') {
				state.context = msg.payload;
				renderContextBar();
			} else if (msg.event === 'decisions.updated') {
				state.decisions = Array.isArray(msg.payload?.cards) ? msg.payload.cards : [];
				renderTabs();
				if (state.tab === 'decisions') renderBody();
			} else if (msg.event === 'guard.findings') {
				state.findings = Array.isArray(msg.payload?.findings) ? msg.payload.findings : [];
				renderTabs();
				if (state.tab === 'guard') renderBody();
			} else if (msg.event === 'tier.changed' && msg.payload?.tierPolicy) {
				tierPill.textContent = `${msg.payload.tierPolicy.glyph || ''} ${msg.payload.tierPolicy.label}`.trim();
			} else if (msg.event === 'chat.prompt' && msg.payload?.prompt) {
				promptInput.value = String(msg.payload.prompt);
				state.tab = 'copilot';
				renderTabs();
				renderBody();
			} else if (msg.event === 'panel.open' && msg.payload?.tab) {
				state.tab = String(msg.payload.tab);
				renderTabs();
				renderBody();
			}
		}
	});

	vscode.postMessage({ channel: CHANNEL, type: 'ready' });
	void refreshAll();
})();
