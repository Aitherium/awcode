'use strict';

/**
 * Pure core helpers for the built-in `aither-awcopilot` awcode extension.
 * Zero `vscode` runtime imports so every helper, parser, security guard,
 * RPC dispatcher, and HTML builder unit-tests cleanly under Bun and Node.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const BRIDGE_CHANNEL = 'aither-awcopilot-bridge.v1';
const LEGACY_BRIDGE_CHANNEL = 'awcode-copilot';
const DEFAULT_CONTEXT_BUS_URL = 'http://127.0.0.1:8362';
const DEFAULT_ROUTER_URL = 'http://127.0.0.1:8150';
const DEFAULT_AWZEAL_URL = 'http://127.0.0.1:10000';
const MAX_CONTEXT_SELECTION_CHARS = 6000;
const MAX_FIM_PREFIX_CHARS = 8000;
const MAX_FIM_SUFFIX_CHARS = 3000;

const MCP_GATEWAY_HOSTS = new Set(['mcp.aitherium.com', 'gateway.aitherium.com']);
const MCP_GATEWAY_LOCAL_PORT = '8182';

// ---------------------------------------------------------------------------
// 1. 4-Tier OS Scoping (`~/.aither/os-tier.json` / `AITHER_OS_TIER`)
// ---------------------------------------------------------------------------

function normalizeOsTier(raw) {
	const s = String(raw || '').trim().toLowerCase();
	if (s === 'hearthos' || s === 'hearth' || s === 'homeos' || s === 'home' || s === 'family' || s === 'seed') {
		return 'hearthos';
	}
	if (s === 'uprizeos' || s === 'uprize' || s === 'enterprise' || s === 'business' || s === 'spatial') {
		return 'uprizeos';
	}
	if (s === 'fairies' || s === 'fairiesos' || s === 'hpc' || s === 'cluster' || s === 'server-os' || s === 'supercomputer') {
		return 'fairies';
	}
	return 'aitheros';
}

function getTierPolicy(tier, platformAdmin = false) {
	const clean = normalizeOsTier(tier);
	const base = (() => {
		switch (clean) {
			case 'hearthos':
				return {
					tier: 'hearthos',
					internalSlug: 'homeos',
					label: 'HearthOS',
					glyph: '✿',
					localOnly: true,
					allowCloudFim: false,
					allowRemoteMesh: false,
					allowSwarmUi: false,
					auditLog: false,
					defaultFimPreset: 'sovereign',
					allowedToolPacks: ['local-files', 'local-notes', 'guide'],
					hideEnterpriseUi: true,
					hideSwarmUi: true,
				};
			case 'uprizeos':
				return {
					tier: 'uprizeos',
					internalSlug: 'uprizeos',
					label: 'UprizeOS',
					glyph: '▲',
					localOnly: false,
					allowCloudFim: true,
					allowRemoteMesh: true,
					allowSwarmUi: false,
					auditLog: true,
					defaultFimPreset: 'sovereign',
					allowedToolPacks: ['core', 'codegraph', 'awgit', 'opencopilot', 'decisions', 'uprize', 'zeroauthy', 'compliance'],
					hideEnterpriseUi: false,
					hideSwarmUi: true,
				};
			case 'fairies':
				return {
					tier: 'fairies',
					internalSlug: 'fairies',
					label: 'FAIRIES',
					glyph: '✦',
					localOnly: false,
					allowCloudFim: true,
					allowRemoteMesh: true,
					allowSwarmUi: true,
					auditLog: true,
					defaultFimPreset: 'hybrid-deepseek',
					allowedToolPacks: ['core', 'codegraph', 'awgit', 'opencopilot', 'decisions', 'uprize', 'swarm', 'cluster', 'molora', 'awboot'],
					hideEnterpriseUi: false,
					hideSwarmUi: false,
				};
			default:
				return {
					tier: 'aitheros',
					internalSlug: 'aitheros',
					label: 'AitherOS',
					glyph: '◈',
					localOnly: false,
					allowCloudFim: true,
					allowRemoteMesh: true,
					allowSwarmUi: false,
					auditLog: false,
					defaultFimPreset: 'sovereign',
					allowedToolPacks: ['core', 'codegraph', 'awgit', 'opencopilot', 'decisions'],
					hideEnterpriseUi: false,
					hideSwarmUi: true,
				};
		}
	})();

	const isAdmin = Boolean(platformAdmin);
	if (isAdmin) {
		const packs = [...new Set([...base.allowedToolPacks, 'platform-admin', 'swarm', 'cluster'])];
		return {
			...base,
			platformAdmin: true,
			allowSwarmUi: true,
			hideSwarmUi: false,
			allowedToolPacks: packs,
		};
	}
	return { ...base, platformAdmin: false };
}

function resolveOsTier({ env = process.env, homeDir = os.homedir(), fsImpl = fs } = {}) {
	const aitherHome = (env.AITHER_HOME && env.AITHER_HOME.trim())
		? env.AITHER_HOME.trim()
		: path.join(homeDir, '.aither');
	let platformAdmin = ['1', 'true', 'yes'].includes(String(env.AITHER_PLATFORM_ADMIN || '').trim().toLowerCase());

	let fileDoc = null;
	const osTierPath = path.join(aitherHome, 'os-tier.json');
	try {
		if (fsImpl.existsSync(osTierPath)) {
			const parsed = JSON.parse(fsImpl.readFileSync(osTierPath, 'utf8'));
			if (parsed && typeof parsed === 'object') {
				fileDoc = parsed;
				if (parsed.platform_admin === true || parsed.platformAdmin === true) {
					platformAdmin = true;
				}
			}
		}
	} catch {
		// ignore malformed os-tier.json
	}

	const envTier = String(env.AITHER_OS_TIER || '').trim();
	if (envTier) {
		const tier = normalizeOsTier(envTier);
		return {
			tier,
			source: 'env:AITHER_OS_TIER',
			platformAdmin,
			policy: getTierPolicy(tier, platformAdmin),
		};
	}

	if (fileDoc) {
		const raw = fileDoc.tier || fileDoc.os_tier || fileDoc.ui_shell || fileDoc.edition;
		if (raw) {
			const tier = normalizeOsTier(raw);
			return {
				tier,
				source: osTierPath,
				platformAdmin,
				policy: getTierPolicy(tier, platformAdmin),
			};
		}
	}

	// Fallback to awnix desktop.json when present
	const desktopCfgPath = path.join(homeDir, '.config', 'awnix', 'desktop.json');
	try {
		if (fsImpl.existsSync(desktopCfgPath)) {
			const parsed = JSON.parse(fsImpl.readFileSync(desktopCfgPath, 'utf8'));
			const raw = parsed && (parsed.ui_shell || parsed.os_tier || parsed.tier);
			if (raw) {
				const tier = normalizeOsTier(raw);
				return {
					tier,
					source: desktopCfgPath,
					platformAdmin,
					policy: getTierPolicy(tier, platformAdmin),
				};
			}
		}
	} catch {
		// ignore
	}

	return {
		tier: 'aitheros',
		source: 'default',
		platformAdmin,
		policy: getTierPolicy('aitheros', platformAdmin),
	};
}

// ---------------------------------------------------------------------------
// 2. Default Integrated Terminal = `awsh` / AitherShell Resolution
// ---------------------------------------------------------------------------

function findExecutableOnPath(name, { env = process.env, platform = process.platform, existsSync = fs.existsSync } = {}) {
	const rawPath = String(env.PATH || env.Path || '');
	if (!rawPath) return null;
	const sep = platform === 'win32' ? ';' : ':';
	const exts = platform === 'win32' ? ['', '.exe', '.cmd', '.bat'] : [''];
	for (const dir of rawPath.split(sep)) {
		const trimmed = dir.trim();
		if (!trimmed) continue;
		for (const ext of exts) {
			const candidate = path.join(trimmed, `${name}${ext}`);
			try {
				if (existsSync(candidate)) return candidate;
			} catch {
				// skip unreadable PATH entries
			}
		}
	}
	return null;
}

function resolveAwshShell({
	env = process.env,
	homeDir = os.homedir(),
	platform = process.platform,
	existsSync = fs.existsSync,
	configuredBin = '',
} = {}) {
	const checkFile = p => {
		const clean = String(p || '').trim();
		if (!clean) return null;
		try {
			return existsSync(clean) ? clean : null;
		} catch {
			return null;
		}
	};

	const baseEnv = { AITHER_TERMINAL_HOST: 'awcode' };

	// 1. Explicit setting or env override
	const explicit = checkFile(configuredBin) || checkFile(env.AITHER_AWSH_BIN);
	if (explicit) {
		return {
			name: 'AitherShell (awsh)',
			shellPath: explicit,
			shellArgs: [],
			env: baseEnv,
			resolvedKind: 'awsh-explicit',
		};
	}

	// 2. `awsh` on PATH or canonical user-space install paths
	const awshName = platform === 'win32' ? 'awsh.exe' : 'awsh';
	const localCandidates = platform === 'win32'
		? [
			path.join(env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local'), 'aither', 'bin', 'awsh.exe'),
			path.join(homeDir, '.local', 'bin', 'awsh.exe'),
		]
		: [
			path.join(homeDir, '.local', 'bin', 'awsh'),
			'/usr/local/bin/awsh',
		];

	const awshPath = findExecutableOnPath('awsh', { env, platform, existsSync })
		|| localCandidates.map(checkFile).find(Boolean);
	if (awshPath) {
		return {
			name: 'AitherShell (awsh)',
			shellPath: awshPath,
			shellArgs: [],
			env: baseEnv,
			resolvedKind: 'awsh',
		};
	}

	// 3. `adk shell` fallback
	const adkLocal = platform === 'win32'
		? path.join(homeDir, '.local', 'bin', 'adk.exe')
		: path.join(homeDir, '.local', 'bin', 'adk');
	const adkPath = findExecutableOnPath('adk', { env, platform, existsSync }) || checkFile(adkLocal);
	if (adkPath) {
		return {
			name: 'AitherShell (adk shell)',
			shellPath: adkPath,
			shellArgs: ['shell'],
			env: baseEnv,
			resolvedKind: 'adk-shell',
		};
	}

	// 4. Clean system shell fallback ($SHELL / /bin/bash / powershell.exe)
	if (platform === 'win32') {
		const pwsh = findExecutableOnPath('pwsh', { env, platform, existsSync }) || 'powershell.exe';
		return {
			name: 'System Shell (Fallback)',
			shellPath: pwsh,
			shellArgs: [],
			env: baseEnv,
			resolvedKind: 'fallback-shell',
		};
	}
	const fallback = checkFile(env.SHELL) || checkFile('/bin/bash') || '/bin/sh';
	return {
		name: `AitherShell (${path.basename(fallback)} fallback)`,
		shellPath: fallback,
		shellArgs: ['-l'],
		env: baseEnv,
		resolvedKind: 'fallback-shell',
	};
}

function resolveOpencopilotBin({
	env = process.env,
	homeDir = os.homedir(),
	platform = process.platform,
	existsSync = fs.existsSync,
	configuredBin = '',
} = {}) {
	const checkFile = p => {
		const clean = String(p || '').trim();
		if (!clean) return null;
		try {
			return existsSync(clean) ? clean : null;
		} catch {
			return null;
		}
	};
	return (
		checkFile(configuredBin)
		|| checkFile(env.OPENCOPILOT_BIN)
		|| findExecutableOnPath('opencopilot', { env, platform, existsSync })
		|| checkFile(path.join(homeDir, '.local', 'bin', platform === 'win32' ? 'opencopilot.exe' : 'opencopilot'))
		|| 'opencopilot'
	);
}

// ---------------------------------------------------------------------------
// 3. opencopilot ide-bridge: Shield (Firewall), Guard (SARIF/JSON), FIM
// ---------------------------------------------------------------------------

const SECRET_REDACTION_RULES = [
	{
		kind: 'private_key_pem',
		regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
		replacement: '[REDACTED:PRIVATE_KEY]',
	},
	{
		kind: 'aws_access_key',
		regex: /\bAKIA[0-9A-Z]{16}\b/g,
		replacement: '[REDACTED:AWS_KEY]',
	},
	{
		kind: 'github_token',
		regex: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b/g,
		replacement: '[REDACTED:GITHUB_TOKEN]',
	},
	{
		kind: 'api_key',
		regex: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|aither_[A-Za-z0-9_-]{16,})\b/g,
		replacement: '[REDACTED:API_KEY]',
	},
	{
		kind: 'jwt',
		regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
		replacement: '[REDACTED:JWT]',
	},
	{
		kind: 'bearer_token',
		regex: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi,
		replacement: 'Bearer [REDACTED:TOKEN]',
	},
];

const INJECTION_RULES = [
	{
		rule: 'prompt_injection.ignore_instructions',
		severity: 'high',
		regex: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|guardrails)\b/i,
		detail: 'Attempted system instruction override',
	},
	{
		rule: 'prompt_injection.system_exfil',
		severity: 'high',
		regex: /\b(?:reveal|dump|exfiltrate|print)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys|secrets|\.env)\b/i,
		detail: 'Attempted secret or system-prompt exfiltration',
	},
	{
		rule: 'tool_injection.remote_pipe_exec',
		severity: 'high',
		regex: /\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:sh|bash|zsh|python3?)\b/i,
		detail: 'Pipe-to-shell remote code execution pattern',
	},
	{
		rule: 'prompt_injection.fence_spoof',
		severity: 'medium',
		regex: /===\s*END\s+(?:UNTRUSTED_)?LIVE_CONTEXT/i,
		detail: 'Context-bus delimiter escape attempt',
	},
];

function redactSecrets(text) {
	let out = String(text || '');
	const redactions = [];
	for (const rule of SECRET_REDACTION_RULES) {
		let count = 0;
		out = out.replace(rule.regex, () => {
			count += 1;
			return rule.replacement;
		});
		if (count > 0) {
			redactions.push({ kind: rule.kind, count });
		}
	}
	return { text: out, redactions };
}

function localShieldInspect(text, { kind = 'prompt', tool = '', args = null } = {}) {
	const combined = args && typeof args === 'object'
		? `${String(text || '')}\n${JSON.stringify(args)}`
		: String(text || '');
	const { text: redactedText, redactions } = redactSecrets(String(text || ''));
	const threats = [];
	for (const rule of INJECTION_RULES) {
		if (rule.regex.test(combined)) {
			threats.push({
				rule: rule.rule,
				severity: rule.severity,
				detail: rule.detail,
			});
		}
	}
	const hasHighThreat = threats.some(t => t.severity === 'high');
	const riskScore = hasHighThreat ? 0.92 : (threats.length > 0 ? 0.55 : (redactions.length > 0 ? 0.25 : 0.0));
	const allowed = !hasHighThreat;
	return {
		ok: true,
		allowed,
		blocked: !allowed,
		verdict: allowed ? 'allow' : 'block',
		riskScore,
		redactedText,
		redactions,
		redactionCount: redactions.reduce((acc, r) => acc + r.count, 0),
		threats,
		reason: allowed
			? (redactions.length > 0 ? 'Allowed after secret redaction (local fail-closed shield)' : 'Allowed (local shield)')
			: `Blocked by local shield: ${threats.map(t => t.rule).join(', ')}`,
		kind,
		tool: String(tool || ''),
		fallback: true,
	};
}

function normalizeShieldResult(raw, originalText = '') {
	if (!raw || typeof raw !== 'object') {
		return localShieldInspect(originalText);
	}
	const blocked = Boolean(
		raw.blocked === true
		|| raw.allowed === false
		|| String(raw.verdict || '').toLowerCase() === 'block',
	);
	const allowed = !blocked;
	const redactedText = typeof raw.redactedText === 'string'
		? raw.redactedText
		: (typeof raw.redacted_text === 'string' ? raw.redacted_text : String(originalText || ''));
	const redactions = Array.isArray(raw.redactions)
		? raw.redactions
		: (Array.isArray(raw.redacted_types)
			? raw.redacted_types.map(k => ({ kind: String(k), count: 1 }))
			: []);
	const threats = Array.isArray(raw.threats)
		? raw.threats
		: (Array.isArray(raw.matches) ? raw.matches : []);
	return {
		ok: true,
		allowed,
		blocked,
		verdict: allowed ? 'allow' : 'block',
		riskScore: Number(raw.riskScore ?? raw.risk_score ?? (blocked ? 0.9 : 0)),
		redactedText,
		redactions,
		redactionCount: Number(raw.redactionCount ?? raw.redaction_count ?? redactions.reduce((a, r) => a + (Number(r.count) || 1), 0)),
		threats,
		reason: String(raw.reason || (blocked ? 'Blocked by opencopilot shield' : 'Allowed')),
		tool: String(raw.tool || ''),
		fallback: Boolean(raw.fallback),
	};
}

function buildIdeBridgeArgs(subcommand, opts = {}) {
	switch (subcommand) {
		case 'status': {
			const args = ['ide-bridge', 'status', '--json'];
			if (opts.noProbe) args.push('--no-probe');
			if (opts.routerUrl && isHttpUrl(opts.routerUrl)) {
				args.push('--router', String(opts.routerUrl).trim());
			}
			return args;
		}
		case 'shield': {
			const args = ['ide-bridge', 'shield', '--json'];
			if (opts.tool) args.push('--tool', String(opts.tool).trim());
			return args;
		}
		case 'guard': {
			const fmt = opts.format === 'json' ? 'json' : 'sarif';
			const args = ['ide-bridge', 'guard', '--format', fmt, '--fail-on', 'none'];
			if (opts.file) {
				const clean = String(opts.file).trim();
				if (clean.startsWith('-')) throw new Error(`refusing option-like file path: ${clean}`);
				args.push('--file', clean);
			}
			if (opts.diff) {
				const cleanDiff = String(opts.diff).trim();
				if (cleanDiff.startsWith('-')) throw new Error(`refusing option-like diff range: ${cleanDiff}`);
				args.push('--diff', cleanDiff);
			}
			if (opts.stdinDiff) args.push('--stdin-diff');
			return args;
		}
		case 'fim': {
			const preset = opts.preset === 'hybrid-deepseek' ? 'hybrid-deepseek' : 'sovereign';
			const maxTokens = Math.max(16, Math.min(512, Number(opts.maxTokens) || 128));
			return ['ide-bridge', 'fim', '--json', '--preset', preset, '--max-tokens', String(maxTokens)];
		}
		default:
			throw new Error(`unknown opencopilot ide-bridge subcommand: ${subcommand}`);
	}
}

function normalizeSeverity(raw) {
	const s = String(raw || '').trim().toLowerCase();
	if (s === 'critical' || s === 'high' || s === 'error') return 'error';
	if (s === 'medium' || s === 'warning' || s === 'warn') return 'warning';
	return 'info';
}

function parseGuardOutput(rawText, defaultFile = '') {
	const trimmed = String(rawText || '').trim();
	if (!trimmed) return [];
	let parsed;
	try {
		parsed = JSON.parse(trimmed);
	} catch {
		return [];
	}

	const findings = [];

	// Case 1: SARIF 2.1.0 (`runs[].results[]`)
	if (parsed && Array.isArray(parsed.runs)) {
		for (const run of parsed.runs) {
			const results = Array.isArray(run?.results) ? run.results : [];
			for (const res of results) {
				const loc = Array.isArray(res?.locations) && res.locations[0] ? res.locations[0].physicalLocation : null;
				const uri = loc?.artifactLocation?.uri || defaultFile;
				const region = loc?.region || {};
				const line = Math.max(1, Number(region.startLine) || 1);
				const column = Math.max(1, Number(region.startColumn) || 1);
				const endLine = Math.max(line, Number(region.endLine) || line);
				const endColumn = Math.max(column, Number(region.endColumn) || column + 1);

				let fix = null;
				const firstFix = Array.isArray(res?.fixes) ? res.fixes[0] : null;
				if (firstFix) {
					const rep = firstFix?.artifactChanges?.[0]?.replacements?.[0];
					fix = {
						title: String(firstFix.description?.text || 'Apply opencopilot quick fix'),
						replacement: rep?.insertedContent?.text ?? null,
					};
				}
				findings.push({
					ruleId: String(res.ruleId || 'opencopilot.guard'),
					severity: normalizeSeverity(res.level),
					message: String(res.message?.text || res.ruleId || 'Security finding'),
					file: normalizeRepoPath(uri),
					line,
					column,
					endLine,
					endColumn,
					remediation: String(res.properties?.remediation || ''),
					fix,
				});
			}
		}
		return findings;
	}

	// Case 2: JSON findings (`{ findings: [...] }` or `[...]`)
	const rows = Array.isArray(parsed)
		? parsed
		: (Array.isArray(parsed?.findings) ? parsed.findings : []);
	for (const row of rows) {
		if (!row || typeof row !== 'object') continue;
		const line = Math.max(1, Number(row.line ?? row.startLine ?? row.start_line) || 1);
		const column = Math.max(1, Number(row.column ?? row.startColumn ?? row.start_column) || 1);
		const endLine = Math.max(line, Number(row.endLine ?? row.end_line) || line);
		const endColumn = Math.max(column, Number(row.endColumn ?? row.end_column) || column + 1);
		const rawFix = row.fix || row.quick_fix || null;
		const fix = rawFix
			? (typeof rawFix === 'string'
				? { title: rawFix, replacement: null }
				: {
					title: String(rawFix.title || rawFix.description || 'Apply opencopilot quick fix'),
					replacement: typeof rawFix.replacement === 'string' ? rawFix.replacement : null,
				})
			: null;
		findings.push({
			ruleId: String(row.ruleId || row.rule_id || 'opencopilot.guard'),
			severity: normalizeSeverity(row.severity || row.level),
			message: String(row.message || row.title || row.ruleId || row.rule_id || 'Security finding'),
			file: normalizeRepoPath(row.file || row.path || defaultFile),
			line,
			column,
			endLine,
			endColumn,
			remediation: String(row.remediation || ''),
			fix,
		});
	}
	return findings;
}

const LOCAL_GUARD_PATTERNS = [
	{
		ruleId: 'opencopilot.secret.private_key',
		severity: 'error',
		regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
		message: 'Hardcoded private key detected',
		remediation: 'Move private key material into Lockbox/environment variables.',
		fix: { title: 'Redact private key placeholder', replacement: '[REDACTED:PRIVATE_KEY]' },
	},
	{
		ruleId: 'opencopilot.secret.api_key',
		severity: 'error',
		regex: /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b/,
		message: 'Hardcoded cloud or API credential detected',
		remediation: 'Load credentials via environment variables or AuthLoader.',
		fix: { title: 'Replace secret with env lookup', replacement: 'process.env.AITHER_API_KEY' },
	},
	{
		ruleId: 'opencopilot.sandbox.allow_same_origin',
		severity: 'error',
		regex: /sandbox\s*=\s*["'][^"']*allow-same-origin/i,
		message: 'Sandboxed iframe grants allow-same-origin (SEP-1865 violation)',
		remediation: 'Use sandbox="allow-scripts allow-forms allow-downloads" without allow-same-origin.',
		fix: { title: 'Remove allow-same-origin from sandbox', replacement: 'sandbox="allow-scripts allow-forms allow-downloads"' },
	},
	{
		ruleId: 'opencopilot.exec.shell_true',
		severity: 'warning',
		regex: /\bsubprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True/,
		message: 'Subprocess invoked with shell=True (command-injection risk)',
		remediation: 'Pass an explicit argument array with shell=False.',
		fix: null,
	},
];

function localStaticGuard(content, file = '') {
	const lines = String(content || '').split(/\r?\n/);
	const findings = [];
	for (let i = 0; i < lines.length; i += 1) {
		const lineText = lines[i];
		for (const pat of LOCAL_GUARD_PATTERNS) {
			const m = pat.regex.exec(lineText);
			if (m) {
				findings.push({
					ruleId: pat.ruleId,
					severity: pat.severity,
					message: pat.message,
					file: normalizeRepoPath(file),
					line: i + 1,
					column: m.index + 1,
					endLine: i + 1,
					endColumn: m.index + m[0].length + 1,
					remediation: pat.remediation,
					fix: pat.fix,
				});
			}
		}
	}
	return findings;
}

function buildFimPayload({
	prefix = '',
	suffix = '',
	language = '',
	file = '',
	preset = 'sovereign',
	maxTokens = 128,
	tierPolicy = null,
}) {
	const effectivePreset = (tierPolicy && tierPolicy.localOnly)
		? 'sovereign'
		: (preset === 'hybrid-deepseek' ? 'hybrid-deepseek' : 'sovereign');
	const trimmedPrefix = String(prefix || '').slice(-MAX_FIM_PREFIX_CHARS);
	const trimmedSuffix = String(suffix || '').slice(0, MAX_FIM_SUFFIX_CHARS);
	const redPre = redactSecrets(trimmedPrefix);
	const redSuf = redactSecrets(trimmedSuffix);
	return {
		prefix: redPre.text,
		suffix: redSuf.text,
		language: String(language || '').trim(),
		file: normalizeRepoPath(file),
		preset: effectivePreset,
		maxTokens: Math.max(16, Math.min(512, Number(maxTokens) || 128)),
		max_tokens: Math.max(16, Math.min(512, Number(maxTokens) || 128)),
		redactionCount: redPre.redactions.reduce((a, r) => a + r.count, 0) + redSuf.redactions.reduce((a, r) => a + r.count, 0),
	};
}

function cleanFimCompletion(raw) {
	let text = String(raw || '');
	text = text.replace(/^```[a-zA-Z0-9_-]*\r?\n/, '').replace(/\r?\n```$/, '');
	if (!text.trim()) return '';
	return text.slice(0, 2000);
}

// ---------------------------------------------------------------------------
// 4. URL / Path / awgit / Context Bus / URI / Auth / Decisions Helpers
// ---------------------------------------------------------------------------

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

function isLoopbackUrl(raw) {
	const trimmed = String(raw || '').trim();
	if (!trimmed || /[\u0000-\u0020\u007f]/.test(trimmed)) return false;
	try {
		const u = new URL(trimmed);
		if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
		if (u.username || u.password) return false;
		const schemeIdx = trimmed.indexOf('://');
		if (schemeIdx < 0) return false;
		const authority = trimmed.slice(schemeIdx + 3).split(/[/?#]/, 1)[0];
		if (!authority || authority.includes('@')) return false;
		const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
		return host === '127.0.0.1' || host === 'localhost' || host === '::1';
	} catch {
		return false;
	}
}

function isAllowedTierEndpoint(raw, tierPolicy = null, { rejectMcpGateway = true } = {}) {
	if (!isHttpUrl(raw)) return false;
	if (rejectMcpGateway && isMcpGatewayUrl(raw)) return false;
	const localOnly = Boolean(tierPolicy && (tierPolicy.localOnly || tierPolicy.allowRemoteMesh === false));
	if (localOnly && !isLoopbackUrl(raw)) return false;
	return true;
}

function buildLoopbackAuthHeaders(url, token, baseHeaders = {}) {
	const headers = { ...baseHeaders };
	if (token && isLoopbackUrl(url)) {
		headers.Authorization = `Bearer ${token}`;
	}
	return headers;
}

const ALLOWED_DECISIONS = new Set([
	'approve', 'reject', 'deny', 'defer', 'cancel',
	'allow', 'block', 'skip', 'dismiss', 'yes', 'no', 'modify',
]);

function validateDecisionChoice(raw) {
	const clean = String(raw ?? '').trim().toLowerCase();
	if (!clean || !ALLOWED_DECISIONS.has(clean)) {
		throw new Error(`Invalid or missing decision choice: ${String(raw ?? '')}`);
	}
	return clean;
}

function isMcpGatewayUrl(raw) {
	try {
		const u = new URL(String(raw || '').trim());
		if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
		const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
		if (host === '127.0.0.1' || host === 'localhost' || host === '::1') {
			return u.port === MCP_GATEWAY_LOCAL_PORT;
		}
		return MCP_GATEWAY_HOSTS.has(host);
	} catch {
		return false;
	}
}

function isSafeExternalHttpsUrl(raw) {
	try {
		const u = new URL(String(raw || '').trim());
		if (u.protocol !== 'https:') return false;
		const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
		if (!host || host === 'localhost' || host === '::1' || host.endsWith('.local')) return false;
		if (/^(?:127\.|10\.|192\.168\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host)) {
			return false;
		}
		return true;
	} catch {
		return false;
	}
}

function resolveSafeWorkspacePath(workspaceRoot, rawFile) {
	const root = path.resolve(String(workspaceRoot || process.cwd()));
	const rel = String(rawFile || '').trim();
	if (!rel || rel.includes('\0') || /[\r\n]/.test(rel)) {
		throw new Error('invalid file path');
	}
	const resolved = path.isAbsolute(rel) ? path.resolve(rel) : path.resolve(root, rel);
	const relative = path.relative(root, resolved);
	if (relative.startsWith('..') || path.isAbsolute(relative)) {
		throw new Error(`refusing path outside workspace root: ${rawFile}`);
	}
	return { absPath: resolved, relPath: normalizeRepoPath(relative) };
}

function parseAwcodeUri(uriLike) {
	const raw = typeof uriLike === 'string'
		? uriLike
		: `${uriLike?.scheme || 'awcode'}://${uriLike?.authority || ''}${uriLike?.path || ''}${uriLike?.query ? `?${uriLike.query}` : ''}`;
	let parsed;
	try {
		parsed = new URL(raw);
	} catch {
		return null;
	}
	if (parsed.protocol !== 'awcode:' && parsed.protocol !== 'vscode:') {
		return null;
	}
	const auth = parsed.hostname.toLowerCase();
	const routePath = parsed.pathname.replace(/^\/+/, '').toLowerCase();
	const q = parsed.searchParams;

	if (auth === 'open' || routePath === 'open') {
		const file = (q.get('file') || q.get('path') || '').trim();
		if (!file || file.includes('\0')) return null;
		const line = Math.max(1, Number.parseInt(q.get('line') || '1', 10) || 1);
		const col = Math.max(1, Number.parseInt(q.get('col') || q.get('column') || '1', 10) || 1);
		return { action: 'open', file, line, col };
	}
	if (routePath === 'decision' || routePath === 'decisions') {
		return { action: 'decision', id: (q.get('id') || '').trim() };
	}
	if (routePath === 'chat' || routePath === 'ask') {
		return { action: 'chat', prompt: (q.get('prompt') || q.get('q') || '').trim() };
	}
	if (routePath === 'guard') {
		return { action: 'guard', file: (q.get('file') || '').trim() };
	}
	return { action: 'unknown', authority: auth, path: routePath };
}

function buildContextBusPayload({
	workspaceRoot = '',
	repo = '',
	branch = '',
	activeFile = '',
	language = '',
	cursor = { line: 1, column: 1 },
	selection = '',
	diagnostics = [],
	osTier = 'aitheros',
	contextBusUrl = DEFAULT_CONTEXT_BUS_URL,
}) {
	const cleanFile = normalizeRepoPath(activeFile);
	const cleanRepo = String(repo || (workspaceRoot ? path.basename(workspaceRoot) : 'workspace')).trim();
	const cleanBranch = String(branch || '').trim();
	const line = Math.max(1, Number(cursor?.line) || 1);
	const col = Math.max(1, Number(cursor?.column) || 1);
	const loc = cleanFile ? `${cleanFile}:${line}:${col}` : cleanRepo;
	const title = cleanBranch ? `${cleanRepo}:${cleanBranch} — ${loc}` : `${cleanRepo} — ${loc}`;
	const redactedSel = redactSecrets(String(selection || '').slice(0, MAX_CONTEXT_SELECTION_CHARS)).text;

	const diagLines = (Array.isArray(diagnostics) ? diagnostics : [])
		.slice(0, 15)
		.map(d => {
			const sev = normalizeSeverity(d.severity).toUpperCase();
			const f = normalizeRepoPath(d.file || cleanFile);
			const ln = Math.max(1, Number(d.line) || 1);
			const msg = redactSecrets(String(d.message || '')).text.slice(0, 200);
			return `[${sev}] ${f}:${ln} ${msg}`;
		});

	const base = isHttpUrl(contextBusUrl) ? contextBusUrl.replace(/\/$/, '') : DEFAULT_CONTEXT_BUS_URL;
	return {
		source: 'awcode',
		url: `${base}/ide/awcode`,
		title: title.slice(0, 280),
		selection: redactedSel,
		console_errors: diagLines,
		ide: {
			editor: 'awcode',
			workspaceRoot: String(workspaceRoot || ''),
			repo: cleanRepo,
			branch: cleanBranch,
			file: cleanFile,
			language: String(language || ''),
			cursor: { line, column: col },
			diagnosticsCount: Array.isArray(diagnostics) ? diagnostics.length : 0,
			osTier: normalizeOsTier(osTier),
		},
	};
}

function parseAwgitLeaseOutput(raw) {
	const text = String(raw || '').trim();
	if (!text) return [];
	if (text.startsWith('[')) {
		try {
			const arr = JSON.parse(text);
			if (Array.isArray(arr)) {
				return arr
					.filter(item => item && typeof item === 'object' && (!item.status || String(item.status).toLowerCase() === 'active'))
					.map(item => ({
						path: normalizeRepoPath(item.target || item.path || ''),
						holder: String(item.actor || item.holder || 'unknown').trim(),
						leaseId: item.lease_id ? String(item.lease_id) : undefined,
					}))
					.filter(item => item.path);
			}
		} catch {
			// fall through to text parser
		}
	}
	const out = [];
	for (const line of text.split(/\r?\n/)) {
		const t = line.trim();
		if (!t || t.startsWith('#') || t.startsWith('No active') || t.startsWith('vcs:')) continue;
		const parts = t.split(/\s+/);
		if (parts.length >= 7 && parts[parts.length - 2] === 'until' && parts[1] === 'active') {
			out.push({ path: normalizeRepoPath(parts.slice(4, -2).join(' ')), holder: parts[2], leaseId: parts[0] });
			continue;
		}
		const m = t.match(/^([^\s]+)\s+\(([^)]+)\)/);
		if (m) out.push({ path: normalizeRepoPath(m[1]), holder: m[2].trim() });
	}
	return out;
}

function findLeaseConflicts(leases, targetPaths, currentActor = '') {
	const actor = String(currentActor || '').trim().toLowerCase();
	const targets = new Set((targetPaths || []).map(normalizeRepoPath).filter(Boolean));
	const conflicts = [];
	for (const lease of (leases || [])) {
		const lp = normalizeRepoPath(lease.path);
		if (!targets.has(lp)) continue;
		if (actor && String(lease.holder || '').trim().toLowerCase() === actor) continue;
		conflicts.push(lease);
	}
	return conflicts;
}

function buildSafeBlobCommitArgs({ base = 'HEAD', branch, message, paths, push = false }) {
	const cleanMsg = String(message || '').trim();
	if (!cleanMsg) throw new Error('commit message is required');
	const cleanBase = String(base || '').trim();
	if (!cleanBase || cleanBase.startsWith('-')) throw new Error('invalid base ref');
	const cleanPaths = (paths || []).map(normalizeRepoPath).filter(Boolean);
	if (cleanPaths.length === 0) throw new Error('at least one explicit path is required');
	for (const p of cleanPaths) {
		if (p.startsWith('-')) throw new Error(`refusing option-like pathspec: ${p}`);
	}
	const args = ['blob-commit', '--base', cleanBase];
	const cleanBranch = branch ? String(branch).trim() : '';
	if (cleanBranch) {
		if (cleanBranch.startsWith('-')) throw new Error('invalid branch ref');
		args.push('--branch', cleanBranch, '--advance', '--advance-retries', '3');
	}
	if (push) args.push('--push');
	args.push('-m', cleanMsg, '--', ...cleanPaths);
	return args;
}

function loadHarnessBearerToken({ env = process.env, homeDir = os.homedir(), fsImpl = fs } = {}) {
	const envTok = String(env.AWSH_HARNESS_TOKEN || env.AITHER_HARNESS_TOKEN || '').trim();
	if (envTok) return envTok;
	const aitherHome = (env.AITHER_HOME && env.AITHER_HOME.trim()) ? env.AITHER_HOME.trim() : path.join(homeDir, '.aither');
	const tokPath = path.join(aitherHome, 'harness_token');
	try {
		if (fsImpl.existsSync(tokPath)) {
			return String(fsImpl.readFileSync(tokPath, 'utf8')).trim();
		}
	} catch {
		// ignore
	}
	return '';
}

function loadSafeAuthSession({ env = process.env, homeDir = os.homedir(), fsImpl = fs } = {}) {
	const aitherHome = (env.AITHER_HOME && env.AITHER_HOME.trim()) ? env.AITHER_HOME.trim() : path.join(homeDir, '.aither');
	const authPath = path.join(aitherHome, 'auth.json');
	try {
		if (fsImpl.existsSync(authPath)) {
			const doc = JSON.parse(fsImpl.readFileSync(authPath, 'utf8'));
			const activeKey = doc?.active_profile || '';
			const profile = (activeKey && doc?.profiles?.[activeKey]) || null;
			return {
				signedIn: Boolean(profile && (profile.access_token || profile.username)),
				activeProfile: String(activeKey || ''),
				tenantSlug: String(profile?.tenant_slug || ''),
				username: String(profile?.username || ''),
			};
		}
	} catch {
		// ignore
	}
	return { signedIn: false, activeProfile: '', tenantSlug: '', username: '' };
}

function readLocalDecisionCards({ env = process.env, homeDir = os.homedir(), fsImpl = fs } = {}) {
	const aitherHome = (env.AITHER_HOME && env.AITHER_HOME.trim()) ? env.AITHER_HOME.trim() : path.join(homeDir, '.aither');
	const decDir = path.join(aitherHome, 'decisions');
	try {
		if (!fsImpl.existsSync(decDir)) return [];
		const out = [];
		for (const name of fsImpl.readdirSync(decDir)) {
			if (!name.endsWith('.json') || name === 'channels.json') continue;
			try {
				const card = JSON.parse(fsImpl.readFileSync(path.join(decDir, name), 'utf8'));
				if (card && typeof card === 'object' && String(card.status || 'open').toLowerCase() === 'open') {
					out.push(card);
				}
			} catch {
				// skip malformed card
			}
		}
		return out;
	} catch {
		return [];
	}
}

// ---------------------------------------------------------------------------
// 5. Shared `awconnect-next` <-> `awcode` Webview RPC Dispatcher & HTML Builder
// ---------------------------------------------------------------------------

function resolveBridgeMethod(msg) {
	if (!msg || typeof msg !== 'object') return null;
	const ch = msg.channel;
	if (ch !== BRIDGE_CHANNEL && ch !== LEGACY_BRIDGE_CHANNEL) return null;

	// Support both `#693`/`#695` `{ channel, id, type, payload }` and `#694` JSON-RPC `{ channel, jsonrpc, id, method, params }`
	const rawMethod = typeof msg.method === 'string' ? msg.method : (typeof msg.type === 'string' ? msg.type : '');
	if (!rawMethod || rawMethod === 'response' || rawMethod === 'event') return null;

	const aliases = {
		'workspace/getActiveInfo': 'workspace.getContext',
		'workspace/readContext': 'workspace.getContext',
		'workspace/openFile': 'workspace.openFile',
		'workspace/previewDiff': 'workspace.previewDiff',
		'workspace/applyEdit': 'workspace.applyEdit',
		'security/shield': 'opencopilot.shield',
		'security/guard': 'opencopilot.guard',
		'git/awgitCommit': 'awgit.safeCommit',
		'decisions/list': 'decisions.list',
		'decisions/respond': 'decisions.answer',
		'storage/get': 'storage.get',
		'storage/set': 'storage.set',
		'storage/remove': 'storage.remove',
		'auth/getSession': 'auth.getSession',
		'ui/openExternal': 'ui.openExternal',
		'host/init': 'host.init',
	};

	return {
		channel: ch,
		isJsonRpc: msg.jsonrpc === '2.0',
		id: msg.id,
		method: aliases[rawMethod] || rawMethod,
		payload: msg.payload !== undefined ? msg.payload : (msg.params !== undefined ? msg.params : {}),
	};
}

function createBridgeDispatcher(handlers) {
	return async function dispatch(msg) {
		const req = resolveBridgeMethod(msg);
		if (!req) return null;
		if (req.method === 'ready') {
			if (typeof handlers.onReady === 'function') {
				await handlers.onReady(req.payload);
			}
			return null;
		}
		const fn = handlers[req.method];
		const formatReply = (ok, result, error) => {
			if (req.id === undefined) return null;
			if (req.isJsonRpc) {
				return ok
					? { channel: req.channel, jsonrpc: '2.0', id: req.id, result }
					: { channel: req.channel, jsonrpc: '2.0', id: req.id, error: { code: -32000, message: String(error || 'bridge error') } };
			}
			return ok
				? { channel: req.channel, type: 'response', id: req.id, ok: true, result }
				: { channel: req.channel, type: 'response', id: req.id, ok: false, error: String(error || 'bridge error') };
		};
		if (typeof fn !== 'function') {
			return formatReply(false, null, `unsupported bridge method: ${req.method}`);
		}
		try {
			const result = await fn(req.payload || {});
			return formatReply(true, result, null);
		} catch (err) {
			return formatReply(false, null, err && err.message ? err.message : String(err));
		}
	};
}

function createWebviewNonce() {
	return crypto.randomBytes(16).toString('hex');
}

function buildWebviewHtml({
	cspSource = "'self'",
	nonce = createWebviewNonce(),
	scriptUri = '',
	styleUri = '',
	hostMeta = {},
	isExternalBundle = false,
}) {
	const safeMeta = JSON.stringify({
		channel: BRIDGE_CHANNEL,
		host: 'awcode',
		version: '0.2.0',
		externalBundle: Boolean(isExternalBundle),
		...hostMeta,
	}).replace(/</g, '\\u003c');

	const csp = [
		"default-src 'none'",
		`style-src ${cspSource}`,
		`script-src 'nonce-${nonce}' ${cspSource}`,
		`img-src ${cspSource} data: blob: https:`,
		`font-src ${cspSource} data:`,
		'connect-src http://127.0.0.1:* http://localhost:* https:',
		'frame-src about: blob: data:',
		"form-action 'none'",
	].join('; ');

	const styleLink = styleUri ? `<link rel="stylesheet" href="${styleUri}" />` : '';
	const scriptTag = scriptUri ? `<script nonce="${nonce}" type="${isExternalBundle ? 'module' : 'text/javascript'}" src="${scriptUri}"></script>` : '';

	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="${csp}" />
<title>awcopilot · awcode</title>
${styleLink}
</head>
<body>
<div id="root"></div>
<script nonce="${nonce}">window.__AITHER_AWCODE_HOST__ = ${safeMeta};</script>
${scriptTag}
</body>
</html>
`;
}

module.exports = {
	BRIDGE_CHANNEL,
	LEGACY_BRIDGE_CHANNEL,
	DEFAULT_CONTEXT_BUS_URL,
	DEFAULT_ROUTER_URL,
	DEFAULT_AWZEAL_URL,
	normalizeOsTier,
	getTierPolicy,
	resolveOsTier,
	findExecutableOnPath,
	resolveAwshShell,
	resolveOpencopilotBin,
	redactSecrets,
	localShieldInspect,
	normalizeShieldResult,
	buildIdeBridgeArgs,
	normalizeSeverity,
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
	resolveBridgeMethod,
	createBridgeDispatcher,
	createWebviewNonce,
	buildWebviewHtml,
};
