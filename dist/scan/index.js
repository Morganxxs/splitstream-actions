import { createRequire as __WEBPACK_EXTERNAL_createRequire } from "module";
/******/ // The require scope
/******/ var __nccwpck_require__ = {};
/******/ 
/************************************************************************/
/******/ /* webpack/runtime/compat get default export */
/******/ (() => {
/******/ 	// getDefaultExport function for compatibility with non-harmony modules
/******/ 	__nccwpck_require__.n = (module) => {
/******/ 		var getter = module && module.__esModule ?
/******/ 			() => (module['default']) :
/******/ 			() => (module);
/******/ 		__nccwpck_require__.d(getter, { a: getter });
/******/ 		return getter;
/******/ 	};
/******/ })();
/******/ 
/******/ /* webpack/runtime/define property getters */
/******/ (() => {
/******/ 	// define getter functions for harmony exports
/******/ 	__nccwpck_require__.d = (exports, definition) => {
/******/ 		for(var key in definition) {
/******/ 			if(__nccwpck_require__.o(definition, key) && !__nccwpck_require__.o(exports, key)) {
/******/ 				Object.defineProperty(exports, key, { enumerable: true, get: definition[key] });
/******/ 			}
/******/ 		}
/******/ 	};
/******/ })();
/******/ 
/******/ /* webpack/runtime/hasOwnProperty shorthand */
/******/ (() => {
/******/ 	__nccwpck_require__.o = (obj, prop) => (Object.prototype.hasOwnProperty.call(obj, prop))
/******/ })();
/******/ 
/************************************************************************/
var __webpack_exports__ = {};

;// CONCATENATED MODULE: external "node:process"
const external_node_process_namespaceObject = __WEBPACK_EXTERNAL_createRequire(import.meta.url)("node:process");
var external_node_process_default = /*#__PURE__*/__nccwpck_require__.n(external_node_process_namespaceObject);
;// CONCATENATED MODULE: external "node:fs"
const external_node_fs_namespaceObject = __WEBPACK_EXTERNAL_createRequire(import.meta.url)("node:fs");
;// CONCATENATED MODULE: external "node:path"
const external_node_path_namespaceObject = __WEBPACK_EXTERNAL_createRequire(import.meta.url)("node:path");
;// CONCATENATED MODULE: ./src/scanner.ts


const DEFAULT_IGNORE = [
    '.git/',
    'node_modules/',
    'dist/',
    'target/',
    'src/scanner.ts',
    'test/scanner.test.ts',
    'test/fixtures/',
];
const SCAN_RULES = [
    {
        id: 'private-key',
        severity: 'critical',
        message: 'Embedded private key block',
        pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
    },
    {
        id: 'stellar-secret-key',
        severity: 'critical',
        message: 'Hardcoded Stellar secret key (S... strkey)',
        pattern: /\bS[A-Z2-7]{55}\b/,
    },
    {
        id: 'github-token',
        severity: 'high',
        message: 'Hardcoded GitHub token',
        pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b/,
    },
    {
        id: 'aws-access-key',
        severity: 'high',
        message: 'Hardcoded AWS access key id',
        pattern: /\bAKIA[0-9A-Z]{16}\b/,
    },
    {
        id: 'slack-token',
        severity: 'high',
        message: 'Hardcoded Slack token',
        pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
    },
    {
        id: 'obfuscated-eval',
        severity: 'high',
        message: 'eval() over decoded or unescaped input',
        pattern: /\beval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\b/,
    },
    {
        id: 'new-function',
        severity: 'medium',
        message: 'Dynamic code construction with new Function()',
        pattern: /\bnew\s+Function\s*\(/,
    },
    {
        id: 'download-and-run',
        severity: 'critical',
        message: 'Downloaded content piped directly to a shell',
        pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/,
    },
    {
        id: 'base64-to-shell',
        severity: 'high',
        message: 'Base64-decoded payload piped to a shell',
        pattern: /\bbase64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh)\b/,
    },
    {
        id: 'reverse-shell',
        severity: 'critical',
        message: 'Reverse shell indicator',
        pattern: /\/dev\/tcp\/|\bnc\s+-e\s+|\bbash\s+-i\s+>&/,
    },
    {
        id: 'crypto-miner',
        severity: 'high',
        message: 'Cryptominer indicator',
        pattern: /stratum\+tcp:\/\/|\bxmrig\b|\bcoinhive\b|\bcryptonight\b/i,
    },
    {
        id: 'remote-require',
        severity: 'high',
        message: 'Code loaded at runtime from a remote URL',
        pattern: /\b(?:require|import)\s*\(\s*['"]https?:\/\//,
    },
    {
        id: 'bidi-control',
        severity: 'medium',
        message: 'Unicode bidirectional control character can hide code',
        pattern: /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/,
    },
    {
        id: 'hardcoded-secret',
        severity: 'medium',
        message: 'Hardcoded secret-looking assignment',
        pattern: /\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]/i,
    },
];
function snippetOf(line) {
    const trimmed = line.trim();
    return trimmed.length > 160 ? `${trimmed.slice(0, 157)}...` : trimmed;
}
/** Scans one text payload and returns every rule match. */
function scanText(file, content) {
    const findings = [];
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length === 0)
            continue;
        for (const rule of SCAN_RULES) {
            rule.pattern.lastIndex = 0;
            if (!rule.pattern.test(line))
                continue;
            findings.push({
                file,
                line: i + 1,
                rule: rule.id,
                severity: rule.severity,
                message: rule.message,
                snippet: snippetOf(line),
            });
        }
    }
    return findings;
}
function isIgnored(relPath, ignores) {
    const normalized = relPath.split('\\').join('/');
    return ignores.some((entry) => normalized === entry || normalized.startsWith(entry) || normalized.includes(entry));
}
/**
 * Recursively scans a directory tree for malware indicators.
 * Skips binaries, symlinks, and ignored paths. Never follows symlinks.
 */
function scanDirectory(rootDir, options = {}) {
    const ignores = [...DEFAULT_IGNORE, ...(options.ignore ?? [])];
    const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
    const findings = [];
    const walk = (dir) => {
        for (const entry of (0,external_node_fs_namespaceObject.readdirSync)(dir, { withFileTypes: true })) {
            const full = (0,external_node_path_namespaceObject.join)(dir, entry.name);
            const rel = (0,external_node_path_namespaceObject.relative)(rootDir, full);
            if (isIgnored(rel, ignores))
                continue;
            if (entry.isSymbolicLink())
                continue;
            if (entry.isDirectory()) {
                walk(full);
                continue;
            }
            if (!entry.isFile())
                continue;
            const stat = (0,external_node_fs_namespaceObject.lstatSync)(full);
            if (stat.size > maxBytes)
                continue;
            const content = (0,external_node_fs_namespaceObject.readFileSync)(full, 'utf8');
            if (content.includes('\u0000'))
                continue; // binary
            findings.push(...scanText(rel.split('\\').join('/'), content));
        }
    };
    walk(rootDir);
    return findings;
}
function isBlocking(finding) {
    return finding.severity === 'high' || finding.severity === 'critical';
}
function formatFinding(finding) {
    return `${finding.file}:${finding.line} [${finding.severity}] ${finding.rule}: ${finding.message}`;
}

;// CONCATENATED MODULE: ./src/scan-cli.ts


/**
 * Standalone runner for the malware scanner.
 *
 * CI runs it on every pull request (`npm run scan`). Git history is scanned as
 * often as the working tree, so a high/critical finding must be fixed in the
 * commit, not skipped locally. Exits 1 when any high or critical finding is
 * present; low/medium findings are annotations only.
 */
const root = (external_node_process_default()).argv[2] ?? external_node_process_default().cwd();
const findings = scanDirectory(root);
const blocking = findings.filter(isBlocking);
for (const finding of findings) {
    const level = isBlocking(finding) ? 'error' : 'warning';
    console.log(`::${level} file=${finding.file},line=${finding.line},title=${finding.rule}::${formatFinding(finding)}`);
}
if (blocking.length > 0) {
    console.error(`malware scan failed: ${blocking.length} high/critical finding(s) in ${root}`);
    (external_node_process_default()).exitCode = 1;
}
else {
    console.log(`malware scan OK: ${findings.length} low/medium finding(s) in ${root}`);
}

