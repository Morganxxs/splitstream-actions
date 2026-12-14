import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

/**
 * Malware protection scanner.
 *
 * Static, dependency-free scan of repository files for common malicious
 * patterns: leaked credentials, obfuscated code execution, download-and-run
 * shell payloads, reverse shells, cryptominers, remote code loading, and
 * Unicode bidi-control characters used to hide code. Findings carry a
 * severity; callers decide the policy (the Action fails on high/critical).
 */

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  snippet: string;
}

export interface ScanRule {
  id: string;
  severity: Severity;
  message: string;
  pattern: RegExp;
}

export interface ScanOptions {
  /** Extra path substrings (relative, '/'-normalized) to skip. */
  ignore?: string[];
  /** Maximum file size to read, in bytes. Default 2 MiB. */
  maxFileBytes?: number;
}

const DEFAULT_IGNORE = [
  '.git/',
  'node_modules/',
  'dist/',
  'target/',
  'src/scanner.ts',
  'test/scanner.test.ts',
  'test/fixtures/',
];

export const SCAN_RULES: ScanRule[] = [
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

function snippetOf(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > 160 ? `${trimmed.slice(0, 157)}...` : trimmed;
}

/** Scans one text payload and returns every rule match. */
export function scanText(file: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.length === 0) continue;
    for (const rule of SCAN_RULES) {
      rule.pattern.lastIndex = 0;
      if (!rule.pattern.test(line)) continue;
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

function isIgnored(relPath: string, ignores: string[]): boolean {
  const normalized = relPath.split('\\').join('/');
  return ignores.some((entry) => normalized === entry || normalized.startsWith(entry) || normalized.includes(entry));
}

/**
 * Recursively scans a directory tree for malware indicators.
 * Skips binaries, symlinks, and ignored paths. Never follows symlinks.
 */
export function scanDirectory(rootDir: string, options: ScanOptions = {}): Finding[] {
  const ignores = [...DEFAULT_IGNORE, ...(options.ignore ?? [])];
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const findings: Finding[] = [];

  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = relative(rootDir, full);
      if (isIgnored(rel, ignores)) continue;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const stat = lstatSync(full);
      if (stat.size > maxBytes) continue;
      const content = readFileSync(full, 'utf8');
      if (content.includes('\u0000')) continue; // binary
      findings.push(...scanText(rel.split('\\').join('/'), content));
    }
  };

  walk(rootDir);
  return findings;
}

export function isBlocking(finding: Finding): boolean {
  return finding.severity === 'high' || finding.severity === 'critical';
}

export function formatFinding(finding: Finding): string {
  return `${finding.file}:${finding.line} [${finding.severity}] ${finding.rule}: ${finding.message}`;
}
