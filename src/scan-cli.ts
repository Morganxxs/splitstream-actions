import * as core from '@actions/core';
import { writeFileSync } from 'node:fs';
import process from 'node:process';
import {
  formatFinding,
  isBlocking,
  parseScanArgs,
  renderFindingsJson,
  renderFindingsSummaryMarkdown,
  scanDirectory,
} from './scanner.js';

/**
 * Standalone runner for the malware scanner.
 *
 * CI runs it on every pull request (`npm run scan`). Git history is scanned as
 * often as the working tree, so a high/critical finding must be fixed in the
 * commit, not skipped locally. Exits 1 when any high or critical finding is
 * present; low/medium findings are annotations only. When running in GitHub
 * Actions, a markdown table of findings is also written to the job summary
 * (`core.summary`) so reviewers see them on the run page.
 *
 * Usage: scan [root] [--format text|json] [--output <path>]
 *   --format json   print a JSON report ({ version, total, blocking, findings[] },
 *                   each finding with file, line, rule, severity, message) to
 *                   stdout instead of annotations; status lines go to stderr.
 *   --output path   also write the JSON report to <path> (any format).
 */
let args;
try {
  args = parseScanArgs(process.argv.slice(2));
} catch (error) {
  console.error(`scan: ${(error as Error).message}`);
  console.error('usage: scan [root] [--format text|json] [--output <path>]');
  process.exit(2);
}
const root = args.root ?? process.cwd();
const findings = scanDirectory(root);
const blocking = findings.filter(isBlocking);
const json = args.format === 'json';

if (json) {
  process.stdout.write(renderFindingsJson(findings));
} else {
  for (const finding of findings) {
    const level = isBlocking(finding) ? 'error' : 'warning';
    console.log(
      `::${level} file=${finding.file},line=${finding.line},title=${finding.rule}::${formatFinding(finding)}`,
    );
  }
}

if (args.output !== undefined) {
  writeFileSync(args.output, renderFindingsJson(findings));
}

if (process.env.GITHUB_STEP_SUMMARY) {
  await core.summary.addRaw(renderFindingsSummaryMarkdown(findings), true).write();
}

const status = json ? console.error : console.log;
if (blocking.length > 0) {
  console.error(`malware scan failed: ${blocking.length} high/critical finding(s) in ${root}`);
  process.exitCode = 1;
} else {
  status(`malware scan OK: ${findings.length} low/medium finding(s) in ${root}`);
}
