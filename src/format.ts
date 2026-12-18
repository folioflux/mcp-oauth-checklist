import type { CheckResult, Group, Report, Status } from './types.js';

const LABEL: Record<Status, string> = { pass: 'PASS', warn: 'WARN', fail: 'FAIL', skip: 'SKIP' };

const GROUP_ORDER: Group[] = [
  'Resource server',
  'Protected resource metadata',
  'Authorization server metadata',
  'Client registration',
  'Tokens',
];

export interface TextOptions {
  /** Print details for passing and skipped checks too. Default: false. */
  verbose?: boolean;
}

/** A plain-text report. It contains no timestamps, so the same server gives the same report. */
export function formatText(report: Report, options: TextOptions = {}): string {
  const lines: string[] = [`mcp-oauth-check ${report.target}`, ''];
  for (const group of GROUP_ORDER) {
    const checks = report.checks.filter((check) => check.group === group);
    if (checks.length === 0) continue;
    lines.push(group);
    for (const check of checks) lines.push(...formatCheck(check, options.verbose ?? false));
    lines.push('');
  }
  const { pass, warn, fail, skip } = report.summary;
  const verdict = fail > 0 ? 'NOT READY' : warn > 0 ? 'READY WITH WARNINGS' : 'READY';
  lines.push(
    `Result: ${verdict} (${fail} failed, ${warn} warnings, ${pass} passed, ${skip} skipped)`,
  );
  return `${lines.join('\n')}\n`;
}

function formatCheck(check: CheckResult, verbose: boolean): string[] {
  const lines = [`  ${LABEL[check.status]}  ${check.title}  [${check.id}, ${check.requirement}]`];
  const showDetail = verbose || check.status === 'fail' || check.status === 'warn';
  if (showDetail && check.detail !== '') lines.push(...wrap(check.detail, 6));
  if ((check.status === 'fail' || check.status === 'warn') && check.reference !== undefined) {
    lines.push(`      See ${check.reference}`);
  }
  return lines;
}

function wrap(text: string, indent: number, width = 100): string[] {
  const pad = ' '.repeat(indent);
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(/\s+/)) {
    if (line !== '' && pad.length + line.length + 1 + word.length > width) {
      lines.push(pad + line);
      line = word;
    } else {
      line = line === '' ? word : `${line} ${word}`;
    }
  }
  if (line !== '') lines.push(pad + line);
  return lines;
}

export function formatJson(report: Report): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
