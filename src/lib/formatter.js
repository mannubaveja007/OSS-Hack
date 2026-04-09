/**
 * Output formatter for git-secrets-scanner
 * 
 * Supports three output modes:
 * - Table (default): Beautiful colored ASCII table
 * - JSON: Machine-readable output
 * - CSV: Spreadsheet-friendly format
 */

import chalk from 'chalk';
import Table from 'cli-table3';
import boxen from 'boxen';
import { SEVERITY_EMOJI, SECRET_STATUS, APP_NAME, APP_VERSION } from '../utils/constants.js';

/**
 * Format severity with emoji and color
 */
function formatSeverity(severity) {
  const emoji = SEVERITY_EMOJI[severity] || '⚪';
  const colors = {
    critical: chalk.bgRed.white.bold,
    high: chalk.bgHex('#FF6B00').white.bold,
    medium: chalk.bgYellow.black.bold,
    low: chalk.bgBlue.white.bold,
  };
  const colorFn = colors[severity] || chalk.white;
  return `${emoji} ${colorFn(` ${severity.toUpperCase()} `)}`;
}

/**
 * Format secret status
 */
function formatStatus(status) {
  if (status === SECRET_STATUS.ACTIVE) {
    return chalk.bgRed.white.bold(' ⚠ ACTIVE ');
  }
  return chalk.bgHex('#555').white(' 🗑 REMOVED ');
}

/**
 * Print the banner header
 */
export function printBanner() {
  const banner = boxen(
    chalk.bold.hex('#FF6B6B')('🔍 git-secrets-scanner') +
      '\n' +
      chalk.dim(`v${APP_VERSION}`) +
      '\n\n' +
      chalk.hex('#4ECDC4')('Scan git commit history for leaked secrets') +
      '\n' +
      chalk.dim('Find what was deleted but never truly gone.'),
    {
      padding: 1,
      margin: { top: 1, bottom: 1, left: 2, right: 2 },
      borderStyle: 'double',
      borderColor: '#FF6B6B',
      textAlignment: 'center',
    }
  );
  console.log(banner);
}

/**
 * Print scan configuration info
 */
export function printScanInfo(options) {
  console.log(
    chalk.dim('  ┌─────────────────────────────────────────────────────')
  );
  console.log(
    chalk.dim('  │  ') +
      chalk.bold('Repository: ') +
      chalk.cyan(options.repoPath)
  );
  console.log(
    chalk.dim('  │  ') +
      chalk.bold('Author:     ') +
      chalk.cyan(options.author)
  );
  console.log(
    chalk.dim('  │  ') +
      chalk.bold('Severity:   ') +
      chalk.cyan(`>= ${options.minSeverity}`)
  );
  console.log(
    chalk.dim('  │  ') +
      chalk.bold('Entropy:    ') +
      chalk.cyan(options.useEntropy ? 'Enabled' : 'Disabled')
  );
  console.log(
    chalk.dim('  └─────────────────────────────────────────────────────')
  );
  console.log('');
}

/**
 * Format results as a colored ASCII table
 */
export function formatTable(results) {
  if (results.findings.length === 0) {
    const msg = boxen(
      chalk.green.bold('✅ No secrets found!') +
        '\n\n' +
        chalk.dim(
          `Scanned ${results.totalCommitsScanned} commits by "${results.author}"`
        ) +
        '\n' +
        chalk.dim('The commit history appears clean.'),
      {
        padding: 1,
        margin: { top: 0, bottom: 1, left: 2, right: 2 },
        borderStyle: 'round',
        borderColor: 'green',
        textAlignment: 'center',
      }
    );
    console.log(msg);
    return;
  }

  // Findings table
  const table = new Table({
    head: [
      chalk.bold.white('#'),
      chalk.bold.white('Severity'),
      chalk.bold.white('Type'),
      chalk.bold.white('Secret'),
      chalk.bold.white('File'),
      chalk.bold.white('Commit'),
      chalk.bold.white('Date'),
      chalk.bold.white('Status'),
    ],
    colWidths: [5, 14, 26, 28, 30, 12, 14, 14],
    style: {
      head: [],
      border: ['dim'],
    },
    wordWrap: true,
  });

  results.findings.forEach((finding, i) => {
    table.push([
      chalk.dim(`${i + 1}`),
      formatSeverity(finding.severity),
      chalk.white(finding.secretType),
      chalk.yellow(finding.secretRedacted),
      chalk.cyan(truncate(finding.file, 28)),
      chalk.dim(finding.commitSha),
      chalk.dim(formatDate(finding.commitDate)),
      formatStatus(finding.status),
    ]);
  });

  console.log(table.toString());
  console.log('');

  // Summary box
  printSummary(results);
}

/**
 * Format results as JSON
 */
export function formatJSON(results) {
  const output = {
    meta: {
      tool: APP_NAME,
      version: APP_VERSION,
      scanDate: new Date().toISOString(),
      author: results.author,
      repoPath: results.repoPath,
      totalCommitsScanned: results.totalCommitsScanned,
    },
    summary: results.summary,
    findings: results.findings.map((f) => ({
      severity: f.severity,
      type: f.secretType,
      description: f.description,
      secretRedacted: f.secretRedacted,
      file: f.file,
      lineNumber: f.lineNumber,
      commitSha: f.commitShaFull,
      commitMessage: f.commitMessage,
      commitDate: f.commitDate,
      authorName: f.authorName,
      authorEmail: f.authorEmail,
      status: f.status,
    })),
  };

  return JSON.stringify(output, null, 2);
}

/**
 * Format results as CSV
 */
export function formatCSV(results) {
  const headers = [
    'Severity',
    'Type',
    'Description',
    'Secret (Redacted)',
    'File',
    'Line',
    'Commit SHA',
    'Commit Message',
    'Date',
    'Author',
    'Email',
    'Status',
  ];

  const rows = results.findings.map((f) =>
    [
      f.severity,
      `"${f.secretType}"`,
      `"${f.description}"`,
      `"${f.secretRedacted}"`,
      `"${f.file}"`,
      f.lineNumber,
      f.commitShaFull,
      `"${f.commitMessage.replace(/"/g, '""')}"`,
      `"${f.commitDate}"`,
      `"${f.authorName}"`,
      `"${f.authorEmail}"`,
      f.status,
    ].join(',')
  );

  return [headers.join(','), ...rows].join('\n');
}

/**
 * Print the summary box
 */
export function printSummary(results) {
  const { summary } = results;

  const activeCount = results.findings.filter(
    (f) => f.status === SECRET_STATUS.ACTIVE
  ).length;
  const removedCount = results.findings.filter(
    (f) => f.status === SECRET_STATUS.REMOVED
  ).length;

  let summaryText = '';
  summaryText += chalk.bold('📊 Scan Summary\n\n');
  summaryText += `   Commits scanned:  ${chalk.bold(results.totalCommitsScanned)}\n`;
  summaryText += `   Secrets found:    ${chalk.bold(summary.total)}\n\n`;

  summaryText += `   ${SEVERITY_EMOJI.critical} Critical:  ${chalk.red.bold(summary.critical)}\n`;
  summaryText += `   ${SEVERITY_EMOJI.high} High:      ${chalk.hex('#FF6B00').bold(summary.high)}\n`;
  summaryText += `   ${SEVERITY_EMOJI.medium} Medium:    ${chalk.yellow.bold(summary.medium)}\n`;
  summaryText += `   ${SEVERITY_EMOJI.low} Low:       ${chalk.blue.bold(summary.low)}\n\n`;

  summaryText += chalk.dim('   ─────────────────────────────\n\n');

  if (activeCount > 0) {
    summaryText += chalk.bgRed.white.bold(` ⚠ ${activeCount} SECRET(S) STILL ACTIVE IN CODE `) + '\n';
    summaryText += chalk.red('   These secrets are still present in the current codebase!\n');
    summaryText += chalk.red('   Rotate them immediately.\n');
  }

  if (removedCount > 0) {
    summaryText += chalk.yellow(
      `\n   🗑  ${removedCount} secret(s) were removed but remain in git history.`
    );
    summaryText += chalk.dim(
      '\n   Consider using git-filter-repo or BFG Repo-Cleaner to purge.'
    );
  }

  const summaryBox = boxen(summaryText, {
    padding: 1,
    margin: { top: 0, bottom: 1, left: 2, right: 2 },
    borderStyle: 'round',
    borderColor: summary.critical > 0 ? 'red' : summary.high > 0 ? 'yellow' : 'green',
  });

  console.log(summaryBox);
}

/**
 * Print header for multi-repo scan (GitHub username mode)
 */
export function printMultiRepoHeader(username, repos) {
  const repoList = repos
    .slice(0, 10)
    .map((r) => `  ${chalk.cyan(r.name)} ${chalk.dim(`(${r.language}, ⭐ ${r.stars})`)}`)
    .join('\n');
  
  const more = repos.length > 10 ? `\n  ${chalk.dim(`... and ${repos.length - 10} more`)}` : '';

  console.log(
    chalk.bold(`\n  📦 Repositories for ${chalk.hex('#4ECDC4')(username)}:\n`)
  );
  console.log(repoList + more);
  console.log('');
}

/**
 * Print separator between repos during multi-repo scan
 */
export function printRepoSeparator(index, total, repoName, language, stars) {
  const header = chalk.dim('━'.repeat(60));
  console.log(header);
  console.log(
    `  ${chalk.bold.hex('#4ECDC4')(`[${index}/${total}]`)} ${chalk.bold(repoName)} ` +
    chalk.dim(`(${language}, ⭐ ${stars})`)
  );
  console.log(header);
}

/**
 * Print combined summary for multi-repo scan
 */
export function printMultiRepoSummary(combined, username, totalRepos) {
  const { summary } = combined;

  let text = '';
  text += chalk.bold.hex('#FF6B6B')('🔍 FULL SCAN REPORT') + '\n';
  text += chalk.dim(`   GitHub User: ${username}`) + '\n\n';

  text += `   Repositories scanned:     ${chalk.bold(totalRepos)}\n`;
  text += `   Repos with secrets:       ${chalk.bold(combined.reposWithSecrets)}${combined.reposWithSecrets > 0 ? chalk.red(' ⚠') : chalk.green(' ✓')}\n`;
  text += `   Total commits scanned:    ${chalk.bold(combined.totalCommitsScanned)}\n`;
  text += `   Total secrets found:      ${chalk.bold(summary.total)}\n\n`;

  text += `   ${SEVERITY_EMOJI.critical} Critical:  ${chalk.red.bold(summary.critical)}\n`;
  text += `   ${SEVERITY_EMOJI.high} High:      ${chalk.hex('#FF6B00').bold(summary.high)}\n`;
  text += `   ${SEVERITY_EMOJI.medium} Medium:    ${chalk.yellow.bold(summary.medium)}\n`;
  text += `   ${SEVERITY_EMOJI.low} Low:       ${chalk.blue.bold(summary.low)}\n`;

  // Per-repo breakdown
  if (combined.perRepo && combined.perRepo.some((r) => r.secrets > 0)) {
    text += '\n' + chalk.dim('   ─────────────────────────────') + '\n\n';
    text += chalk.bold('   📦 Breakdown by Repository:\n\n');

    const repoTable = new Table({
      head: [
        chalk.bold.white('Repository'),
        chalk.bold.white('🔴'),
        chalk.bold.white('🟠'),
        chalk.bold.white('🟡'),
        chalk.bold.white('🔵'),
        chalk.bold.white('Total'),
      ],
      colWidths: [30, 8, 8, 8, 8, 8],
      style: { head: [], border: ['dim'] },
    });

    for (const repo of combined.perRepo) {
      if (repo.secrets > 0) {
        repoTable.push([
          chalk.cyan(repo.name),
          chalk.red(repo.critical || 0),
          chalk.hex('#FF6B00')(repo.high || 0),
          chalk.yellow(repo.medium || 0),
          chalk.blue(repo.low || 0),
          chalk.bold(repo.secrets),
        ]);
      }
    }

    text += repoTable.toString() + '\n';
  }

  const borderColor = summary.critical > 0 ? 'red' : summary.high > 0 ? 'yellow' : 'green';
  
  const summaryBox = boxen(text, {
    padding: 1,
    margin: { top: 1, bottom: 1, left: 2, right: 2 },
    borderStyle: 'double',
    borderColor,
  });

  console.log(summaryBox);
}

/**
 * Helper: Truncate a string to max length
 */
function truncate(str, maxLen) {
  if (!str) return '';
  if (str.length <= maxLen) return str;
  return '…' + str.substring(str.length - maxLen + 1);
}

/**
 * Helper: Format a date string to YYYY-MM-DD
 */
function formatDate(dateStr) {
  if (!dateStr || dateStr === 'Unknown') return 'Unknown';
  try {
    return dateStr.substring(0, 10);
  } catch {
    return dateStr;
  }
}
