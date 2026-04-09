#!/usr/bin/env node

/**
 * git-secrets-scanner (gss)
 * 
 * 🔍 Scan git commit history for leaked secrets, API keys,
 *    and tokens by username.
 * 
 * Find what was deleted but never truly gone.
 * 
 * Usage:
 *   gss scan --username "github-user"                       ← Auto-scan all repos!
 *   gss scan --url "https://github.com/user/repo"           ← Scan remote repo
 *   gss scan --author "username" --repo /path/to/repo       ← Scan local repo
 */

import { Command } from 'commander';
import { APP_NAME, APP_VERSION, APP_DESCRIPTION } from '../src/utils/constants.js';
import { executeScan } from '../src/commands/scan.js';
import { executeWorker } from '../src/commands/worker.js';

const program = new Command();

program
  .name(APP_NAME)
  .description(APP_DESCRIPTION)
  .version(APP_VERSION, '-v, --version', 'Display version number');

program
  .command('worker')
  .description('Start a background worker to process cloud scanning jobs')
  .requiredOption('--redis <url>', 'Redis connection URL (e.g. redis://localhost:6379)')
  .action(async (options) => {
    try {
      await executeWorker(options);
    } catch (err) {
      console.error(`\n  Error: ${err.message}\n`);
      process.exit(1);
    }
  });

program
  .command('scan')
  .description('Scan git commit history for secrets by a specific author')
  .option('-u, --username <github-user>', 'GitHub username — auto-fetches & scans ALL public repos')
  .option('--url <repo-url>', 'Remote GitHub repo URL to clone and scan')
  .option('-a, --author <name>', 'Git author name or email to filter (for local/url mode)')
  .option('-r, --repo <path>', 'Path to local git repository', '.')
  .option(
    '-f, --format <type>',
    'Output format: table, json, csv',
    'table'
  )
  .option(
    '-s, --severity <level>',
    'Minimum severity: low, medium, high, critical',
    'low'
  )
  .option('-e, --entropy', 'Enable entropy-based detection', false)
  .option('-o, --output <file>', 'Write results to a file')
  .option(
    '-m, --max-commits <number>',
    'Maximum number of commits to scan per repo',
    '1000'
  )
  .option('--redis <url>', 'Redis URL to run auto-scans distributed across cloud workers')
  .action(async (options) => {
    try {
      // Validate: at least one mode must be specified
      if (!options.username && !options.url && !options.author) {
        console.error('\n  Error: You must specify one of:');
        console.error('    --username <github-user>   Scan all public repos of a GitHub user');
        console.error('    --url <repo-url>           Scan a remote GitHub repo');
        console.error('    --author <name> --repo .   Scan a local git repo\n');
        process.exit(1);
      }

      options.maxCommits = parseInt(options.maxCommits, 10);
      await executeScan(options);
    } catch (err) {
      console.error(`\n  Error: ${err.message}\n`);
      if (process.env.DEBUG) {
        console.error(err.stack);
      }
      process.exit(1);
    }
  });

// Default command: show help if no command provided
program.addHelpText(
  'after',
  `
Examples:
  ${`\x1b[36m` /* cyan */}Auto-scan GitHub user locally:${`\x1b[0m`}
  $ gsec scan --username "mannubaveja007"

  ${`\x1b[36m`}Distributed scan across cloud workers:${`\x1b[0m`}
  $ gsec worker --redis redis://localhost:6379          (Run on node 1)
  $ gsec worker --redis redis://localhost:6379          (Run on node 2)
  $ gsec scan --username "torvalds" --redis redis://localhost:6379

  ${`\x1b[36m`}Scan a remote repo:${`\x1b[0m`}
  $ gsec scan --url "https://github.com/user/repo"

  ${`\x1b[36m`}Scan a local repo:${`\x1b[0m`}
  $ gsec scan --author "john.doe" --repo ./myapp
`
);

program.parse(process.argv);

// Show help if no arguments
if (!process.argv.slice(2).length) {
  program.outputHelp();
}
