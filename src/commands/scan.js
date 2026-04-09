/**
 * Scan command implementation
 * 
 * Supports three modes:
 * 1. Local repo scan:   gss scan --author "user" --repo /path/to/repo
 * 2. GitHub user scan:  gss scan --username "github-user"
 * 3. Remote URL scan:   gss scan --url "https://github.com/user/repo" --author "user"
 */

import ora from 'ora';
import chalk from 'chalk';
import { writeFileSync } from 'fs';
import path from 'path';

import { isGitRepo, getRepoName, getAuthorCommitCount } from '../lib/git.js';
import { runScan } from '../lib/scanner.js';
import {
  fetchUserRepos,
  parseGitHubUrl,
  cloneRepo,
  cleanupDir,
  getTempDir,
  isValidGithubUsername,
} from '../lib/github.js';
import { createScanQueue, createQueueEvents } from '../lib/queue.js';
import { Job } from 'bullmq';
import {
  printBanner,
  printScanInfo,
  formatTable,
  formatJSON,
  formatCSV,
  printSummary,
  printMultiRepoHeader,
  printRepoSeparator,
  printMultiRepoSummary,
} from '../lib/formatter.js';
import { OUTPUT_FORMAT, DEFAULTS, SEVERITY_ORDER, SEVERITY } from '../utils/constants.js';
import logger from '../utils/logger.js';

/**
 * Execute the scan command
 * 
 * @param {Object} options - Command options from commander
 */
export async function executeScan(options) {
  const {
    repo,
    author,
    username,
    url,
    format = DEFAULTS.FORMAT,
    severity = DEFAULTS.MIN_SEVERITY,
    entropy = false,
    output = null,
    maxCommits = DEFAULTS.MAX_COMMITS,
  } = options;

  // ── Banner ──────────────────────────────
  printBanner();

  // ── Determine scan mode ─────────────────
  if (username) {
    await executeGitHubUserScan(options);
  } else if (url) {
    await executeRemoteRepoScan(options);
  } else {
    await executeLocalRepoScan(options);
  }
}

/**
 * Mode 1: Scan a local git repository
 */
async function executeLocalRepoScan(options) {
  const {
    repo = DEFAULTS.REPO_PATH,
    author,
    format = DEFAULTS.FORMAT,
    severity = DEFAULTS.MIN_SEVERITY,
    entropy = false,
    output = null,
    maxCommits = DEFAULTS.MAX_COMMITS,
  } = options;

  const repoPath = path.resolve(repo);

  if (!isGitRepo(repoPath)) {
    logger.error(`"${repoPath}" is not a valid Git repository.`);
    logger.dim('Make sure the path points to a directory with a .git folder.');
    logger.dim('');
    logger.dim('💡 Tip: You can scan GitHub repos automatically:');
    logger.dim('   gss scan --username "github-username"');
    logger.dim('   gss scan --url "https://github.com/user/repo" --author "user"');
    process.exit(1);
  }

  if (!author) {
    logger.error('Author is required. Use --author to specify a git username or email.');
    logger.dim('Usage: gss scan --author "john.doe" --repo /path/to/repo');
    process.exit(1);
  }

  const repoName = getRepoName(repoPath);
  const totalCommits = getAuthorCommitCount(repoPath, author);

  if (totalCommits === 0) {
    logger.warn(`No commits found for author "${author}" in ${repoName}.`);
    logger.dim('Try a different author name or email. Check with:');
    logger.dim(`  git log --all --format="%an <%ae>" | sort -u`);
    process.exit(0);
  }

  printScanInfo({ repoPath: repoName, author, minSeverity: severity, useEntropy: entropy });
  logger.info(`Found ${chalk.bold(totalCommits)} commits by "${chalk.bold(author)}" in ${chalk.bold(repoName)}`);
  logger.blank();

  const results = await scanRepoWithSpinner(repoPath, author, severity, maxCommits, entropy);
  outputResults(results, format, output);
}

/**
 * Mode 2: Scan all public repos of a GitHub user automatically
 */
async function executeGitHubUserScan(options) {
  const {
    username,
    format = DEFAULTS.FORMAT,
    severity = DEFAULTS.MIN_SEVERITY,
    entropy = false,
    output = null,
    maxCommits = DEFAULTS.MAX_COMMITS,
    redis = null,
  } = options;

  if (!isValidGithubUsername(username)) {
    logger.error(`"${username}" is not a valid GitHub username.`);
    process.exit(1);
  }

  // ── Fetch repos ─────────────────────────
  const fetchSpinner = ora({
    text: `Fetching repositories for ${chalk.bold(username)} from GitHub...`,
    color: 'cyan',
    spinner: 'dots12',
  }).start();

  let repos;
  try {
    repos = await fetchUserRepos(username);
  } catch (err) {
    fetchSpinner.fail(chalk.red(err.message));
    process.exit(1);
  }

  if (repos.length === 0) {
    fetchSpinner.fail(chalk.yellow(`No public repositories found for "${username}".`));
    process.exit(0);
  }

  fetchSpinner.succeed(
    chalk.green(`Found ${chalk.bold(repos.length)} public repositories for ${chalk.bold(username)}`)
  );
  logger.blank();

  // ── Print repo list ─────────────────────
  printMultiRepoHeader(username, repos);

  printScanInfo({
    repoPath: `github.com/${username} (${repos.length} repos)`,
    author: username,
    minSeverity: severity,
    useEntropy: entropy,
  });

  // ── Scan each repo ──────────────────────
  let allResults = [];
  let totalSecretsFound = 0;

  if (redis) {
    // === DISTRIBUTED CLOUD MODE ===
    const scanSpinner = ora({
      text: chalk.magenta(`Dispatching ${repos.length} repos to Redis Queue...`),
      color: 'magenta',
      spinner: 'dots12',
    }).start();

    try {
      const queue = createScanQueue(redis);
      const queueEvents = createQueueEvents(redis);
      
      // Prevent Node.js MaxListenersExceededWarning for bulk queues
      queue.setMaxListeners?.(0);
      queueEvents.setMaxListeners?.(0); 

      // Drain stale/failed jobs from previous runs
      scanSpinner.text = chalk.magenta('Clearing stale jobs from previous runs...');
      try {
        await queue.obliterate({ force: true });
      } catch {
        // obliterate may fail on older Redis, fall through
      }

      // Create Bulk jobs
      const jobsToPush = repos.map((repo) => ({
        name: 'scan-repo',
        data: {
          repo,
          author: username,
          severity,
          entropy,
          maxCommits,
        },
      }));

      const addedJobs = await queue.addBulk(jobsToPush);
      scanSpinner.text = chalk.magenta(`Waiting for cloud workers to finish ${repos.length} tasks...`);

      let completedCount = 0;
      let runningSecretsFound = 0;

      // ── Enable Ctrl+D listener for intermediate stats ──
      if (process.stdin.isTTY) {
        process.stdin.setRawMode?.(true);
        process.stdin.resume();
        process.stdin.on('data', (key) => {
          // Ctrl+C to exit
          if (key.toString() === '\u0003') {
            process.exit();
          }
          // Ctrl+D to show intermediate status
          if (key.toString() === '\u0004') {
            scanSpinner.clear();
            console.log(
              chalk.bgBlue.white.bold('\n 📊 LIVE STATUS ') + 
              chalk.blue(` Completed: ${completedCount}/${repos.length} | Total Secrets So Far: ${runningSecretsFound}\n`)
            );
            scanSpinner.start();
          }
        });
      }

      queueEvents.on('completed', async ({ jobId, returnvalue }) => {
        completedCount++;
        
        try {
          // returnvalue comes back as a JSON string from Redis
          const res = typeof returnvalue === 'string' ? JSON.parse(returnvalue) : returnvalue;
          const secrets = res?.summary?.total || 0;
          runningSecretsFound += secrets;

          scanSpinner.clear();
          if (secrets > 0) {
            console.log(chalk.red(`  ⚠ [${completedCount}/${repos.length}] ${res.repoName} — Found ${secrets} secrets!`));
          } else {
            console.log(chalk.green(`  ✔ [${completedCount}/${repos.length}] ${res.repoName || `Job ${jobId}`} — Clean`));
          }
        } catch (e) {
          scanSpinner.clear();
          console.log(chalk.green(`  ✔ [${completedCount}/${repos.length}] Job ${jobId} finished.`));
        }

        scanSpinner.text = chalk.magenta(`Cloud workers progress: [${completedCount}/${repos.length}] (Press Ctrl+D for live stats)`);
        scanSpinner.start();
      });

      // Wait for all to finish and get their return values
      const resultsArray = await Promise.all(
        addedJobs.map((job) => job.waitUntilFinished(queueEvents).catch(err => {
          logger.error(`\nFailed job: ${err.message}`);
          return null;
        }))
      );

      // Clean up connections
      await queue.close();
      await queueEvents.close();

      // Cleanup STDIN if we bound to it
      if (process.stdin.isTTY) {
        process.stdin.setRawMode?.(false);
        process.stdin.pause();
        process.stdin.removeAllListeners('data');
      }

      scanSpinner.succeed(chalk.green(`Distributed scan completed in the cloud!`));
      logger.blank();

      for (const res of resultsArray) {
         if (res) {
            allResults.push(res);
            totalSecretsFound += res.summary.total;
         }
      }
    } catch (err) {
      scanSpinner.fail(chalk.red(`Redis Error: ${err.message}`));
      process.exit(1);
    }

  } else {
    // === LOCAL SEQUENTIAL MODE ===
    const tempDir = getTempDir();
    try {
      for (let i = 0; i < repos.length; i++) {
        const repo = repos[i];
        const repoTempDir = path.join(tempDir, repo.name);

        printRepoSeparator(i + 1, repos.length, repo.name, repo.language, repo.stars);

        // Clone
        const cloneSpinner = ora({
          text: `Cloning ${chalk.cyan(repo.name)}...`,
          color: 'cyan',
          spinner: 'dots',
        }).start();

        const cloned = await cloneRepo(repo.cloneUrl, repoTempDir);
        if (!cloned) {
          cloneSpinner.fail(chalk.yellow(`Failed to clone ${repo.name} — skipping`));
          continue;
        }
        cloneSpinner.succeed(chalk.dim(`Cloned ${repo.name}`));

        // Scan
        const results = await scanRepoWithSpinner(
          repoTempDir, username, severity, maxCommits, entropy
        );
        
        results.repoName = repo.name;
        results.repoUrl = `https://github.com/${repo.fullName}`;
        allResults.push(results);
        totalSecretsFound += results.summary.total;

        // Show results for this repo
        if (results.summary.total > 0 && format === OUTPUT_FORMAT.TABLE) {
          formatTable(results);
        } else if (results.summary.total === 0) {
          logger.success(chalk.dim(`No secrets found in ${repo.name}`));
        }

        // Cleanup this repo immediately to save disk space
        cleanupDir(repoTempDir);
        logger.blank();
      }
    } finally {
      // Always cleanup temp directory
      cleanupDir(tempDir);
    }
  }

  // ── Combined results ───────────────────
  const combined = combineResults(allResults, username);
  
  logger.blank();
  printMultiRepoSummary(combined, username, repos.length);

  // Write to file if requested
  if (output) {
    const jsonOutput = format === OUTPUT_FORMAT.CSV 
      ? formatCSV(combined) 
      : formatJSON(combined);
    writeOutput(output, jsonOutput);
  }

  // Exit code
  if (combined.summary.critical > 0 || combined.summary.high > 0) {
    process.exit(2);
  }
}

/**
 * Mode 3: Scan a specific remote repo URL
 */
export async function executeRemoteRepoScan(options) {
  const {
    url,
    author,
    format = DEFAULTS.FORMAT,
    severity = DEFAULTS.MIN_SEVERITY,
    entropy = false,
    output = null,
    maxCommits = DEFAULTS.MAX_COMMITS,
  } = options;

  let repoInfo;
  try {
    repoInfo = parseGitHubUrl(url);
  } catch (err) {
    logger.error(err.message);
    process.exit(1);
  }

  const scanAuthor = author || repoInfo.owner;

  printScanInfo({
    repoPath: `github.com/${repoInfo.owner}/${repoInfo.name}`,
    author: scanAuthor,
    minSeverity: severity,
    useEntropy: entropy,
  });

  // ── Clone ───────────────────────────────
  const tempDir = getTempDir();
  const repoTempDir = path.join(tempDir, repoInfo.name);

  const cloneSpinner = ora({
    text: `Cloning ${chalk.cyan(`${repoInfo.owner}/${repoInfo.name}`)}...`,
    color: 'cyan',
    spinner: 'dots12',
  }).start();

  const cloned = await cloneRepo(repoInfo.cloneUrl, repoTempDir);
  if (!cloned) {
    cloneSpinner.fail(chalk.red(`Failed to clone ${url}`));
    cleanupDir(tempDir);
    process.exit(1);
  }
  cloneSpinner.succeed(chalk.green(`Cloned ${repoInfo.owner}/${repoInfo.name}`));
  logger.blank();

  try {
    const results = await scanRepoWithSpinner(
      repoTempDir, scanAuthor, severity, maxCommits, entropy
    );
    results.repoName = repoInfo.name;
    results.repoUrl = url;
    outputResults(results, format, output);
  } finally {
    cleanupDir(tempDir);
  }
}

/**
 * Scan a repo with a progress spinner
 */
async function scanRepoWithSpinner(repoPath, author, severity, maxCommits, entropy) {
  const spinner = ora({
    text: 'Scanning commits...',
    color: 'cyan',
    spinner: 'dots12',
  }).start();

  let lastUpdate = Date.now();

  const results = await runScan({
    repoPath,
    author,
    minSeverity: severity,
    maxCommits,
    useEntropy: entropy,
    onProgress: (current, total, sha) => {
      const now = Date.now();
      if (now - lastUpdate > 100) {
        const pct = Math.round((current / total) * 100);
        const bar = progressBar(pct);
        spinner.text = `Scanning commits ${bar} ${chalk.dim(`${current}/${total}`)} ${chalk.dim(sha.substring(0, 8))}`;
        lastUpdate = now;
      }
    },
  });

  spinner.succeed(
    chalk.green(
      `Scanned ${results.totalCommitsScanned} commits — found ${chalk.bold(results.summary.total)} potential secret(s)`
    )
  );
  logger.blank();

  return results;
}

/**
 * Output results based on format
 */
function outputResults(results, format, output) {
  switch (format) {
    case OUTPUT_FORMAT.JSON: {
      const jsonOutput = formatJSON(results);
      if (output) {
        writeOutput(output, jsonOutput);
      } else {
        console.log(jsonOutput);
      }
      break;
    }
    case OUTPUT_FORMAT.CSV: {
      const csvOutput = formatCSV(results);
      if (output) {
        writeOutput(output, csvOutput);
      } else {
        console.log(csvOutput);
      }
      break;
    }
    case OUTPUT_FORMAT.TABLE:
    default: {
      formatTable(results);
      if (output) {
        writeOutput(output, formatJSON(results));
      }
      break;
    }
  }

  if (results.summary.critical > 0 || results.summary.high > 0) {
    process.exit(2);
  }
}

/**
 * Combine results from multiple repos
 */
function combineResults(allResults, username) {
  const combined = {
    author: username,
    repoPath: `github.com/${username}`,
    totalCommitsScanned: 0,
    totalReposScanned: allResults.length,
    reposWithSecrets: 0,
    findings: [],
    summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    perRepo: [],
  };

  for (const result of allResults) {
    combined.totalCommitsScanned += result.totalCommitsScanned;
    combined.summary.critical += result.summary.critical;
    combined.summary.high += result.summary.high;
    combined.summary.medium += result.summary.medium;
    combined.summary.low += result.summary.low;
    combined.summary.total += result.summary.total;

    if (result.summary.total > 0) {
      combined.reposWithSecrets++;
    }

    // Tag findings with repo name
    for (const finding of result.findings) {
      combined.findings.push({
        ...finding,
        repoName: result.repoName || 'unknown',
        repoUrl: result.repoUrl || '',
      });
    }

    combined.perRepo.push({
      name: result.repoName || 'unknown',
      url: result.repoUrl || '',
      commitsScanned: result.totalCommitsScanned,
      secrets: result.summary.total,
      critical: result.summary.critical,
      high: result.summary.high,
      medium: result.summary.medium,
      low: result.summary.low,
    });
  }

  // Sort findings by severity
  combined.findings.sort(
    (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
  );

  return combined;
}

/**
 * Write output to a file
 */
function writeOutput(filePath, content) {
  try {
    const absPath = path.resolve(filePath);
    writeFileSync(absPath, content, 'utf-8');
    logger.success(`Results written to ${chalk.underline(absPath)}`);
  } catch (err) {
    logger.error(`Failed to write to ${filePath}: ${err.message}`);
  }
}

/**
 * Create a simple ASCII progress bar
 */
function progressBar(percent) {
  const width = 20;
  const filled = Math.round(width * (percent / 100));
  const empty = width - filled;
  const bar = chalk.hex('#4ECDC4')('█'.repeat(filled)) + chalk.dim('░'.repeat(empty));
  return `${bar} ${chalk.bold(percent + '%')}`;
}
