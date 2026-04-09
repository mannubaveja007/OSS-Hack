import chalk from 'chalk';
import boxen from 'boxen';
import { createWorker } from '../lib/queue.js';
import { APP_VERSION } from '../utils/constants.js';
import { cloneRepo, cleanupDir, getTempDir } from '../lib/github.js';
import { runScan } from '../lib/scanner.js';
import path from 'path';

/**
 * Main Worker Daemon entrypoint
 */
export async function executeWorker(options) {
  if (!options.redis) {
    throw new Error('You must specify a Redis connection URL (e.g. --redis redis://localhost:6379)');
  }

  console.log(
    boxen(
      chalk.bold.hex('#4ECDC4')('🚀 git-secrets-scanner WORKER') +
        '\n' +
        chalk.dim(`v${APP_VERSION}`) +
        '\n\n' +
        chalk.cyan(`Listening on: `) + chalk.dim(options.redis),
      { padding: 1, margin: { top: 1, bottom: 1 }, borderStyle: 'round', borderColor: 'cyan' }
    )
  );

  const worker = createWorker(options.redis, async (job) => {
    const { repo, author, severity, entropy, maxCommits } = job.data;
    
    console.log(chalk.blue(`[Job ${job.id}]`) + ` Picked up ${chalk.bold(repo.name)}`);
    
    const tempDir = getTempDir();
    const repoTempDir = path.join(tempDir, repo.name);

    try {
      const cloned = await cloneRepo(repo.cloneUrl, repoTempDir);
      if (!cloned) {
        throw new Error(`Failed to clone ${repo.name}`);
      }

      // Run internal scan silently
      const results = await runScan({
        repoPath: repoTempDir,
        author: author,
        minSeverity: severity,
        useEntropy: entropy,
        maxCommits: maxCommits,
        onProgress: () => {} // Silent locally for the worker
      });

      results.repoName = repo.name;
      results.repoUrl = repo.cloneUrl;

      console.log(
        chalk.green(`  ✔ `) + `Finished ${repo.name} — found ${chalk.bold(results.summary.total)} secrets`
      );

      return results;
    } catch (err) {
      console.error(chalk.red(`  ✖ Error scanning ${repo.name}: ${err.message}`));
      throw err;
    } finally {
      cleanupDir(repoTempDir);
      // Try to clean up the shared temp dir if empty
      try { cleanupDir(tempDir); } catch(e) {}
    }
  });

  worker.on('failed', (job, err) => {
    console.log(chalk.red(`[Job ${job.id}] failed: ${err.message}`));
  });

  worker.on('error', err => {
    console.error(chalk.red('Worker generic error:'), err);
  });

  // Keep process alive indefinitely
  process.on('SIGINT', async () => {
    console.log(chalk.yellow('\nGracefully shutting down worker...'));
    await worker.close();
    process.exit(0);
  });
}
