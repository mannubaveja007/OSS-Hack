/**
 * Git history inspection module
 * 
 * Uses child_process to execute git commands and extract
 * commit history, diffs, and metadata for a given author.
 */

import { execSync } from 'child_process';
import { existsSync } from 'fs';
import path from 'path';

/**
 * Validate that a path is a valid git repository
 * 
 * @param {string} repoPath - Path to check
 * @returns {boolean} True if valid git repo
 */
export function isGitRepo(repoPath) {
  try {
    const absPath = path.resolve(repoPath);
    if (!existsSync(absPath)) return false;
    
    execSync('git rev-parse --is-inside-work-tree', {
      cwd: absPath,
      stdio: 'pipe',
      encoding: 'utf-8',
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Get repository name from remote or directory name
 * 
 * @param {string} repoPath - Path to git repo
 * @returns {string} Repository name
 */
export function getRepoName(repoPath) {
  try {
    const remote = execSync('git remote get-url origin', {
      cwd: path.resolve(repoPath),
      stdio: 'pipe',
      encoding: 'utf-8',
    }).trim();
    
    // Extract repo name from URL
    const match = remote.match(/\/([^/]+?)(?:\.git)?$/);
    return match ? match[1] : path.basename(path.resolve(repoPath));
  } catch {
    return path.basename(path.resolve(repoPath));
  }
}

/**
 * Get all commit SHAs for a given author
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} author - Author name or email to filter
 * @param {number} maxCommits - Maximum commits to retrieve
 * @returns {string[]} Array of commit SHAs
 */
export function getCommitsByAuthor(repoPath, author, maxCommits = 1000) {
  try {
    const result = execSync(
      `git log --all --author="${author}" --format="%H" -n ${maxCommits}`,
      {
        cwd: path.resolve(repoPath),
        stdio: 'pipe',
        encoding: 'utf-8',
        maxBuffer: 50 * 1024 * 1024, // 50MB buffer
      }
    );

    return result
      .trim()
      .split('\n')
      .filter((sha) => sha.length > 0);
  } catch {
    return [];
  }
}

/**
 * Get the full diff for a specific commit
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} sha - Commit SHA
 * @returns {string} Full diff output
 */
export function getCommitDiff(repoPath, sha) {
  try {
    // For initial commits (no parent), diff against empty tree
    const result = execSync(
      `git diff-tree -p --root ${sha}`,
      {
        cwd: path.resolve(repoPath),
        stdio: 'pipe',
        encoding: 'utf-8',
        maxBuffer: 50 * 1024 * 1024,
      }
    );
    return result;
  } catch {
    return '';
  }
}

/**
 * Get metadata for a specific commit
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} sha - Commit SHA
 * @returns {Object} Commit metadata
 */
export function getCommitMeta(repoPath, sha) {
  try {
    const result = execSync(
      `git show --no-patch --format="%H%n%an%n%ae%n%ai%n%s" ${sha}`,
      {
        cwd: path.resolve(repoPath),
        stdio: 'pipe',
        encoding: 'utf-8',
      }
    );

    const lines = result.trim().split('\n');
    return {
      sha: lines[0] || sha,
      authorName: lines[1] || 'Unknown',
      authorEmail: lines[2] || 'Unknown',
      date: lines[3] || 'Unknown',
      message: lines[4] || 'No message',
    };
  } catch {
    return {
      sha,
      authorName: 'Unknown',
      authorEmail: 'Unknown',
      date: 'Unknown',
      message: 'No message',
    };
  }
}

/**
 * Get list of files changed in a specific commit
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} sha - Commit SHA
 * @returns {string[]} Array of file paths
 */
export function getCommitFiles(repoPath, sha) {
  try {
    const result = execSync(
      `git diff-tree --no-commit-id --name-only -r ${sha}`,
      {
        cwd: path.resolve(repoPath),
        stdio: 'pipe',
        encoding: 'utf-8',
      }
    );

    return result
      .trim()
      .split('\n')
      .filter((f) => f.length > 0);
  } catch {
    return [];
  }
}

/**
 * Check if a secret still exists in the current HEAD
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} secretValue - The secret string to search for
 * @returns {boolean} True if secret is still present in current code
 */
export function isSecretInCurrentCode(repoPath, secretValue) {
  try {
    // Escape special characters for grep
    const escaped = secretValue.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    execSync(`git grep -q "${escaped}" HEAD`, {
      cwd: path.resolve(repoPath),
      stdio: 'pipe',
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Get total commit count for an author
 * 
 * @param {string} repoPath - Path to git repo
 * @param {string} author - Author name or email
 * @returns {number} Total commit count
 */
export function getAuthorCommitCount(repoPath, author) {
  try {
    const result = execSync(
      `git log --all --author="${author}" --oneline | wc -l`,
      {
        cwd: path.resolve(repoPath),
        stdio: 'pipe',
        encoding: 'utf-8',
        shell: true,
      }
    );
    return parseInt(result.trim(), 10) || 0;
  } catch {
    return 0;
  }
}
