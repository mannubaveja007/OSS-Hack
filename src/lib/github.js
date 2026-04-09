/**
 * GitHub API helper for git-secrets-scanner
 * 
 * Fetches public repositories for a GitHub username
 * and handles temporary cloning/cleanup.
 */

import { exec } from 'child_process';
import { promisify } from 'util';
import { mkdirSync, rmSync, existsSync } from 'fs';
import path from 'path';
import os from 'os';
import { fileURLToPath } from 'url';

const execAsync = promisify(exec);

const GITHUB_API = 'https://api.github.com';

/**
 * Fetch all public repositories for a GitHub user
 * 
 * @param {string} username - GitHub username
 * @returns {Promise<Array>} Array of repo objects { name, cloneUrl, description, stars, language }
 */
export async function fetchUserRepos(username) {
  const repos = [];
  let page = 1;
  const perPage = 100;

  while (true) {
    const url = `${GITHUB_API}/users/${username}/repos?per_page=${perPage}&page=${page}&sort=updated&type=owner`;
    
    const response = await fetch(url, {
      headers: {
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'git-secrets-scanner',
        ...(process.env.GITHUB_TOKEN ? { 'Authorization': `token ${process.env.GITHUB_TOKEN}` } : {}),
      },
    });

    if (!response.ok) {
      if (response.status === 404) {
        throw new Error(`GitHub user "${username}" not found.`);
      }
      if (response.status === 403) {
        throw new Error(
          'GitHub API rate limit exceeded. Set GITHUB_TOKEN env variable for higher limits.\n' +
          '  export GITHUB_TOKEN=ghp_your_token_here'
        );
      }
      throw new Error(`GitHub API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    
    if (data.length === 0) break;

    for (const repo of data) {
      if (!repo.fork) { // Skip forks by default
        repos.push({
          name: repo.name,
          fullName: repo.full_name,
          cloneUrl: repo.clone_url,
          description: repo.description || '',
          stars: repo.stargazers_count,
          language: repo.language || 'Unknown',
          size: repo.size,
          updatedAt: repo.updated_at,
        });
      }
    }

    if (data.length < perPage) break;
    page++;
  }

  return repos;
}

/**
 * Fetch repos for a GitHub user from a specific URL (supports orgs too)
 * 
 * @param {string} repoUrl - Full GitHub repo URL
 * @returns {Object} Parsed repo info { owner, name, cloneUrl }
 */
export function parseGitHubUrl(repoUrl) {
  // Support various GitHub URL formats
  const patterns = [
    /github\.com[:/]([^/]+)\/([^/.]+?)(?:\.git)?$/,
    /github\.com\/([^/]+)\/([^/]+)/,
  ];

  for (const pattern of patterns) {
    const match = repoUrl.match(pattern);
    if (match) {
      return {
        owner: match[1],
        name: match[2],
        cloneUrl: `https://github.com/${match[1]}/${match[2]}.git`,
      };
    }
  }

  throw new Error(`Could not parse GitHub URL: ${repoUrl}`);
}

/**
 * Clone a repository to a temporary directory
 * 
 * @param {string} cloneUrl - Git clone URL
 * @param {string} targetDir - Directory to clone into
 * @param {boolean} shallow - Whether to do a shallow clone (false for secret scanning!)
 * @returns {boolean} True if clone succeeded
 */
export async function cloneRepo(cloneUrl, targetDir, shallow = false) {
  try {
    mkdirSync(targetDir, { recursive: true });
    
    // IMPORTANT: We need full history for secret scanning, NOT shallow
    const depthFlag = shallow ? '--depth 1' : '';
    
    await execAsync(
      `git clone --quiet ${depthFlag} "${cloneUrl}" "${targetDir}"`,
      {
        timeout: 120000, // 2 minute timeout per repo
        encoding: 'utf-8',
      }
    );
    return true;
  } catch (err) {
    return false;
  }
}

/**
 * Clean up a temporary directory
 * 
 * @param {string} dirPath - Directory to remove
 */
export function cleanupDir(dirPath) {
  try {
    if (existsSync(dirPath)) {
      rmSync(dirPath, { recursive: true, force: true });
    }
  } catch {
    // Best effort cleanup
  }
}

/**
 * Get the temp directory for cloning repos
 * 
 * @returns {string} Path to temp directory
 */
export function getTempDir() {
  const tempBase = path.join(os.tmpdir(), 'gss-temp-' + process.pid);
  mkdirSync(tempBase, { recursive: true });
  return tempBase;
}

/**
 * Validate a GitHub username format
 * 
 * @param {string} username - Username to validate
 * @returns {boolean} True if valid format
 */
export function isValidGithubUsername(username) {
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9]|-(?=[a-zA-Z0-9])){0,38}$/.test(username);
}
