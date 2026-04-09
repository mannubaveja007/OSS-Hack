/**
 * Core scanning engine for git-secrets-scanner
 * 
 * Orchestrates the full scan pipeline:
 * 1. Get all commits by the author
 * 2. For each commit, extract the diff
 * 3. Run all regex patterns against diff lines
 * 4. Optionally run entropy analysis
 * 5. Deduplicate findings
 * 6. Track secret status (active vs removed)
 */

import {
  getCommitsByAuthor,
  getCommitDiff,
  getCommitMeta,
  isSecretInCurrentCode,
} from './git.js';
import { SECRET_PATTERNS, findHighEntropyStrings } from './patterns.js';
import { SEVERITY, SEVERITY_ORDER, SECRET_STATUS, DEFAULTS } from '../utils/constants.js';

/**
 * Parse a git diff into structured file-level changes
 * 
 * @param {string} diff - Raw git diff output
 * @returns {Array} Array of { file, additions[], deletions[] }
 */
function parseDiff(diff) {
  const files = [];
  let currentFile = null;
  let lineNum = 0;

  const lines = diff.split('\n');

  for (const line of lines) {
    // Detect new file in diff
    const fileMatch = line.match(/^(?:diff --git a\/.+ b\/(.+)|--- a\/(.+)|(?:\+\+\+ b\/(.+)))/);
    if (line.startsWith('diff --git')) {
      const match = line.match(/diff --git a\/.+ b\/(.+)/);
      if (match) {
        currentFile = { file: match[1], additions: [], deletions: [] };
        files.push(currentFile);
        lineNum = 0;
      }
      continue;
    }

    // Track line numbers from hunk headers
    const hunkMatch = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (hunkMatch) {
      lineNum = parseInt(hunkMatch[1], 10);
      continue;
    }

    if (!currentFile) continue;

    // Additions
    if (line.startsWith('+') && !line.startsWith('+++')) {
      currentFile.additions.push({
        content: line.substring(1),
        lineNumber: lineNum,
      });
      lineNum++;
    }
    // Deletions
    else if (line.startsWith('-') && !line.startsWith('---')) {
      currentFile.deletions.push({
        content: line.substring(1),
        lineNumber: lineNum,
      });
    }
    // Context line
    else if (!line.startsWith('\\')) {
      lineNum++;
    }
  }

  return files;
}

/**
 * Scan a single line against all patterns
 * 
 * @param {string} line - Line of text to scan
 * @param {boolean} useEntropy - Whether to use entropy analysis
 * @returns {Array} Array of matches
 */
function scanLine(line, useEntropy = false) {
  const matches = [];

  // Regex pattern matching
  for (const pattern of SECRET_PATTERNS) {
    // Reset regex lastIndex for global regexes
    pattern.regex.lastIndex = 0;

    let match;
    while ((match = pattern.regex.exec(line)) !== null) {
      const secretValue = match[1] || match[0];
      
      // Skip very short matches and common false positives
      if (secretValue.length < 8) continue;
      if (isLikelyFalsePositive(secretValue, pattern.name)) continue;

      matches.push({
        patternName: pattern.name,
        severity: pattern.severity,
        description: pattern.description,
        value: secretValue,
      });
    }
  }

  // Entropy analysis (optional)
  if (useEntropy) {
    const entropyMatches = findHighEntropyStrings(
      line,
      DEFAULTS.ENTROPY_THRESHOLD,
      DEFAULTS.MIN_SECRET_LENGTH
    );

    for (const em of entropyMatches) {
      // Skip if already matched by regex
      const alreadyMatched = matches.some((m) =>
        m.value.includes(em.value) || em.value.includes(m.value)
      );

      if (!alreadyMatched) {
        matches.push({
          patternName: `High Entropy String (${em.entropy} bits)`,
          severity: SEVERITY.LOW,
          description: 'High-entropy string detected (possible secret)',
          value: em.value,
        });
      }
    }
  }

  return matches;
}

/**
 * Check if a match is likely a false positive
 * 
 * @param {string} value - The matched value
 * @param {string} patternName - Name of the matching pattern
 * @returns {boolean} True if likely false positive
 */
function isLikelyFalsePositive(value, patternName) {
  // Common false positive patterns
  const falsePositives = [
    /^[x]{8,}$/i,           // xxxxxxxx placeholders
    /^[0]{8,}$/,             // 00000000 placeholders
    /^(test|example|sample|dummy|fake|placeholder|changeme|fixme)/i,
    /^(your[-_]?|my[-_]?|the[-_]?)(api[-_]?key|secret|token|password)/i,
    /^\$\{/,                 // ${VARIABLE} template strings
    /^<[A-Z_]+>/,            // <PLACEHOLDER> style
    /password/i,             // The word "password" itself
  ];

  for (const fp of falsePositives) {
    if (fp.test(value)) return true;
  }

  // All same character
  if (new Set(value).size <= 2) return true;

  return false;
}

/**
 * Redact a secret value for safe display
 * Shows first 4 characters and masks the rest
 * 
 * @param {string} value - Secret value to redact
 * @returns {string} Redacted string
 */
export function redactSecret(value) {
  if (!value || value.length <= 4) return '****';
  const visible = value.substring(0, 4);
  const masked = '*'.repeat(Math.min(value.length - 4, 20));
  return `${visible}${masked}`;
}

/**
 * Run the full scan pipeline
 * 
 * @param {Object} options - Scan options
 * @param {string} options.repoPath - Path to git repo
 * @param {string} options.author - Author name or email
 * @param {string} options.minSeverity - Minimum severity to report
 * @param {number} options.maxCommits - Maximum commits to scan
 * @param {boolean} options.useEntropy - Enable entropy detection
 * @param {Function} options.onProgress - Progress callback (commitIndex, totalCommits, sha)
 * @returns {Object} Scan results
 */
export async function runScan(options) {
  const {
    repoPath = DEFAULTS.REPO_PATH,
    author,
    minSeverity = DEFAULTS.MIN_SEVERITY,
    maxCommits = DEFAULTS.MAX_COMMITS,
    useEntropy = false,
    onProgress = null,
  } = options;

  const findings = [];
  const seenSecrets = new Set();

  // Step 1: Get commits
  const commits = getCommitsByAuthor(repoPath, author, maxCommits);

  if (commits.length === 0) {
    return {
      author,
      repoPath,
      totalCommitsScanned: 0,
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
    };
  }

  // Step 2: Scan each commit
  for (let i = 0; i < commits.length; i++) {
    const sha = commits[i];

    if (onProgress) {
      onProgress(i + 1, commits.length, sha);
    }

    // Get commit metadata
    const meta = getCommitMeta(repoPath, sha);

    // Get commit diff
    const diff = getCommitDiff(repoPath, sha);
    if (!diff) continue;

    // Parse diff into files
    const fileChanges = parseDiff(diff);

    // Step 3: Scan additions for secrets
    for (const fileChange of fileChanges) {
      // Skip binary files and common non-secret files
      if (shouldSkipFile(fileChange.file)) continue;

      for (const addition of fileChange.additions) {
        const matches = scanLine(addition.content, useEntropy);

        for (const match of matches) {
          // Deduplicate by secret value
          const dedupeKey = `${match.patternName}:${match.value}`;
          if (seenSecrets.has(dedupeKey)) continue;
          seenSecrets.add(dedupeKey);

          // Check severity filter
          if (SEVERITY_ORDER[match.severity] < SEVERITY_ORDER[minSeverity]) {
            continue;
          }

          // Check if secret still exists in current code
          let status = SECRET_STATUS.REMOVED;
          try {
            if (isSecretInCurrentCode(repoPath, match.value)) {
              status = SECRET_STATUS.ACTIVE;
            }
          } catch {
            // If we can't check, assume removed
          }

          findings.push({
            commitSha: meta.sha.substring(0, 8),
            commitShaFull: meta.sha,
            commitDate: meta.date,
            commitMessage: meta.message.substring(0, 60),
            authorName: meta.authorName,
            authorEmail: meta.authorEmail,
            file: fileChange.file,
            lineNumber: addition.lineNumber,
            secretType: match.patternName,
            severity: match.severity,
            description: match.description,
            secretValue: match.value,
            secretRedacted: redactSecret(match.value),
            status,
          });
        }
      }
    }
  }

  // Sort by severity (critical first)
  findings.sort(
    (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
  );

  // Build summary
  const summary = {
    critical: findings.filter((f) => f.severity === SEVERITY.CRITICAL).length,
    high: findings.filter((f) => f.severity === SEVERITY.HIGH).length,
    medium: findings.filter((f) => f.severity === SEVERITY.MEDIUM).length,
    low: findings.filter((f) => f.severity === SEVERITY.LOW).length,
    total: findings.length,
  };

  return {
    author,
    repoPath,
    totalCommitsScanned: commits.length,
    findings,
    summary,
  };
}

/**
 * Check if a file should be skipped during scanning
 * 
 * @param {string} filePath - File path to check
 * @returns {boolean} True if file should be skipped
 */
function shouldSkipFile(filePath) {
  const skipExtensions = [
    '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.svg',
    '.woff', '.woff2', '.ttf', '.eot',
    '.mp3', '.mp4', '.avi', '.mov',
    '.zip', '.tar', '.gz', '.rar',
    '.pdf', '.doc', '.docx',
    '.exe', '.dll', '.so', '.dylib',
    '.min.js', '.min.css',
    '.lock',
  ];

  const skipPaths = [
    'node_modules/',
    'vendor/',
    '.git/',
    'dist/',
    'build/',
    'coverage/',
    '__pycache__/',
  ];

  const lowerPath = filePath.toLowerCase();

  for (const ext of skipExtensions) {
    if (lowerPath.endsWith(ext)) return true;
  }

  for (const sp of skipPaths) {
    if (lowerPath.includes(sp)) return true;
  }

  return false;
}
