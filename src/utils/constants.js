/**
 * Constants and configuration defaults for git-secrets-scanner
 */

export const SEVERITY = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

export const SEVERITY_ORDER = {
  [SEVERITY.CRITICAL]: 4,
  [SEVERITY.HIGH]: 3,
  [SEVERITY.MEDIUM]: 2,
  [SEVERITY.LOW]: 1,
};

export const SEVERITY_EMOJI = {
  [SEVERITY.CRITICAL]: '🔴',
  [SEVERITY.HIGH]: '🟠',
  [SEVERITY.MEDIUM]: '🟡',
  [SEVERITY.LOW]: '🔵',
};

export const SECRET_STATUS = {
  ACTIVE: 'active',
  REMOVED: 'removed',
};

export const OUTPUT_FORMAT = {
  TABLE: 'table',
  JSON: 'json',
  CSV: 'csv',
};

export const DEFAULTS = {
  REPO_PATH: '.',
  FORMAT: OUTPUT_FORMAT.TABLE,
  MIN_SEVERITY: SEVERITY.LOW,
  MAX_COMMITS: 1000,
  ENTROPY_THRESHOLD: 4.5,
  MIN_SECRET_LENGTH: 8,
};

export const APP_NAME = 'git-secrets-scanner';
export const APP_VERSION = '1.0.0';
export const APP_DESCRIPTION = 'Scan git commit history for leaked secrets';
