/**
 * Secret detection patterns for git-secrets-scanner
 * 
 * 30+ regex patterns covering cloud providers, API tokens, payment keys,
 * auth tokens, database credentials, private keys, and generic secrets.
 * 
 * Each pattern has: name, regex, severity, description
 */

import { SEVERITY } from '../utils/constants.js';

/**
 * All secret detection patterns
 */
export const SECRET_PATTERNS = [
  // ═══════════════════════════════════════════
  //  CLOUD PROVIDER KEYS
  // ═══════════════════════════════════════════
  {
    name: 'AWS Access Key ID',
    regex: /(?:^|[^a-zA-Z0-9])(AKIA[0-9A-Z]{16})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'Amazon Web Services access key identifier',
  },
  {
    name: 'AWS Secret Access Key',
    regex: /(?:aws_secret_access_key|aws_secret_key|secret_key)\s*[=:]\s*['"]?([a-zA-Z0-9/+=]{40})['"]?/gi,
    severity: SEVERITY.CRITICAL,
    description: 'Amazon Web Services secret access key',
  },
  {
    name: 'Google API Key',
    regex: /(?:^|[^a-zA-Z0-9])(AIza[0-9A-Za-z\-_]{35})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'Google Cloud Platform API key',
  },
  {
    name: 'Google OAuth Client Secret',
    regex: /(?:client_secret|clientSecret)\s*[=:]\s*['"]?([a-zA-Z0-9_\-]{24,})['"]?/gi,
    severity: SEVERITY.HIGH,
    description: 'Google OAuth client secret',
  },
  {
    name: 'Azure Storage Account Key',
    regex: /(?:AccountKey|azure_storage_key)\s*[=:]\s*['"]?([a-zA-Z0-9+/]{86}==)['"]?/gi,
    severity: SEVERITY.CRITICAL,
    description: 'Microsoft Azure storage account key',
  },

  // ═══════════════════════════════════════════
  //  GITHUB / GITLAB / BITBUCKET
  // ═══════════════════════════════════════════
  {
    name: 'GitHub Personal Access Token',
    regex: /(?:^|[^a-zA-Z0-9])(ghp_[0-9a-zA-Z]{36})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'GitHub personal access token (classic)',
  },
  {
    name: 'GitHub OAuth Access Token',
    regex: /(?:^|[^a-zA-Z0-9])(gho_[0-9a-zA-Z]{36})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'GitHub OAuth access token',
  },
  {
    name: 'GitHub App Token',
    regex: /(?:^|[^a-zA-Z0-9])(ghs_[0-9a-zA-Z]{36})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'GitHub App installation token',
  },
  {
    name: 'GitHub Fine-Grained PAT',
    regex: /(?:^|[^a-zA-Z0-9])(github_pat_[0-9a-zA-Z_]{82})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'GitHub fine-grained personal access token',
  },
  {
    name: 'GitLab Personal Access Token',
    regex: /(?:^|[^a-zA-Z0-9])(glpat-[0-9a-zA-Z\-_]{20,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'GitLab personal access token',
  },

  // ═══════════════════════════════════════════
  //  MESSAGING / COMMUNICATION
  // ═══════════════════════════════════════════
  {
    name: 'Slack Token',
    regex: /(?:^|[^a-zA-Z0-9])(xox[baprs]-[0-9a-zA-Z]{10,48})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'Slack API token',
  },
  {
    name: 'Slack Webhook URL',
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8,}\/B[a-zA-Z0-9_]{8,}\/[a-zA-Z0-9_]{24,})/g,
    severity: SEVERITY.MEDIUM,
    description: 'Slack incoming webhook URL',
  },
  {
    name: 'Discord Bot Token',
    regex: /(?:^|[^a-zA-Z0-9])([MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'Discord bot authentication token',
  },
  {
    name: 'Discord Webhook URL',
    regex: /(https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[a-zA-Z0-9_\-]+)/g,
    severity: SEVERITY.MEDIUM,
    description: 'Discord webhook URL',
  },
  {
    name: 'Telegram Bot Token',
    regex: /(?:^|[^a-zA-Z0-9])(\d{8,10}:[a-zA-Z0-9_-]{35})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'Telegram Bot API token',
  },

  // ═══════════════════════════════════════════
  //  PAYMENT PROVIDERS
  // ═══════════════════════════════════════════
  {
    name: 'Stripe Secret Key',
    regex: /(?:^|[^a-zA-Z0-9])(sk_live_[0-9a-zA-Z]{24,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'Stripe live secret API key',
  },
  {
    name: 'Stripe Publishable Key',
    regex: /(?:^|[^a-zA-Z0-9])(pk_live_[0-9a-zA-Z]{24,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.MEDIUM,
    description: 'Stripe live publishable key',
  },
  {
    name: 'Stripe Restricted Key',
    regex: /(?:^|[^a-zA-Z0-9])(rk_live_[0-9a-zA-Z]{24,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'Stripe restricted API key',
  },

  // ═══════════════════════════════════════════
  //  AUTH TOKENS
  // ═══════════════════════════════════════════
  {
    name: 'JSON Web Token (JWT)',
    regex: /(?:^|[^a-zA-Z0-9])(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'JSON Web Token (may contain sensitive claims)',
  },
  {
    name: 'Bearer Token',
    regex: /[Bb]earer\s+([a-zA-Z0-9\-._~+/]{20,}=*)/g,
    severity: SEVERITY.HIGH,
    description: 'HTTP Bearer authentication token',
  },
  {
    name: 'Basic Auth Credentials',
    regex: /[Bb]asic\s+([A-Za-z0-9+/]{20,}={0,2})/g,
    severity: SEVERITY.HIGH,
    description: 'HTTP Basic authentication (base64-encoded credentials)',
  },

  // ═══════════════════════════════════════════
  //  DATABASE CONNECTION STRINGS
  // ═══════════════════════════════════════════
  {
    name: 'MongoDB Connection String',
    regex: /(mongodb(?:\+srv)?:\/\/[^\s'"<>]{10,})/gi,
    severity: SEVERITY.CRITICAL,
    description: 'MongoDB database connection URI (may contain credentials)',
  },
  {
    name: 'PostgreSQL Connection String',
    regex: /(postgres(?:ql)?:\/\/[^\s'"<>]{10,})/gi,
    severity: SEVERITY.CRITICAL,
    description: 'PostgreSQL database connection URI',
  },
  {
    name: 'MySQL Connection String',
    regex: /(mysql:\/\/[^\s'"<>]{10,})/gi,
    severity: SEVERITY.CRITICAL,
    description: 'MySQL database connection URI',
  },
  {
    name: 'Redis Connection String',
    regex: /(redis(?:s)?:\/\/[^\s'"<>]{10,})/gi,
    severity: SEVERITY.HIGH,
    description: 'Redis database connection URI',
  },

  // ═══════════════════════════════════════════
  //  PRIVATE KEYS
  // ═══════════════════════════════════════════
  {
    name: 'RSA Private Key',
    regex: /(-----BEGIN RSA PRIVATE KEY-----)/g,
    severity: SEVERITY.CRITICAL,
    description: 'RSA private key (PEM format)',
  },
  {
    name: 'SSH Private Key (OpenSSH)',
    regex: /(-----BEGIN OPENSSH PRIVATE KEY-----)/g,
    severity: SEVERITY.CRITICAL,
    description: 'OpenSSH private key',
  },
  {
    name: 'PGP Private Key',
    regex: /(-----BEGIN PGP PRIVATE KEY BLOCK-----)/g,
    severity: SEVERITY.CRITICAL,
    description: 'PGP/GPG private key block',
  },
  {
    name: 'Generic Private Key',
    regex: /(-----BEGIN (?:EC |DSA )?PRIVATE KEY-----)/g,
    severity: SEVERITY.CRITICAL,
    description: 'Private key (PEM format)',
  },

  // ═══════════════════════════════════════════
  //  INFRASTRUCTURE / SaaS
  // ═══════════════════════════════════════════
  {
    name: 'Twilio API Key',
    regex: /(?:^|[^a-zA-Z0-9])(SK[0-9a-fA-F]{32})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'Twilio API key SID',
  },
  {
    name: 'Twilio Account SID',
    regex: /(?:^|[^a-zA-Z0-9])(AC[0-9a-fA-F]{32})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.MEDIUM,
    description: 'Twilio Account SID',
  },
  {
    name: 'SendGrid API Key',
    regex: /(?:^|[^a-zA-Z0-9])(SG\.[a-zA-Z0-9\-_]{22,}\.[a-zA-Z0-9\-_]{22,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.HIGH,
    description: 'SendGrid email API key',
  },
  {
    name: 'Mailgun API Key',
    regex: /(?:key-[0-9a-zA-Z]{32})/g,
    severity: SEVERITY.HIGH,
    description: 'Mailgun API key',
  },
  {
    name: 'Firebase API Key',
    regex: /(?:^|[^a-zA-Z0-9])(AIza[0-9A-Za-z\-_]{35})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.MEDIUM,
    description: 'Firebase / Google API key',
  },
  {
    name: 'Heroku API Key',
    regex: /(?:heroku.*[=:]\s*['"]?)([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['"]?/gi,
    severity: SEVERITY.HIGH,
    description: 'Heroku platform API key',
  },
  {
    name: 'npm Token',
    regex: /(?:^|[^a-zA-Z0-9])(npm_[0-9a-zA-Z]{36})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'npm registry authentication token',
  },
  {
    name: 'PyPI Token',
    regex: /(?:^|[^a-zA-Z0-9])(pypi-[0-9a-zA-Z\-_]{100,})(?:$|[^a-zA-Z0-9])/g,
    severity: SEVERITY.CRITICAL,
    description: 'PyPI package registry token',
  },

  // ═══════════════════════════════════════════
  //  GENERIC SECRETS
  // ═══════════════════════════════════════════
  {
    name: 'Generic API Key Assignment',
    regex: /(?:api_key|apikey|api-key|apiKey)\s*[=:]\s*['"]([a-zA-Z0-9\-_]{16,})['"]?/gi,
    severity: SEVERITY.MEDIUM,
    description: 'Generic API key assignment in code or config',
  },
  {
    name: 'Generic Secret Assignment',
    regex: /(?:secret|secret_key|secretKey|SECRET_KEY)\s*[=:]\s*['"]([a-zA-Z0-9\-_!@#$%^&*]{8,})['"]?/gi,
    severity: SEVERITY.MEDIUM,
    description: 'Generic secret value assignment',
  },
  {
    name: 'Password Assignment',
    regex: /(?:password|passwd|pwd|pass)\s*[=:]\s*['"]([^'"]{8,})['"]?/gi,
    severity: SEVERITY.HIGH,
    description: 'Hardcoded password in code or config',
  },
  {
    name: 'Generic Token Assignment',
    regex: /(?:token|auth_token|access_token|authToken|accessToken)\s*[=:]\s*['"]([a-zA-Z0-9\-_]{16,})['"]?/gi,
    severity: SEVERITY.MEDIUM,
    description: 'Generic token assignment',
  },
  {
    name: 'Private Key Data (inline)',
    regex: /(?:private_key|privateKey|PRIVATE_KEY)\s*[=:]\s*['"]([^'"]{20,})['"]?/gi,
    severity: SEVERITY.CRITICAL,
    description: 'Inline private key data',
  },
];

/**
 * Calculate Shannon entropy of a string
 * Higher entropy = more random = more likely to be a secret
 * 
 * @param {string} str - String to calculate entropy for
 * @returns {number} Shannon entropy value
 */
export function calculateEntropy(str) {
  if (!str || str.length === 0) return 0;

  const freq = {};
  for (const char of str) {
    freq[char] = (freq[char] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;

  for (const count of Object.values(freq)) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }

  return entropy;
}

/**
 * Find high-entropy strings in a line of text
 * 
 * @param {string} line - Line of text to analyze
 * @param {number} threshold - Minimum entropy to flag (default 4.5)
 * @param {number} minLength - Minimum string length to check (default 8)
 * @returns {Array} Array of suspected secrets
 */
export function findHighEntropyStrings(line, threshold = 4.5, minLength = 8) {
  const results = [];

  // Extract quoted strings and assignment values
  const stringPatterns = [
    /['"]([^'"]{8,})['"]/g,           // Quoted strings
    /=\s*([^\s;,'"]{8,})/g,           // Assignment values
    /:\s*([^\s;,'"{}[\]]{16,})/g,     // JSON/YAML values
  ];

  for (const pattern of stringPatterns) {
    let match;
    while ((match = pattern.exec(line)) !== null) {
      const candidate = match[1];
      if (candidate && candidate.length >= minLength) {
        const entropy = calculateEntropy(candidate);
        if (entropy >= threshold) {
          results.push({
            value: candidate,
            entropy: entropy.toFixed(2),
          });
        }
      }
    }
  }

  return results;
}

export default SECRET_PATTERNS;
