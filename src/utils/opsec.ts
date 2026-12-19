import { ObservableType } from '../types/observable';

/**
 * OPSEC Utilities for AOSINT:
 * - Rule 3: Zero Plaintext Credential Storage (defense-in-depth scrubbing)
 * - Rule 4: URL & .onion Defanging (idempotent, recursive)
 */

/**
 * Matches keys that hold raw leaked passwords, password hashes, or secret credential strings.
 * Intentionally allows safe boolean/numeric metadata flags such as `has_password_exposed`,
 * `has_hash_exposed`, `password_exposed`, `data_classes`, and `pwn_count`.
 */
const PROHIBITED_CREDENTIAL_KEY_REGEX =
  /^(?:password|passwd|pwd|passphrase|pass|cleartext|plaintext|plain_?text_?pass(?:word)?|raw_?pass(?:word)?|leaked_?pass(?:word)?|hashed_?pass(?:word)?|password_?hash|pass_?hash|ntlm|ntlm_?hash|lm_?hash|bcrypt|scrypt|argon2|user_?pass(?:word)?|credential_?value|secret_?password)$/i;

const SAFE_METADATA_FLAG_REGEX = /^(?:has_|is_|.*_count$|.*_exposed$|data_classes$)/i;

/**
 * Field names whose bare domain/host string values should be defanged even without a scheme.
 */
const URL_LIKE_KEY_REGEX =
  /(?:^|_)(?:url|uri|website|site|leak_?site|post_?url|onion|link|endpoint|c2|callback)(?:$|_)/i;

/**
 * Defangs a single URL hostname by replacing `.` with `[.]` idempotently.
 */
function defangHost(host: string): string {
  // Replace dots that are not already bracketed as [.]
  return host.replace(/(?<!\[)\.(?!\])/g, '[.]');
}

/**
 * Defangs schemes (http -> hxxp, https -> hxxps, ftp -> fxp), URL hostnames,
 * and any `.onion` hostnames within a string. Idempotent: calling twice yields identical output.
 */
export function defangUrl(input: string): string {
  if (!input || typeof input !== 'string') return input;

  // 1. Defang explicit URLs (http://, https://, ftp://, or already hxxp:// with live dots)
  let result = input.replace(
    /\b(https?|hxxps?|ftp|fxp):\/\/([^\s/"'<>()]+)([^\s"'<>()]*)/gi,
    (_match, rawScheme: string, hostPart: string, rest: string) => {
      const lowerScheme = rawScheme.toLowerCase();
      let safeScheme = lowerScheme;
      if (lowerScheme === 'http') safeScheme = 'hxxp';
      else if (lowerScheme === 'https') safeScheme = 'hxxps';
      else if (lowerScheme === 'ftp') safeScheme = 'fxp';

      // Preserve optional userinfo@ or :port while defanging the hostname itself
      const atIdx = hostPart.lastIndexOf('@');
      const userInfo = atIdx >= 0 ? hostPart.slice(0, atIdx + 1) : '';
      const hostAndPort = atIdx >= 0 ? hostPart.slice(atIdx + 1) : hostPart;
      const colonIdx = hostAndPort.lastIndexOf(':');
      const host = colonIdx >= 0 ? hostAndPort.slice(0, colonIdx) : hostAndPort;
      const port = colonIdx >= 0 ? hostAndPort.slice(colonIdx) : '';

      return `${safeScheme}://${userInfo}${defangHost(host)}${port}${rest}`;
    }
  );

  // 2. Defang any remaining bare `.onion` domains anywhere in the text
  result = result.replace(
    /\b([a-z0-9-]+(?:\.[a-z0-9-]+)*)\.onion\b/gi,
    (_match, prefix: string) => `${defangHost(prefix)}[.]onion`
  );

  return result;
}

/**
 * Defangs a bare domain or URL-like value (used for indicator fields or URL metadata keys).
 */
export function defangDomainOrUrl(input: string): string {
  if (!input || typeof input !== 'string') return input;
  const trimmed = input.trim();

  if (/^(?:https?|hxxps?|ftp|fxp):\/\//i.test(trimmed) || /\.onion\b/i.test(trimmed)) {
    return defangUrl(trimmed);
  }

  // If it looks like a bare domain/path (e.g., "evil.example.com/leak"), defang the host segment
  const slashIdx = trimmed.indexOf('/');
  const hostPart = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  const pathPart = slashIdx >= 0 ? trimmed.slice(slashIdx) : '';

  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/i.test(hostPart)) {
    const colonIdx = hostPart.lastIndexOf(':');
    const host = colonIdx >= 0 ? hostPart.slice(0, colonIdx) : hostPart;
    const port = colonIdx >= 0 ? hostPart.slice(colonIdx) : '';
    return `${defangHost(host)}${port}${pathPart}`;
  }

  return defangUrl(trimmed);
}

/**
 * Recursively defangs all `.onion` references, http(s)/ftp URLs, and URL-keyed fields
 * in any plain object or array.
 */
export function defangDeep<T>(value: T, parentKey?: string): T {
  if (typeof value === 'string') {
    if (parentKey && URL_LIKE_KEY_REGEX.test(parentKey)) {
      return defangDomainOrUrl(value) as unknown as T;
    }
    return defangUrl(value) as unknown as T;
  }

  if (Array.isArray(value)) {
    return value.map((item) => defangDeep(item, parentKey)) as unknown as T;
  }

  if (value !== null && typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      output[k] = defangDeep(v, k);
    }
    return output as T;
  }

  return value;
}

/**
 * Determines whether a key represents a prohibited raw credential/password field.
 */
export function isProhibitedCredentialKey(key: string): boolean {
  if (SAFE_METADATA_FLAG_REGEX.test(key)) return false;
  return PROHIBITED_CREDENTIAL_KEY_REGEX.test(key);
}

/**
 * Recursively strips all prohibited plaintext/hashed password keys from any object or array.
 * Rule 3: Zero Plaintext Credential Storage — applied to both `metadata` and `raw_data`.
 */
export function scrubCredentials<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => scrubCredentials(item)) as unknown as T;
  }

  if (value !== null && typeof value === 'object') {
    const cleaned: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (isProhibitedCredentialKey(key)) {
        continue; // Drop raw credential fields completely
      }
      cleaned[key] = scrubCredentials(val);
    }
    return cleaned as T;
  }

  return value;
}

/**
 * Checks whether an object tree still contains any prohibited credential keys (useful for audits/tests).
 */
export function containsProhibitedCredentialKeys(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => containsProhibitedCredentialKeys(item));
  }

  if (value !== null && typeof value === 'object') {
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (isProhibitedCredentialKey(key)) {
        return true;
      }
      if (containsProhibitedCredentialKeys(val)) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Canonicalizes an indicator for storage and deterministic deduplication.
 * Defangs URLs and `.onion` indicators automatically.
 */
export function canonicalizeIndicator(indicator: string, type: ObservableType): string {
  const trimmed = indicator.trim();
  if (type === 'url' || /\.onion\b/i.test(trimmed) || /^(?:https?|hxxps?|ftp|fxp):\/\//i.test(trimmed)) {
    return defangDomainOrUrl(trimmed);
  }
  if (type === 'domain-name' || type === 'email-addr' || type === 'file-hash') {
    return trimmed.toLowerCase();
  }
  if (type === 'ransomware-leak') {
    return defangUrl(trimmed);
  }
  return trimmed;
}

/**
 * Builds a deterministic deduplication key scoped to (tenant, observable type, canonical indicator).
 */
export function buildIndicatorKey(
  tenantId: string,
  type: ObservableType,
  indicator: string
): string {
  const normalized = canonicalizeIndicator(indicator, type).toLowerCase();
  return `${tenantId.trim().toLowerCase()}::${type}::${normalized}`;
}
