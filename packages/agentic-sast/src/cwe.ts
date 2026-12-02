/**
 * CWE vocabulary: names, default severities, and families for dedupe.
 *
 * Models name the same bug with neighbouring CWEs (CWE-89 vs CWE-564, CWE-78
 * vs CWE-77, CWE-79 vs CWE-80). Dedupe and the benchmark both compare by
 * family so that is one finding, not two.
 */
import type { Severity } from './types';

interface CweInfo {
  name: string;
  severity: Severity;
  family: string;
  /** No attacker source needed: the defect is the code itself. */
  intrinsic?: boolean;
}

export const CWE: Record<string, CweInfo> = {
  'CWE-89': { name: 'SQL Injection', severity: 'high', family: 'sqli' },
  'CWE-564': { name: 'SQL Injection: Hibernate', severity: 'high', family: 'sqli' },
  'CWE-943': { name: 'NoSQL Injection', severity: 'high', family: 'sqli' },
  'CWE-78': { name: 'OS Command Injection', severity: 'critical', family: 'cmdi' },
  'CWE-77': { name: 'Command Injection', severity: 'critical', family: 'cmdi' },
  'CWE-88': { name: 'Argument Injection', severity: 'high', family: 'cmdi' },
  'CWE-94': { name: 'Code Injection', severity: 'critical', family: 'code' },
  'CWE-95': { name: 'Eval Injection', severity: 'critical', family: 'code' },
  'CWE-1336': { name: 'Server-Side Template Injection', severity: 'critical', family: 'code' },
  'CWE-502': { name: 'Deserialization of Untrusted Data', severity: 'critical', family: 'deser' },
  'CWE-79': { name: 'Cross-site Scripting', severity: 'medium', family: 'xss' },
  'CWE-80': { name: 'Basic XSS', severity: 'medium', family: 'xss' },
  'CWE-22': { name: 'Path Traversal', severity: 'high', family: 'path' },
  'CWE-23': { name: 'Relative Path Traversal', severity: 'high', family: 'path' },
  'CWE-73': { name: 'External Control of File Name or Path', severity: 'high', family: 'path' },
  'CWE-434': { name: 'Unrestricted File Upload', severity: 'high', family: 'upload' },
  'CWE-918': { name: 'Server-Side Request Forgery', severity: 'high', family: 'ssrf' },
  'CWE-601': { name: 'Open Redirect', severity: 'medium', family: 'redirect' },
  'CWE-611': { name: 'XML External Entity', severity: 'high', family: 'xxe' },
  'CWE-776': { name: 'XML Entity Expansion', severity: 'medium', family: 'xxe' },
  'CWE-90': { name: 'LDAP Injection', severity: 'high', family: 'ldap' },
  'CWE-643': { name: 'XPath Injection', severity: 'high', family: 'xpath' },
  'CWE-113': { name: 'HTTP Response Splitting', severity: 'medium', family: 'header' },
  'CWE-117': { name: 'Log Injection', severity: 'low', family: 'log' },
  'CWE-352': { name: 'Cross-Site Request Forgery', severity: 'medium', family: 'csrf' },
  'CWE-1321': { name: 'Prototype Pollution', severity: 'high', family: 'proto' },
  'CWE-915': { name: 'Mass Assignment', severity: 'high', family: 'massassign' },
  'CWE-639': { name: 'Authorization Bypass Through User-Controlled Key (IDOR)', severity: 'high', family: 'authz' },
  'CWE-862': { name: 'Missing Authorization', severity: 'high', family: 'authz' },
  'CWE-863': { name: 'Incorrect Authorization', severity: 'high', family: 'authz' },
  'CWE-285': { name: 'Improper Authorization', severity: 'high', family: 'authz' },
  'CWE-284': { name: 'Improper Access Control', severity: 'high', family: 'authz' },
  'CWE-306': { name: 'Missing Authentication for Critical Function', severity: 'high', family: 'authn' },
  'CWE-287': { name: 'Improper Authentication', severity: 'high', family: 'authn' },
  'CWE-307': { name: 'Excessive Authentication Attempts', severity: 'medium', family: 'authn', intrinsic: true },
  'CWE-384': { name: 'Session Fixation', severity: 'medium', family: 'session' },
  'CWE-613': { name: 'Insufficient Session Expiration', severity: 'low', family: 'session', intrinsic: true },
  'CWE-614': { name: 'Cookie Without Secure Flag', severity: 'low', family: 'cookie', intrinsic: true },
  'CWE-1004': { name: 'Cookie Without HttpOnly', severity: 'low', family: 'cookie', intrinsic: true },
  'CWE-798': { name: 'Hard-coded Credentials', severity: 'high', family: 'secret', intrinsic: true },
  'CWE-259': { name: 'Hard-coded Password', severity: 'high', family: 'secret', intrinsic: true },
  'CWE-321': { name: 'Hard-coded Cryptographic Key', severity: 'high', family: 'secret', intrinsic: true },
  'CWE-256': { name: 'Plaintext Storage of a Password', severity: 'medium', family: 'pwstore', intrinsic: true },
  'CWE-916': { name: 'Weak Password Hash', severity: 'medium', family: 'pwstore', intrinsic: true },
  'CWE-327': { name: 'Broken or Risky Crypto Algorithm', severity: 'medium', family: 'crypto', intrinsic: true },
  'CWE-328': { name: 'Weak Hash', severity: 'medium', family: 'crypto', intrinsic: true },
  'CWE-330': { name: 'Insufficiently Random Values', severity: 'medium', family: 'random', intrinsic: true },
  'CWE-338': { name: 'Weak PRNG', severity: 'medium', family: 'random', intrinsic: true },
  'CWE-295': { name: 'Improper Certificate Validation', severity: 'medium', family: 'tls', intrinsic: true },
  'CWE-347': { name: 'Improper Verification of Cryptographic Signature', severity: 'high', family: 'jwt', intrinsic: true },
  'CWE-345': { name: 'Insufficient Verification of Data Authenticity', severity: 'high', family: 'jwt' },
  'CWE-489': { name: 'Active Debug Code', severity: 'medium', family: 'debug', intrinsic: true },
  'CWE-215': { name: 'Debug Info Exposure', severity: 'medium', family: 'debug', intrinsic: true },
  'CWE-200': { name: 'Exposure of Sensitive Information', severity: 'medium', family: 'infoleak' },
  'CWE-209': { name: 'Error Message Information Exposure', severity: 'low', family: 'infoleak' },
  'CWE-532': { name: 'Sensitive Info in Log File', severity: 'low', family: 'infoleak', intrinsic: true },
  'CWE-312': { name: 'Cleartext Storage of Sensitive Information', severity: 'medium', family: 'pwstore', intrinsic: true },
  'CWE-319': { name: 'Cleartext Transmission', severity: 'medium', family: 'tls', intrinsic: true },
  'CWE-942': { name: 'Permissive CORS Policy', severity: 'medium', family: 'cors', intrinsic: true },
  'CWE-1275': { name: 'Cookie SameSite Missing', severity: 'low', family: 'cookie', intrinsic: true },
  'CWE-400': { name: 'Uncontrolled Resource Consumption', severity: 'medium', family: 'dos' },
  'CWE-1333': { name: 'ReDoS', severity: 'medium', family: 'dos' },
  'CWE-770': { name: 'Allocation Without Limits', severity: 'medium', family: 'dos' },
  'CWE-20': { name: 'Improper Input Validation', severity: 'medium', family: 'validation' },
  'CWE-1236': { name: 'CSV Injection', severity: 'low', family: 'csv' },
  'CWE-74': { name: 'Injection', severity: 'high', family: 'injection' },
  'CWE-501': { name: 'Trust Boundary Violation', severity: 'medium', family: 'trustbound' },
};

/** Normalise `89`, `cwe89`, `CWE-089: SQL...` to `CWE-89`. Unknown input gives `CWE-20`. */
export function normalizeCwe(raw: unknown): string {
  const m = /(\d{1,4})/.exec(String(raw ?? ''));
  if (!m) return 'CWE-20';
  return `CWE-${Number.parseInt(m[1], 10)}`;
}

export function cweInfo(cwe: string): CweInfo {
  return CWE[cwe] ?? { name: cwe, severity: 'medium', family: cwe };
}

export function cweFamily(cwe: string): string {
  return cweInfo(cwe).family;
}

/** Defects that are the code itself (a hardcoded key, debug=True): no attacker source to cite. */
export function isIntrinsic(cwe: string): boolean {
  return cweInfo(cwe).intrinsic === true;
}

/** Default CWE for a sink class from the threat model, used by the sink sweep. */
export const SINK_CWE: Record<string, string> = {
  sql: 'CWE-89',
  command: 'CWE-78',
  'code-eval': 'CWE-94',
  deserialize: 'CWE-502',
  template: 'CWE-79',
  path: 'CWE-22',
  ssrf: 'CWE-918',
  redirect: 'CWE-601',
  xxe: 'CWE-611',
  secret: 'CWE-798',
  upload: 'CWE-434',
  ldap: 'CWE-90',
  xpath: 'CWE-643',
  trust: 'CWE-501',
  cookie: 'CWE-614',
};

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;

export function normalizeSeverity(raw: unknown, cwe: string): Severity {
  const s = String(raw ?? '').toLowerCase().trim();
  if ((SEVERITIES as readonly string[]).includes(s)) return s as Severity;
  if (s === 'moderate') return 'medium';
  if (s === 'error') return 'high';
  if (s === 'warning') return 'medium';
  return cweInfo(cwe).severity;
}
