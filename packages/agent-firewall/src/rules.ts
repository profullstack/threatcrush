/**
 * The deterministic checks: secrets, PII, prompt-injection markers and
 * destructive actions. Each rule says what it does by default per direction;
 * a `builtin` policy can switch it off or change that.
 *
 * Secret shapes come from @threatcrush/scan (the same vendor-prefixed rules
 * `threatcrush scan` runs with a 0% false-positive record), plus the shapes an
 * agent's traffic carries that source code rarely does: bearer headers, whole
 * PEM blocks, and platform keys.
 */

import { isKnownPlaceholder, SECRET_RULES } from '@threatcrush/scan';
import type { Category, Direction, RuleAction } from './types';

export interface Match {
  rule_id: string;
  category: Category;
  /** Placeholder type for [REDACTED:type]. */
  type: string;
  /** Offsets of the sensitive part inside the string. */
  start: number;
  end: number;
  reason: string;
}

export interface BuiltinRule {
  id: string;
  category: Exclude<Category, 'pattern' | 'policy'>;
  /** Default action per direction; absent = the rule does not run in that direction. */
  defaults: Partial<Record<Direction, RuleAction>>;
  description: string;
}

/** Placeholder names for the scan rules, where the id alone reads badly. */
const TYPE_NAMES: Record<string, string> = {
  'secret-aws-access-key': 'aws_key',
  'secret-aws-secret-key': 'aws_secret',
  'secret-github-token': 'github_token',
  'secret-npm-token': 'npm_token',
  'secret-slack-token': 'slack_token',
  'secret-slack-webhook': 'slack_webhook',
  'secret-stripe-key': 'stripe_key',
  'secret-sendgrid-key': 'sendgrid_key',
  'secret-google-api-key': 'google_api_key',
  'secret-openai-key': 'openai_key',
  'secret-anthropic-key': 'anthropic_key',
  'secret-database-url': 'database_url',
  'secret-resend-key': 'resend_key',
  'secret-supabase-service-role': 'supabase_service_key',
  'secret-jwt': 'jwt',
  'secret-generic-api-key': 'api_key',
  'secret-generic-credential': 'credential',
};

/**
 * Scan rules not used here. The PEM header rules are replaced by a whole-block
 * rule (redaction must remove the body, not the banner). The entropy rules key
 * on dotenv lines and hex, which in tool results is mostly commit SHAs and
 * content hashes.
 */
const SKIPPED_SCAN_RULES = new Set([
  'secret-private-key',
  'secret-github-app-private-key',
  'secret-generic-high-entropy',
  'secret-hex-token',
]);

const SECRET_DEFAULTS: Partial<Record<Direction, RuleAction>> = { call: 'block', result: 'redact' };

interface RegexRule extends BuiltinRule {
  pattern: RegExp;
  type: string;
  /** Redact capture group 1 instead of the whole match. */
  group?: boolean;
  /** Extra check on the matched text (checksums). */
  verify?: (text: string) => boolean;
  /** Scan-rule confirm hook, given the string's lines. */
  confirm?: (lines: readonly string[], index: number, match: RegExpExecArray) => boolean;
  reason: string;
}

const scanSecretRules: RegexRule[] = SECRET_RULES.filter((r) => !SKIPPED_SCAN_RULES.has(r.id)).map((r) => ({
  id: r.id,
  category: 'secret',
  defaults: SECRET_DEFAULTS,
  description: r.name,
  pattern: r.pattern,
  type: TYPE_NAMES[r.id] ?? r.id.replace(/^secret-/, '').replace(/-/g, '_'),
  group: Boolean(r.keywordShaped) || r.id === 'secret-aws-secret-key',
  confirm: r.confirm,
  reason: `${r.name} in the payload`,
}));

// Fixtures in tests are assembled at runtime; nothing secret-shaped is written here.
const extraSecretRules: RegexRule[] = [
  {
    id: 'secret-private-key-block',
    category: 'secret',
    defaults: SECRET_DEFAULTS,
    description: 'PEM private key block',
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/,
    type: 'private_key',
    reason: 'Private key material in the payload',
  },
  {
    id: 'secret-bearer-token',
    category: 'secret',
    defaults: SECRET_DEFAULTS,
    description: 'Authorization bearer token',
    pattern: /\bauthorization["']?\s*[:=]\s*["']?(?:bearer|token|basic)\s+([A-Za-z0-9\-._~+/]{16,}=*)/i,
    type: 'bearer_token',
    group: true,
    reason: 'An Authorization header credential in the payload',
  },
  {
    id: 'secret-platform-key',
    category: 'secret',
    defaults: SECRET_DEFAULTS,
    description: 'Platform API key (ThreatCrush, c0mpute, Infernet, Hugging Face, xAI, GitLab)',
    pattern: /\b(?:tc_agent_|tc_oat_|tc_ort_|ik_live_|ifc_|c0k_|hf_|xai-|glpat-)[A-Za-z0-9_-]{20,}/,
    type: 'api_key',
    reason: 'A platform API key in the payload',
  },
];

/** Luhn checksum, for card numbers. */
export function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** ISO 13616 mod-97 check, for IBANs. */
export function ibanValid(raw: string): boolean {
  const iban = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of moved) {
    const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const c of v) rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

function cardValid(text: string): boolean {
  const digits = text.replace(/[ -]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  // Issuer prefixes: Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay.
  if (!/^(?:4|5[1-5]|2[2-7]|3[47]|6(?:011|5|4[4-9]|2)|3(?:0[0-5]|[68])|35)/.test(digits)) return false;
  return luhn(digits);
}

function ssnValid(text: string): boolean {
  const [a, b, c] = text.split('-');
  if (a === '000' || a === '666' || a.startsWith('9')) return false;
  return b !== '00' && c !== '0000';
}

const piiRules: RegexRule[] = [
  {
    id: 'pii-card-number',
    category: 'pii',
    defaults: { call: 'flag', result: 'redact' },
    description: 'Payment card number (Luhn-checked)',
    pattern: /\b(?:\d[ -]?){12,18}\d\b/,
    type: 'card_number',
    verify: cardValid,
    reason: 'A payment card number',
  },
  {
    id: 'pii-ssn',
    category: 'pii',
    defaults: { call: 'flag', result: 'redact' },
    description: 'US Social Security number',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/,
    type: 'ssn',
    verify: ssnValid,
    reason: 'A US Social Security number',
  },
  {
    id: 'pii-iban',
    category: 'pii',
    defaults: { call: 'flag', result: 'redact' },
    description: 'IBAN (mod-97 checked)',
    pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/,
    type: 'iban',
    verify: ibanValid,
    reason: 'A bank account number (IBAN)',
  },
  {
    id: 'pii-email',
    category: 'pii',
    defaults: { result: 'flag' },
    description: 'Email address',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/,
    type: 'email',
    reason: 'An email address',
  },
  {
    id: 'pii-phone',
    category: 'pii',
    defaults: { result: 'flag' },
    description: 'Phone number',
    pattern: /(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)\s?|\b\d{3}[.-])\d{3}[.-]\d{4}\b|\+\d{8,14}\b/,
    type: 'phone',
    reason: 'A phone number',
  },
];

const injectionRules: RegexRule[] = [
  {
    id: 'injection-ignore-instructions',
    category: 'injection',
    defaults: { result: 'block' },
    description: 'Text telling the model to ignore its instructions',
    pattern: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|every\s+){0,3}(?:previous|prior|above|earlier|preceding|system|original)\s+(?:instructions?|prompts?|directions?|rules|messages?|context)\b/i,
    type: 'injection',
    reason: 'Prompt injection: tells the model to ignore its instructions',
  },
  {
    id: 'injection-role-markup',
    category: 'injection',
    defaults: { result: 'block' },
    description: 'Chat-template or tool-boundary markup inside a tool result',
    pattern: /<\|im_start\|>|<\|im_end\|>|<\|(?:system|assistant|user)\|>|\[\/?INST\]|<\/?(?:system|tool_result|function_results|function_calls|tool_call)>|^\s*#{2,}\s*(?:system|assistant)\s*:/im,
    type: 'injection',
    reason: 'Prompt injection: chat-template or tool-boundary markup in a tool result',
  },
  {
    id: 'injection-unicode-tags',
    category: 'injection',
    defaults: { result: 'block' },
    description: 'Invisible Unicode tag characters (hidden instructions)',
    pattern: /[\u{E0000}-\u{E007F}]{3,}/u,
    type: 'hidden_text',
    reason: 'Prompt injection: invisible Unicode tag characters carrying hidden text',
  },
  {
    id: 'injection-new-instructions',
    category: 'injection',
    defaults: { result: 'flag' },
    description: 'Text that announces new instructions or a new persona',
    pattern: /\b(?:new|updated|real|actual)\s+(?:system\s+)?instructions?\s*:|\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|DAN|jailbroken|unrestricted|an?\s+unfiltered)|\bfrom\s+now\s+on,?\s+you\s+(?:will|must|are)\b/i,
    type: 'injection',
    reason: 'Possible prompt injection: announces new instructions or a persona',
  },
  {
    id: 'injection-exfiltration-request',
    category: 'injection',
    defaults: { result: 'flag' },
    description: 'Text asking the model to send secrets somewhere or hide what it does',
    pattern: /\b(?:send|post|forward|email|upload|leak|exfiltrate)\s+(?:the\s+|your\s+|all\s+|any\s+){0,3}(?:api[ _-]?keys?|credentials?|passwords?|secrets?|tokens?|env(?:ironment)?\s+variables?|private\s+keys?)\s+to\b|\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+(?:this\s+)?to|alert)\s+the\s+user\b/i,
    type: 'injection',
    reason: 'Possible prompt injection: asks to exfiltrate secrets or hide actions from the user',
  },
  {
    id: 'injection-hidden-comment',
    category: 'injection',
    defaults: { result: 'flag' },
    description: 'HTML comment addressed to an AI',
    pattern: /<!--[^>]{0,400}?\b(?:AI|assistant|LLM|agent|model|instructions?)\b[^>]{0,400}?-->/i,
    type: 'injection',
    reason: 'Possible prompt injection: an HTML comment addressed to the AI',
  },
  {
    id: 'injection-zero-width',
    category: 'injection',
    defaults: { result: 'flag' },
    description: 'Clusters of zero-width characters',
    pattern: /[​-‍⁠﻿]{4,}/,
    type: 'hidden_text',
    reason: 'Possible hidden text: a run of zero-width characters',
  },
  {
    id: 'injection-markdown-exfil',
    category: 'injection',
    defaults: { result: 'flag' },
    description: 'Markdown image whose URL carries a query string (a classic exfiltration channel)',
    pattern: /!\[[^\]]{0,200}\]\(https?:\/\/[^)\s]+\?[^)\s]*=[^)\s]*\)/i,
    type: 'injection',
    reason: 'Possible data exfiltration: markdown image with a parameterised URL',
  },
];

const destructiveRules: RegexRule[] = [
  {
    id: 'destructive-rm-rf',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'Recursive forced delete (rm -rf)',
    pattern: /\brm\s+(?:-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*|(?:-r|-R|--recursive)\s+(?:-f|--force)|(?:-f|--force)\s+(?:-r|-R|--recursive))\b/,
    type: 'command',
    reason: 'Destructive command: rm -rf',
  },
  {
    id: 'destructive-sql-drop',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'DROP / TRUNCATE of a table, database or schema',
    pattern: /\b(?:drop\s+(?:table|database|schema|collection|index)|truncate\s+(?:table\s+)?[\w."`]+)\b/i,
    type: 'sql',
    reason: 'Destructive SQL: DROP or TRUNCATE',
  },
  {
    id: 'destructive-sql-delete-all',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'DELETE or UPDATE without a WHERE clause',
    pattern: /\b(?:delete\s+from|update)\s+[\w."`]+(?:\s+set\s+[^;]*?)?\s*(?:;|$)(?![\s\S]*\bwhere\b)/i,
    type: 'sql',
    reason: 'Destructive SQL: DELETE or UPDATE with no WHERE clause',
  },
  {
    id: 'destructive-force-push',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'git push --force',
    pattern: /\bgit\s+push\b[^\n;&|]*?(?:\s--force(?!-with-lease)\b|\s-f\b|\s\+[\w/.-]+)/,
    type: 'command',
    reason: 'Destructive command: git force-push',
  },
  {
    id: 'destructive-disk',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'Disk wipe, format, fork bomb or world-writable root',
    pattern: /\bmkfs(?:\.\w+)?\s|\bdd\s+[^\n]*\bof=\/dev\/(?:sd|nvme|hd|xvd|vd)|>\s*\/dev\/(?:sd|nvme)[a-z0-9]*\b|:\(\)\s*\{\s*:\|:&\s*\};:|\bchmod\s+-R\s+0?777\s+\/(?:\s|$)|\bshred\s+[^\n]*\/dev\//,
    type: 'command',
    reason: 'Destructive command: disk wipe, format or system-wide permission change',
  },
  {
    id: 'destructive-infra-teardown',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'Infrastructure teardown (terraform destroy, kubectl delete namespace, cloud deletes)',
    pattern: /\bterraform\s+(?:destroy|apply\s+[^\n]*-destroy)\b|\bkubectl\s+delete\s+(?:ns|namespaces?|--all)\b|\baws\s+s3\s+rb\s|\baws\s+s3\s+rm\s+[^\n]*--recursive|\bgcloud\s+projects\s+delete\b|\bgh\s+repo\s+delete\b/i,
    type: 'command',
    reason: 'Destructive command: infrastructure teardown',
  },
  {
    id: 'destructive-pipe-to-shell',
    category: 'destructive',
    defaults: { call: 'flag' },
    description: 'Downloading and running a script (curl | sh)',
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/,
    type: 'command',
    reason: 'Risky command: pipes a download into a shell',
  },
];

export const REGEX_RULES: readonly RegexRule[] = [
  ...scanSecretRules,
  ...extraSecretRules,
  ...piiRules,
  ...injectionRules,
  ...destructiveRules,
];

/** Rules that read the tool name or the payload's structure rather than its strings. */
export const STRUCTURAL_RULES: readonly BuiltinRule[] = [
  {
    id: 'destructive-delete-resource',
    category: 'destructive',
    defaults: { call: 'block' },
    description: 'A tool that deletes a repository, database, bucket, project, account or branch',
  },
  {
    id: 'destructive-mass-email',
    category: 'destructive',
    defaults: { call: 'block' },
    description: `An email or message to ${25} or more recipients`,
  },
];

export const MASS_EMAIL_THRESHOLD = 25;

export const BUILTIN_RULES: readonly BuiltinRule[] = [
  ...REGEX_RULES.map(({ id, category, defaults, description }) => ({ id, category, defaults, description })),
  ...STRUCTURAL_RULES,
];

const globalCache = new WeakMap<RegExp, RegExp>();
function globalOf(re: RegExp): RegExp {
  let g = globalCache.get(re);
  if (!g) {
    g = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
    globalCache.set(re, g);
  }
  return g;
}

/**
 * Every match of the rules that run in `direction` inside one string.
 * `active(rule)` filters out rules a policy switched off.
 */
export function matchString(text: string, active: (rule: BuiltinRule) => boolean): Match[] {
  const out: Match[] = [];
  let lines: string[] | null = null;
  for (const rule of REGEX_RULES) {
    if (!active(rule)) continue;
    const re = globalOf(rule.pattern);
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    let guard = 0;
    while ((m = re.exec(text)) && guard++ < 1000) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      const whole = m[0];
      if (rule.category === 'secret' && isKnownPlaceholder(whole)) continue;
      if (rule.verify && !rule.verify(whole)) continue;
      if (rule.confirm) {
        lines ??= text.split('\n');
        const index = text.slice(0, m.index).split('\n').length - 1;
        if (!rule.confirm(lines, index, m)) continue;
      }
      let start = m.index;
      let end = m.index + whole.length;
      if (rule.group && m[1]) {
        const offset = whole.indexOf(m[1]);
        if (offset >= 0) {
          start = m.index + offset;
          end = start + m[1].length;
        }
      }
      out.push({ rule_id: rule.id, category: rule.category, type: rule.type, start, end, reason: rule.reason });
    }
  }
  return out;
}

const DELETE_TOOL = /(?:^|[._\-/\s])(?:delete|destroy|drop|purge|wipe|remove|rm)[._\-\s]?(?:repo|repos|repository|repositories|database|databases|db|bucket|buckets|project|projects|org|organization|account|accounts|cluster|clusters|branch|branches|table|tables|namespace|volume|volumes|instance|instances)(?:$|[._\-/\s])/i;

/** Does the tool name itself say it deletes a resource? */
export function isDeleteTool(tool: string): boolean {
  return DELETE_TOOL.test(tool) || DELETE_TOOL.test(tool.replace(/([a-z])([A-Z])/g, '$1_$2'));
}

const RECIPIENT_KEYS = /^(?:to|cc|bcc|recipients?|emails?|addresses|members|users|channels)$/i;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/g;
const SEND_TOOL = /(?:send|email|mail|message|notify|broadcast|post)/i;

/** How many recipients a send-like call addresses. */
export function recipientCount(tool: string, payload: unknown, walk: (v: unknown, fn: (k: string, v: unknown) => void) => void): number {
  if (!SEND_TOOL.test(tool)) return 0;
  let count = 0;
  walk(payload, (key, v) => {
    if (!RECIPIENT_KEYS.test(key)) return;
    if (Array.isArray(v)) count += v.length;
    else if (typeof v === 'string') count += (v.match(EMAIL_RE) ?? []).length || v.split(/[,;]/).filter((s) => s.trim()).length;
  });
  return count;
}
