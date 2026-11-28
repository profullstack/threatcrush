/**
 * Account-flow requests: the endpoints an account takeover goes through.
 *
 * The College Board breach (November 2026) is the model. Attackers found a flaw
 * in the professional-account signup page, then used their access to reset the
 * passwords of many student accounts, all from one device (every victim's
 * notice named the same town). Each of those requests answered 200, and the
 * daemon dropped every 2xx/3xx request that CRS did not score, so none of it
 * reached a rule. A request that changes who controls an account is worth
 * counting whatever it answered:
 *
 *   recovery  password reset/forgot/change, email change, magic link/OTP send
 *   signup    account creation
 *
 * Only state-changing methods count (POST, PUT, PATCH): loading the reset form
 * is not a reset. The classifier reads the path, plus the querystring for
 * WordPress, whose wp-login.php names the step in `action=`.
 */
export type AccountFlow = 'recovery' | 'signup';

const MUTATING = new Set(['POST', 'PUT', 'PATCH']);

/**
 * Recovery words are specific enough to match anywhere in the path:
 * `/forgot-password`, `/api/auth/reset-password/<token>`, `/password/reset`,
 * `/ForgotPassword.aspx`, better-auth's `/api/auth/forget-password` and
 * `/request-password-reset`, Supabase's `/auth/v1/recover`, `/auth/v1/otp`,
 * `/auth/v1/magiclink`, and `PUT /auth/v1/user` (Supabase's password and email
 * change).
 */
const RECOVERY_PATH = new RegExp(
  [
    String.raw`(?:^|/)(?:forgot|forget|lost|reset|recover|change|update|request)[-_]?(?:your[-_]?|my[-_]?)?(?:password|passwd|pass|pwd|pw|email)(?:[-_]?reset)?(?:/|\.|$)`,
    String.raw`(?:^|/)(?:password|passwd|pwd)[-_/](?:reset|forgot|recover|recovery|change|update|new)(?:/|\.|$)`,
    String.raw`(?:^|/)account[-_/]recovery(?:/|\.|$)`,
    String.raw`(?:^|/)recover(?:y)?(?:/|$)`,
    String.raw`^/auth/v1/(?:recover|otp|magiclink|user)/?$`,
  ].join('|'),
  'i',
);

/**
 * Signup words (`register` above all) are also device, node and webhook
 * registration, which a fleet does over and over from one address. So a signup
 * word counts only as the account part of a path: after nothing but `api`,
 * versions, `auth`, `account(s)`, `user(s)`, `member(s)`, `identity` or a
 * locale, and followed by at most one more word (`/register/professional`,
 * better-auth's `/api/auth/sign-up/email`). `/api/nodes/register` is not a
 * signup.
 */
const SIGNUP_PATH =
  /^(?:\/(?:api|v\d+|auth|accounts?|users?|members?|identity|public|[a-z]{2}(?:[-_][a-z]{2})?))*\/(?:sign[-_]?up|register|registration|create[-_]?account|new[-_]?account)(?:\/[a-z][a-z_-]*)?\/?(?:\.[a-z]+)?$/i;

const WP_RECOVERY = /^(?:lostpassword|retrievepassword|resetpass|rp)$/i;

export function classifyAccountFlow(method: string | undefined, url: string | undefined): AccountFlow | null {
  if (!method || !url || !MUTATING.has(method.toUpperCase())) return null;
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  if (/(?:^|\/)wp-login\.php$/i.test(path)) {
    const action = new URLSearchParams(q >= 0 ? url.slice(q + 1) : '').get('action') ?? '';
    if (WP_RECOVERY.test(action)) return 'recovery';
    if (/^register$/i.test(action)) return 'signup';
    return null;
  }
  if (RECOVERY_PATH.test(path)) return 'recovery';
  if (SIGNUP_PATH.test(path)) return 'signup';
  return null;
}

/**
 * The path with its querystring dropped and anything that looks like a reset
 * token replaced by `:token`. A reset link IS the credential until it is used,
 * and these paths are stored, shown in the TUI, put in pages and uploaded as
 * evidence. A segment counts as a token when it is 16+ characters of base64url,
 * hex or JWT alphabet with at least one digit, or any UUID.
 */
export function redactAccountPath(url: string): string {
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  return path
    .split('/')
    .map((seg) =>
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)
      || (seg.length >= 16 && /^[A-Za-z0-9_.~%=-]+$/.test(seg) && /\d/.test(seg))
        ? ':token'
        : seg,
    )
    .join('/');
}
