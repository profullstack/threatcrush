/**
 * Public form submissions that spammers target: comments, contact forms,
 * guestbooks, reviews, newsletter signups and forum posts. (Account signups are
 * core/account-flow.ts.) A spam run answers 200 like any real submission, so
 * log-watcher used to drop them; it now tags them `details.form_flow` and the
 * spam-watch module counts them.
 *
 * Only state-changing methods count: loading a contact page is not a contact.
 */
export type FormFlow = 'comment' | 'contact' | 'guestbook' | 'review' | 'newsletter' | 'post';

const MUTATING = new Set(['POST', 'PUT']);

const RULES: Array<[FormFlow, RegExp]> = [
  // WordPress, Disqus-style and REST comment endpoints.
  ['comment', /(?:^|\/)(?:wp-comments-post\.php|comments?|replies|reply)(?:\/|\.[a-z]+$|$)/i],
  ['contact', /(?:^|\/)(?:contact(?:[-_]?us)?|feedback|enquiry|inquiry|support[-_]request|message)(?:\/|\.[a-z]+$|$)/i],
  ['guestbook', /(?:^|\/)guest[-_]?book(?:\/|\.[a-z]+$|$)/i],
  ['review', /(?:^|\/)(?:reviews?|testimonials?|ratings?)(?:\/|\.[a-z]+$|$)/i],
  ['newsletter', /(?:^|\/)(?:newsletter|subscribe|mailing[-_]?list|waitlist|wait[-_]list)(?:\/|\.[a-z]+$|$)/i],
  // phpBB, vBulletin, MyBB, SMF, Discourse new posts and topics.
  ['post', /(?:^|\/)(?:posting\.php|newreply\.php|newthread\.php|new[-_]?topic|new[-_]?post)(?:\/|$)/i],
];

/** Paths that look like a form but are API plumbing a fleet calls from one address. */
const NOT_A_FORM = /(?:^|\/)(?:webhooks?|hooks|_next|graphql|trpc|ingest|telemetry|metrics|events|beacon)(?:\/|$)/i;

export function classifyFormFlow(method: string | undefined, url: string | undefined): FormFlow | null {
  if (!method || !url || !MUTATING.has(method.toUpperCase())) return null;
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  if (NOT_A_FORM.test(path)) return null;
  for (const [flow, re] of RULES) if (re.test(path)) return flow;
  return null;
}
