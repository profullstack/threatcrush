import type { SupabaseClient } from "@supabase/supabase-js";
import type { Principal } from "./access";
import { isSettledStatus } from "./payment-status";
import { hasActivePeriod, periodEnd, type SubscriptionRow } from "./reputation";

/**
 * Paid first-party modules. The daemon module asks
 * GET /api/v1/entitlements/<module> with the key or session it already has;
 * an org may run the module while any settled module_subscriptions row's
 * period has not ended. Rows come from CoinPay payments (the webhook stamps
 * the period, stacking a renewal on the running one) or from a hand-made
 * 'comp' grant.
 *
 * Sales stay off per module until its env flag is set, so a price is never
 * charged before it is chosen; a comp grant works either way.
 */

export interface ModulePlan {
  id: string;
  name: string;
  months: number;
  amount_usd: number;
  /** Hours of service the plan buys, for modules priced by the hour. */
  hours?: number;
}

export interface PaidModule {
  slug: string;
  name: string;
  /** The page that explains it and how to buy it. */
  url: string;
  salesEnv: string;
  /**
   * On sale unless salesEnv is "false" (the price is set). Without it a module
   * stays off until salesEnv is "true".
   */
  salesDefault?: boolean;
  /** Price per hour of service, for modules billed by the hour. */
  hourly_usd?: number;
  plans: ModulePlan[];
}

/**
 * Hours in one billing month here: periods are PERIOD_DAYS_PER_MONTH (30)
 * days, so a "1 month" plan buys 720 hours.
 */
export const HOURS_PER_PLAN_MONTH = 30 * 24;
/** Hours in an average calendar month, for the "per month" figure shown. */
export const HOURS_PER_MONTH = 730;

/**
 * Spam Watch is priced at 2x what it costs us to serve one subscriber for an
 * hour (the owner's rule), and sold as prepaid blocks of hours, because
 * module_subscriptions stores periods in months. The arithmetic is in
 * modules/spam-watch/README.md: ~$0.0030/h of dev2 for the threatcrush.com
 * stack, so $0.006/h. The smallest block is 720 h ($4.32): crypto network fees
 * would eat a smaller charge.
 */
export const SPAM_WATCH_HOURLY_USD = 0.006;

const cents = (n: number) => Math.round(n * 100) / 100;

function hourlyPlans(name: string, hourly: number): ModulePlan[] {
  return [
    {
      id: "monthly",
      name: `${name}, 720 hours (30 days)`,
      months: 1,
      hours: HOURS_PER_PLAN_MONTH,
      amount_usd: cents(hourly * HOURS_PER_PLAN_MONTH),
    },
    {
      id: "yearly",
      name: `${name}, 8,640 hours (360 days)`,
      months: 12,
      hours: 12 * HOURS_PER_PLAN_MONTH,
      amount_usd: cents(hourly * 12 * HOURS_PER_PLAN_MONTH),
    },
  ];
}

/** "$0.006/hour" for an hourly module. */
export function hourlyPrice(mod: PaidModule): string | null {
  return mod.hourly_usd ? `$${mod.hourly_usd}/hour` : null;
}

/** The hourly rate over an average month (730 h), e.g. 4.38. */
export function monthlyEquivalent(mod: PaidModule): number | null {
  return mod.hourly_usd ? cents(mod.hourly_usd * HOURS_PER_MONTH) : null;
}

export const PAID_MODULES: Record<string, PaidModule> = {
  "link-watch": {
    slug: "link-watch",
    name: "Link Watch",
    url: "https://threatcrush.com/link-watch",
    salesEnv: "LINK_WATCH_SALES_ENABLED",
    plans: [
      { id: "monthly", name: "Link Watch, 1 month", months: 1, amount_usd: 9 },
      { id: "yearly", name: "Link Watch, 12 months", months: 12, amount_usd: 90 },
    ],
  },
  "spam-watch": {
    slug: "spam-watch",
    name: "Spam Watch",
    url: "https://threatcrush.com/spam-watch",
    salesEnv: "SPAM_WATCH_SALES_ENABLED",
    salesDefault: true,
    hourly_usd: SPAM_WATCH_HOURLY_USD,
    plans: hourlyPlans("Spam Watch", SPAM_WATCH_HOURLY_USD),
  },
};

export function paidModule(slug: unknown): PaidModule | null {
  return typeof slug === "string" && Object.hasOwn(PAID_MODULES, slug) ? PAID_MODULES[slug] : null;
}

export function moduleSalesEnabled(mod: PaidModule): boolean {
  const flag = process.env[mod.salesEnv];
  return mod.salesDefault ? flag !== "false" : flag === "true";
}

export function modulePlan(mod: PaidModule, id: unknown): ModulePlan | null {
  return mod.plans.find((p) => p.id === id) ?? null;
}

/** The latest settled period end among rows, or null. */
export function latestPeriodEnd(rows: SubscriptionRow[]): Date | null {
  let best: number | null = null;
  for (const r of rows) {
    if (!isSettledStatus(r.status) || !r.period_end) continue;
    const t = Date.parse(r.period_end);
    if (best === null || t > best) best = t;
  }
  return best === null ? null : new Date(best);
}

/** The orgs a caller can act for: an agent key's own org, a user's memberships. */
export async function orgsOf(admin: SupabaseClient, p: Principal): Promise<string[]> {
  if (p.kind === "agent") return [p.orgId];
  const { data } = await admin.from("organization_members").select("org_id").eq("user_id", p.userId);
  return (data ?? []).map((r: { org_id: string }) => r.org_id);
}

export interface Entitlement {
  module: string;
  active: boolean;
  until: string | null;
  org_id: string | null;
}

/** Whether any of these orgs may run the module now, and until when. */
export async function entitlementFor(
  admin: SupabaseClient,
  mod: PaidModule,
  orgIds: string[],
  now: number = Date.now(),
): Promise<Entitlement> {
  const none = { module: mod.slug, active: false, until: null, org_id: null };
  if (orgIds.length === 0) return none;
  const { data, error } = await admin
    .from("module_subscriptions")
    .select("org_id, status, period_end")
    .eq("module", mod.slug)
    .in("org_id", orgIds)
    .gt("period_end", new Date(now).toISOString());
  if (error || !data) return none;
  const rows = data as Array<SubscriptionRow & { org_id: string }>;
  if (!hasActivePeriod(rows, now)) return none;
  const best = rows
    .filter((r) => hasActivePeriod([r], now))
    .sort((a, b) => Date.parse(b.period_end as string) - Date.parse(a.period_end as string))[0];
  return { module: mod.slug, active: true, until: best.period_end, org_id: best.org_id };
}

/** When a new payment's period ends, stacked on the org's running period for this module. */
export async function nextPeriodEnd(
  admin: SupabaseClient,
  orgId: string,
  module: string,
  months: number,
  now: Date,
): Promise<Date> {
  const { data } = await admin
    .from("module_subscriptions")
    .select("status, period_end")
    .eq("org_id", orgId)
    .eq("module", module)
    .not("period_end", "is", null);
  return periodEnd(now, months, latestPeriodEnd((data ?? []) as SubscriptionRow[]));
}
