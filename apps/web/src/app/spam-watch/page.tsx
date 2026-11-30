import type { Metadata } from "next";
import Link from "next/link";
import { CheckoutPanel } from "@/components/CheckoutPanel";
import { PaymentNotice } from "@/components/PaymentNotice";
import { availableMethods } from "@/lib/checkout";
import { hourlyPrice, moduleSalesEnabled, monthlyEquivalent, PAID_MODULES } from "@/lib/paid-modules";

export const dynamic = "force-dynamic";

const MOD = PAID_MODULES["spam-watch"];
const HOURLY = hourlyPrice(MOD)!;
const MONTHLY = monthlyEquivalent(MOD)!;

export const metadata: Metadata = {
  title: "Spam Watch — catch signup, comment and contact-form spammers | ThreatCrush",
  description: `A ThreatCrush module that catches form spammers from your access logs and StopForumSpam: signup bursts, /24 account farms, link-stuffed comments. Bans only on two different signals. ${HOURLY} (about $${MONTHLY}/month), paid with crypto or PayPal.`,
  alternates: { canonical: "/spam-watch" },
};

const WHAT = [
  "POST bursts on signup, register, comment, contact, guestbook, review and newsletter endpoints",
  "one /24 (IPv6 /48) creating many accounts from several addresses",
  "link-stuffed submissions: URLs, bare www., BBCode [url] and HTML anchors",
  "addresses, emails and usernames StopForumSpam lists, above a confidence you set (emails sent hashed)",
  "one signal alerts for review; two different signals ban through your normal auto-defence",
  "the abuse reporter can then report the spammer's username and email to StopForumSpam, if you turned that on",
];

export default async function SpamWatchPage() {
  const onSale = moduleSalesEnabled(MOD);
  const { methods } = await availableMethods();
  return (
    <main className="min-h-screen bg-tc-darker text-tc-text">
      <section className="border-b border-tc-border bg-gradient-to-b from-tc-dark to-tc-darker">
        <div className="mx-auto max-w-5xl px-4 py-14 sm:py-20">
          <PaymentNotice success="Payment received. Spam Watch turns on for your organization as soon as it confirms; the daemon checks every hour." />
          <p className="font-mono text-sm text-tc-green">// module: spam-watch</p>
          <h1 className="mt-3 text-3xl font-bold sm:text-4xl">Spammers are not attackers. Catch them anyway.</h1>
          <p className="mt-4 max-w-2xl text-tc-text-dim">
            Fake signups, link-stuffed comments and contact-form junk all answer 200, so firewalls and error rules never
            see them. Spam Watch runs inside the ThreatCrush daemon you already have, reads the same access logs, asks
            StopForumSpam about the addresses that post, and bans only when two different signals agree.
          </p>
        </div>
      </section>

      <section className="mx-auto grid max-w-5xl gap-8 px-4 py-12 md:grid-cols-2">
        <div className="rounded-lg border border-tc-border bg-tc-dark p-6">
          <h2 className="text-xl font-semibold">What it catches</h2>
          <ul className="mt-4 list-disc space-y-1 pl-5 text-tc-text-dim">
            {WHAT.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ul>
        </div>
        <div className="rounded-lg border border-tc-green/40 bg-tc-dark p-6">
          <h2 className="text-xl font-semibold">{MOD.name}</h2>
          <p className="mt-2 font-mono text-2xl text-tc-green">{HOURLY}</p>
          <p className="mt-1 text-sm text-tc-text-dim">
            About ${MONTHLY} a month. Billed by the hour at twice what it costs us to serve you, prepaid in blocks:{" "}
            {MOD.plans.map((p) => `$${p.amount_usd} for ${p.hours?.toLocaleString("en-US")} hours`).join(" or ")}. Per
            organization, every site and server included. Paid with any of 15 coins or PayPal through CoinPay.
          </p>
          <div className="mt-6">
            <CheckoutPanel
              product={MOD.slug}
              plans={MOD.plans}
              methods={methods}
              enabled={onSale}
              cta="Turn on Spam Watch"
              returnPath="/spam-watch"
            />
          </div>
        </div>
      </section>

      <section className="border-t border-tc-border bg-tc-dark">
        <div className="mx-auto max-w-5xl px-4 py-12">
          <h2 className="text-xl font-semibold">Set it up</h2>
          <pre className="mt-4 overflow-x-auto rounded-lg border border-tc-border bg-tc-darker p-4 font-mono text-sm text-tc-green">
            {`# /etc/threatcrush/threatcrushd.conf.d/spam-watch.conf
[modules.spam-watch]
sfs_min_confidence = 50
min_signals = 2
# Optional: apps POST each submission here before accepting it
check_listen = "127.0.0.1:8789"

# From your app (any language):
curl -s -X POST http://127.0.0.1:8789/check -H 'content-type: application/json' \\
  -d '{"ip":"203.0.113.9","kind":"signup","username":"x","email":"x@example.com","body":"..."}'
# => {"verdict":"allow|review|block","signals":[...]}

# Subscribe (THREATCRUSH_API_KEY is an admin tc_agent_ key)
auth="Authorization: Bearer $THREATCRUSH_API_KEY"
curl -X POST -H "$auth" -H "content-type: application/json" \\
  -d '{"plan":"monthly","currency":"usdc_pol"}' https://threatcrush.com/api/v1/entitlements/spam-watch/subscribe

# Is this org entitled?
curl -H "$auth" https://threatcrush.com/api/v1/entitlements/spam-watch`}
          </pre>
          <p className="mt-4 text-tc-text-dim">
            New to ThreatCrush? Start with the <Link className="text-tc-green underline" href="/cli">CLI</Link>, or{" "}
            <Link className="text-tc-green underline" href="/auth/signup">create an account</Link>.
          </p>
        </div>
      </section>
    </main>
  );
}
