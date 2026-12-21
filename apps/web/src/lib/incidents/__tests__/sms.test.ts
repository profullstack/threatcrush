import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const ENV = { SMSHUB_API_KEY: "smshub_key", SMSHUB_URL: "https://smshub.test" } as unknown as NodeJS.ProcessEnv;
const TO = "+14155550123";

type Reply = { status: number; body: unknown };

/** Load the senders with Telnyx configured (its module reads the env once). */
async function load(replies: { smshub?: Reply | Error; telnyx?: Reply }) {
  vi.resetModules();
  vi.stubEnv("TELNYX_API_KEY", "KEY");
  vi.stubEnv("TELNYX_PHONE_NUMBER", "+18885550100");
  const seen: Array<{ url: string; body: Record<string, unknown> }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      seen.push({ url, body: JSON.parse(String(init.body)) });
      const reply = url.includes("api.telnyx.com") ? (replies.telnyx ?? { status: 200, body: { data: { id: "m1" } } }) : replies.smshub!;
      if (reply instanceof Error) throw reply;
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    }),
  );
  const { sendIncidentSms } = await import("../sms");
  const { sendTelnyxSms } = await import("@/lib/telnyx");
  return { seen, sendIncidentSms, sendTelnyxSms, telnyxCalls: () => seen.filter((s) => s.url.includes("api.telnyx.com")) };
}

beforeEach(() => vi.unstubAllEnvs());
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("sendIncidentSms", () => {
  it("pages through smshub and adds no Telnyx text, whether smshub texted or called", async () => {
    for (const channels of [["sms"], ["sms", "call"], ["call"]]) {
      const t = await load({ smshub: { status: 200, body: { alert: { channels, status: "sent" } } } });
      const out = await t.sendIncidentSms(TO, "ssh login from 203.0.113.9", ENV, "critical");
      expect(out).toEqual({ ok: true, provider: "smshub", detail: `smshub ${channels.join("+")}` });
      expect(t.seen[0].url).toBe("https://smshub.test/api/v1/alerts");
      expect(t.seen[0].body).toMatchObject({ to: TO, severity: "critical" });
      expect(t.telnyxCalls()).toHaveLength(0);
    }
  });

  it("falls back to Telnyx when smshub is down or sent nothing", async () => {
    const down = await load({ smshub: new Error("connect ECONNREFUSED") });
    expect(await down.sendIncidentSms(TO, "disk 91% on dev2", ENV)).toEqual({ ok: true, provider: "telnyx" });
    expect(down.telnyxCalls()[0].body).toMatchObject({ to: TO, text: "disk 91% on dev2", from: "+18885550100" });

    const failed = await load({ smshub: { status: 200, body: { alert: { channels: [], status: "failed", error: "sim text: no SIM is registered" } } } });
    expect(await failed.sendIncidentSms(TO, "disk 91% on dev2", ENV)).toEqual({ ok: true, provider: "telnyx" });

    const refused = await load({ smshub: { status: 403, body: { error: "to must be your alert phone" } } });
    expect(await refused.sendIncidentSms(TO, "disk 91% on dev2", ENV)).toEqual({ ok: true, provider: "telnyx" });
  });

  it("never falls back to Telnyx for a page that mentions crypto", async () => {
    const t = await load({ smshub: new Error("connect ECONNREFUSED") });
    const out = await t.sendIncidentSms(TO, "Crypto miner found: wallet 0xabc on dev2", ENV, "critical");
    expect(out.ok).toBe(false);
    expect(!out.ok && out.error).toMatch(/smshub: connect ECONNREFUSED; telnyx: Not sent: texts that mention crypto/);
    expect(t.telnyxCalls()).toHaveLength(0);
  });
});

describe("sendTelnyxSms", () => {
  it("refuses crypto text before calling Telnyx, and sends the rest", async () => {
    const t = await load({});
    await expect(t.sendTelnyxSms(TO, "Your Bitcoin payout is ready")).rejects.toThrow(/crypto/);
    expect(t.seen).toHaveLength(0);
    await t.sendTelnyxSms(TO, "Your ThreatCrush verification code is 482913. It expires in 10 minutes.");
    expect(t.telnyxCalls()).toHaveLength(1);
  });
});
