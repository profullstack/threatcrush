import { SHA256_RE } from './sha256';
import type { HashReputation } from './types';

type FetchLike = typeof fetch;

/** Public endpoint every CrushAV client uses for hash reputation. */
export const DEFAULT_LOOKUP_ENDPOINT = 'https://threatcrush.com/api/av/lookup';

/** Largest batch the lookup API accepts. */
export const LOOKUP_BATCH = 100;

/**
 * Client side: ask the ThreatCrush API about a set of hashes. Only hashes are
 * sent, never file names or contents. Failures resolve to an empty map so a
 * scan still completes offline.
 */
export async function lookupHashes(
  hashes: string[],
  opts: { endpoint?: string; fetch?: FetchLike; timeoutMs?: number; userAgent?: string } = {},
): Promise<Map<string, HashReputation>> {
  const out = new Map<string, HashReputation>();
  const f = opts.fetch ?? globalThis.fetch;
  const unique = [...new Set(hashes.map((h) => h.toLowerCase()).filter((h) => SHA256_RE.test(h)))];
  if (!f || unique.length === 0) return out;
  for (let i = 0; i < unique.length; i += LOOKUP_BATCH) {
    const batch = unique.slice(i, i + LOOKUP_BATCH);
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 20_000) : null;
    try {
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (opts.userAgent) headers['user-agent'] = opts.userAgent;
      const res = await f(opts.endpoint ?? DEFAULT_LOOKUP_ENDPOINT, {
        method: 'POST',
        headers,
        body: JSON.stringify({ hashes: batch }),
        signal: ctrl?.signal,
      });
      if (!res.ok) continue;
      const body = (await res.json()) as { results?: Record<string, HashReputation> };
      for (const [h, rep] of Object.entries(body.results ?? {})) {
        if (SHA256_RE.test(h)) out.set(h, { ...rep, sha256: h });
      }
    } catch {
      /* offline or blocked: scan continues without reputation */
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  return out;
}

/** The EICAR test file: in NSRL like any published file, and still what an operator uses to test a refusal. */
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

/**
 * Server side: CIRCL hashlookup (free, no key). Knows ~2 billion published
 * files (NSRL, distro packages) and flags some as KnownMalicious.
 * Returns null for an unknown hash or an error.
 *
 * `KnownMalicious` is a tag copied from a sample corpus (malshare.com), and
 * corpora hold whatever was inside the archives people uploaded. When the same
 * record says the file ships in known software (it has parent packages, or it
 * comes from an NSRL set), the tag is a dispute, not a verdict: git's own
 * `HEAD` file ("ref: refs/heads/master", 376 packages), a 43-byte spacer GIF
 * (1,455 packages) and a `._.DS_Store` all carry it. Those come back with
 * `knownMalicious: null` and `disputed` saying why, and no trust claim either
 * way. A curated source (MalwareBazaar, VirusTotal) can still call the hash
 * malware in `mergeReputation`.
 */
export async function queryCircl(sha256: string, f: FetchLike = fetch): Promise<HashReputation | null> {
  if (!SHA256_RE.test(sha256)) return null;
  try {
    const res = await f(`https://hashlookup.circl.lu/lookup/sha256/${sha256}`, { headers: { accept: 'application/json' } });
    if (res.status !== 200) return null;
    const j = (await res.json()) as Record<string, unknown>;
    const trust = typeof j['hashlookup:trust'] === 'number' ? (j['hashlookup:trust'] as number) : null;
    const km = typeof j.KnownMalicious === 'string' && j.KnownMalicious ? (j.KnownMalicious as string) : null;
    const fileName = typeof j.FileName === 'string' ? (j.FileName as string) : null;
    const parents = typeof j['hashlookup:parent-total'] === 'number' ? (j['hashlookup:parent-total'] as number) : 0;
    const shipped = parents > 0 || (typeof j.db === 'string' && /^nsrl/i.test(j.db));
    if (km && shipped && sha256.toLowerCase() !== EICAR_SHA256) {
      const where = parents > 0 ? `${parents} known software package${parents === 1 ? '' : 's'}` : 'the NSRL known-software set';
      return { sha256, knownMalicious: null, malwareName: null, trust: null, fileName, disputed: `${km} lists it, but it ships in ${where}` };
    }
    return {
      sha256,
      knownMalicious: km,
      malwareName: null,
      // A KnownMalicious entry still carries a high trust from its NSRL parents; never report it as trusted.
      trust: km ? 0 : trust,
      fileName,
    };
  } catch {
    return null;
  }
}

/**
 * Server side: MalwareBazaar, when the deployment has an abuse.ch Auth-Key
 * (free at auth.abuse.ch). abuse.ch retired its keyless bulk exports, so this
 * is opt-in rather than assumed.
 */
export async function queryMalwareBazaar(sha256: string, authKey: string, f: FetchLike = fetch): Promise<HashReputation | null> {
  if (!SHA256_RE.test(sha256) || !authKey) return null;
  try {
    const res = await f('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { 'Auth-Key': authKey, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ query: 'get_info', hash: sha256 }).toString(),
    });
    if (!res.ok) return null;
    const j = (await res.json()) as { query_status?: string; data?: Array<{ signature?: string | null; file_name?: string | null }> };
    if (j.query_status !== 'ok' || !j.data?.length) return null;
    return {
      sha256,
      knownMalicious: 'MalwareBazaar',
      malwareName: j.data[0].signature ?? null,
      trust: 0,
      fileName: j.data[0].file_name ?? null,
    };
  } catch {
    return null;
  }
}

/**
 * Server side: VirusTotal, when the deployment has a VirusTotal API key (free
 * at virustotal.com). VT aggregates ~70 AV engines; we report a file as
 * malicious when any engine flags it, with VT's suggested threat label.
 * Returns null for an unknown hash, no key, or an error.
 */
export async function queryVirusTotal(sha256: string, apiKey: string, f: FetchLike = fetch): Promise<HashReputation | null> {
  if (!SHA256_RE.test(sha256) || !apiKey) return null;
  try {
    const res = await f(`https://www.virustotal.com/api/v3/files/${sha256}`, { headers: { 'x-apikey': apiKey } });
    if (res.status !== 200) return null; // 404 = unknown to VT
    const j = (await res.json()) as {
      data?: { attributes?: {
        last_analysis_stats?: { malicious?: number; suspicious?: number };
        popular_threat_classification?: { suggested_threat_label?: string };
        meaningful_name?: string;
      } };
    };
    const attr = j.data?.attributes;
    if (!attr) return null;
    const malicious = (attr.last_analysis_stats?.malicious ?? 0) + (attr.last_analysis_stats?.suspicious ?? 0);
    const fileName = attr.meaningful_name ?? null;
    if (malicious > 0) {
      return {
        sha256,
        knownMalicious: `VirusTotal (${attr.last_analysis_stats?.malicious ?? 0} engines)`,
        malwareName: attr.popular_threat_classification?.suggested_threat_label ?? null,
        trust: 0,
        fileName,
      };
    }
    // Known to VT but flagged by nobody: contribute a filename, make no trust claim.
    return { sha256, knownMalicious: null, malwareName: null, trust: null, fileName };
  } catch {
    return null;
  }
}

/** Combine sources: any malicious verdict wins; otherwise the best trust. */
export function mergeReputation(sha256: string, reps: Array<HashReputation | null>): HashReputation | null {
  const found = reps.filter((r): r is HashReputation => !!r);
  if (!found.length) return null;
  const bad = found.find((r) => r.knownMalicious);
  if (bad) return { ...bad, sha256, malwareName: found.find((r) => r.malwareName)?.malwareName ?? bad.malwareName };
  const best = found.reduce((a, b) => ((b.trust ?? 0) > (a.trust ?? 0) ? b : a));
  return { ...best, sha256 };
}
