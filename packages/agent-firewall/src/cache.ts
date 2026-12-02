import type { JudgeAnswer, VerdictCache } from './types';

/**
 * In-process LRU with a TTL, for judged plain-English policy verdicts.
 * Keyed by (policy hash, normalized input hash): the same policies asked about
 * the same payload get the same answer without another model call.
 */
export class LruVerdictCache implements VerdictCache {
  private readonly map = new Map<string, { value: JudgeAnswer; at: number }>();

  constructor(
    private readonly max = 5000,
    private readonly ttlMs = 60 * 60 * 1000,
    private readonly now: () => number = Date.now,
  ) {}

  get(key: string): JudgeAnswer | undefined {
    const hit = this.map.get(key);
    if (!hit) return undefined;
    if (this.now() - hit.at > this.ttlMs) {
      this.map.delete(key);
      return undefined;
    }
    this.map.delete(key);
    this.map.set(key, hit);
    return hit.value;
  }

  set(key: string, value: JudgeAnswer): void {
    this.map.delete(key);
    this.map.set(key, { value, at: this.now() });
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  get size(): number {
    return this.map.size;
  }
}
