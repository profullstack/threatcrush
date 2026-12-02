/** Walking and rewriting the strings inside any JSON value. */

const MAX_DEPTH = 32;

function childPath(parent: string, key: string | number): string {
  if (typeof key === 'number') return `${parent}[${key}]`;
  return /^[A-Za-z_$][\w$]*$/.test(key) ? `${parent}.${key}` : `${parent}[${JSON.stringify(key)}]`;
}

/** Calls `fn` for every string value (not keys) in `value`, depth-first, with its JSON path. */
export function walkStrings(value: unknown, fn: (path: string, text: string) => void, path = '$', depth = 0): void {
  if (depth > MAX_DEPTH) return;
  if (typeof value === 'string') {
    fn(path, value);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => walkStrings(v, fn, childPath(path, i), depth + 1));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) walkStrings(v, fn, childPath(path, k), depth + 1);
  }
}

/** A copy of `value` with every string replaced by `fn(path, text)`. */
export function mapStrings(value: unknown, fn: (path: string, text: string) => string, path = '$', depth = 0): unknown {
  if (depth > MAX_DEPTH) return value;
  if (typeof value === 'string') return fn(path, value);
  if (Array.isArray(value)) return value.map((v, i) => mapStrings(v, fn, childPath(path, i), depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = mapStrings(v, fn, childPath(path, k), depth + 1);
    return out;
  }
  return value;
}

/** Object keys and values, for rules that read structure (recipient lists). */
export function walkEntries(value: unknown, fn: (key: string, v: unknown) => void, depth = 0): void {
  if (depth > MAX_DEPTH || !value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const v of value) walkEntries(v, fn, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    fn(k, v);
    walkEntries(v, fn, depth + 1);
  }
}

/** Stable JSON: object keys sorted, so equal payloads hash equal. */
export function stableStringify(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify((value as Record<string, unknown>)[k])}`).join(',')}}`;
}

/** Simple glob: `*` matches any run of characters. Case-insensitive. */
export function globMatch(glob: string, text: string): boolean {
  const re = new RegExp(`^${glob.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`, 'i');
  return re.test(text);
}
