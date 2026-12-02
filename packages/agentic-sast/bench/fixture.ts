/**
 * Write the vulnshop fixture out as real source files and resolve its labels
 * to line numbers. The checked-in copies end in .txt (see labels.json).
 */
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { GroundTruth } from './score';

const here = dirname(fileURLToPath(import.meta.url));
export const FIXTURE_DIR = join(here, '..', 'fixtures', 'vulnshop');

interface Labels {
  vulnerable: { file: string; match: string; cwe: string[] }[];
  safe: { file: string; match: string }[];
}

export function materializeFixture(dest: string): { root: string; truth: GroundTruth[] } {
  mkdirSync(dest, { recursive: true });
  const lines = new Map<string, string[]>();
  for (const name of readdirSync(FIXTURE_DIR)) {
    if (!name.endsWith('.txt')) continue;
    const text = readFileSync(join(FIXTURE_DIR, name), 'utf-8');
    const out = name.slice(0, -4);
    writeFileSync(join(dest, out), text);
    lines.set(out, text.split('\n'));
  }
  const labels = JSON.parse(readFileSync(join(FIXTURE_DIR, 'labels.json'), 'utf-8')) as Labels;
  const lineOf = (file: string, match: string): number => {
    const idx = (lines.get(file) ?? []).findIndex((l) => l.includes(match));
    if (idx < 0) throw new Error(`fixture label not found: ${file}: ${match}`);
    return idx + 1;
  };
  const truth: GroundTruth[] = [
    ...labels.vulnerable.map((v, i) => ({
      id: `vulnshop-${i + 1}`,
      repo: 'vulnshop',
      file: v.file,
      line: lineOf(v.file, v.match),
      cwes: v.cwe,
      vulnerable: true,
    })),
    ...labels.safe.map((s, i) => ({
      id: `vulnshop-safe-${i + 1}`,
      repo: 'vulnshop',
      file: s.file,
      line: lineOf(s.file, s.match),
      cwes: [],
      vulnerable: false,
    })),
  ];
  return { root: dest, truth };
}
