/**
 * Scoring: a reported finding matches a ground-truth row when the file is
 * the same, the line is within `tolerance`, and the CWE is acceptable (or,
 * with `familyMatch`, in the same family). Each ground-truth row is matched
 * at most once. Rows with vulnerable=false are traps: hitting one is a false
 * positive. A finding that matches nothing is counted as unlabelled; on a
 * fully-labelled corpus that is a false positive too, and `strict` says so.
 */
import { cweFamily, normalizeCwe } from '../src/cwe';

export interface GroundTruth {
  id: string;
  repo: string;
  file: string;
  line: number;
  endLine?: number;
  cwes: string[];
  vulnerable: boolean;
}

export interface Reported {
  file: string;
  line: number;
  cwe: string;
}

export interface Score {
  tp: number;
  fn: number;
  trapHits: number;
  unlabelled: number;
  /** tp / (tp + trapHits + unlabelled): every unmatched finding is wrong. */
  precision: number;
  /** tp / (tp + trapHits): only labelled outcomes count. */
  precisionLabelled: number;
  recall: number;
  f1: number;
}

function cweOk(reported: string, acceptable: string[], familyMatch: boolean): boolean {
  if (acceptable.length === 0) return true;
  const r = normalizeCwe(reported);
  if (acceptable.map(normalizeCwe).includes(r)) return true;
  return familyMatch && acceptable.some((a) => cweFamily(normalizeCwe(a)) === cweFamily(r));
}

export function score(
  reported: readonly Reported[],
  truth: readonly GroundTruth[],
  opts: { tolerance?: number; familyMatch?: boolean } = {},
): Score {
  const tol = opts.tolerance ?? 10;
  const fam = opts.familyMatch ?? true;
  const used = new Set<string>();
  let tp = 0;
  let trapHits = 0;
  let unlabelled = 0;
  for (const r of reported) {
    const near = (t: GroundTruth) =>
      t.file === r.file && r.line >= t.line - tol && r.line <= (t.endLine ?? t.line) + tol;
    const vuln = truth.find((t) => t.vulnerable && !used.has(t.id) && near(t) && cweOk(r.cwe, t.cwes, fam));
    if (vuln) {
      used.add(vuln.id);
      tp += 1;
      continue;
    }
    // A second report of an already-matched vulnerability is a duplicate, not a false positive.
    if (truth.some((t) => t.vulnerable && used.has(t.id) && near(t) && cweOk(r.cwe, t.cwes, fam))) continue;
    const trap = truth.find((t) => !t.vulnerable && near(t) && cweOk(r.cwe, t.cwes, fam));
    if (trap) trapHits += 1;
    else unlabelled += 1;
  }
  const positives = truth.filter((t) => t.vulnerable).length;
  const fn = positives - tp;
  const precision = tp + trapHits + unlabelled ? tp / (tp + trapHits + unlabelled) : 0;
  const precisionLabelled = tp + trapHits ? tp / (tp + trapHits) : 0;
  const recall = positives ? tp / positives : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { tp, fn, trapHits, unlabelled, precision, precisionLabelled, recall, f1 };
}
