/**
 * Reporters: Semgrep-JSON-compatible results and SARIF 2.1.0.
 *
 * The Semgrep shape follows Semgrep's documented CLI JSON output
 * (`results[]` with `check_id`, `path`, `start`/`end` {line,col,offset},
 * `extra` {message, severity, metadata, lines, fingerprint}), so tools that
 * already consume `semgrep --json` can read agentic findings unchanged. Extra
 * ThreatCrush detail rides in `extra.metadata.threatcrush` and in a top-level
 * `threatcrush` block, both of which Semgrep consumers ignore.
 *
 * SARIF goes through the same builder `threatcrush scan --format sarif` uses,
 * which is already accepted by GitHub code scanning.
 */
import { buildSarif } from '@threatcrush/scan/node';
import type { ScanFinding } from '@threatcrush/scan';
import { cweInfo } from './cwe';
import type { AgenticFinding, AgenticReport, Severity } from './types';

const SEMGREP_SEVERITY: Record<Severity, 'ERROR' | 'WARNING' | 'INFO'> = {
  critical: 'ERROR',
  high: 'ERROR',
  medium: 'WARNING',
  low: 'INFO',
  info: 'INFO',
};

function confidenceLabel(c: number): 'HIGH' | 'MEDIUM' | 'LOW' {
  return c >= 0.75 ? 'HIGH' : c >= 0.5 ? 'MEDIUM' : 'LOW';
}

export function checkId(f: AgenticFinding): string {
  return `threatcrush.agentic.${f.cwe.toLowerCase()}`;
}

export function toSemgrepJson(report: AgenticReport, version: string): Record<string, unknown> {
  return {
    version,
    results: report.findings.map((f) => ({
      check_id: checkId(f),
      path: f.file,
      start: { line: f.line, col: 1, offset: 0 },
      end: { line: f.endLine, col: 1, offset: 0 },
      extra: {
        message: `${f.title}: ${f.message}`,
        severity: SEMGREP_SEVERITY[f.severity],
        lines: f.excerpt,
        fingerprint: f.id,
        is_ignored: false,
        metadata: {
          cwe: [`${f.cwe}: ${cweInfo(f.cwe).name}`],
          category: 'security',
          confidence: confidenceLabel(f.confidence),
          impact: f.severity.toUpperCase(),
          source: 'https://threatcrush.com/docs/agentic-sast',
          threatcrush: {
            id: f.id,
            severity: f.severity,
            confidence: f.confidence,
            source: f.source,
            source_line: f.sourceLine,
            sink: f.sink,
            path: f.path,
            origin: f.origin,
            variant_of: f.variantOf,
            agreement: f.agreement,
          },
        },
      },
    })),
    errors: report.errors.map((message) => ({ type: 'ModelError', level: 'warn', message })),
    paths: { scanned: [] },
    threatcrush: {
      engine: 'agentic-sast',
      coverage: report.coverage,
      budget: report.budget,
      lanes: report.lanes,
      answered: report.answered,
      phases: report.phases,
      threat_model: report.threatModel,
      dropped: report.dropped.length,
    },
  };
}

/** Map to the scanner's finding shape so SARIF and cloud upload share one path. */
export function toScanFindings(report: AgenticReport): ScanFinding[] {
  return report.findings.map((f) => ({
    ruleId: checkId(f),
    title: `${f.title}`,
    file: f.file,
    line: f.line,
    severity: f.severity,
    confidence: f.confidence >= 0.75 ? 'evidence' : 'contextual',
    message: `${f.message} Path: ${f.path}`.slice(0, 600),
    cwe: f.cwe,
    excerpt: f.excerpt,
    category: 'code',
    consequence: `${cweInfo(f.cwe).name}. Agentic review, ${Math.round(f.confidence * 100)}% confidence, ${f.agreement.confirmed}/${f.agreement.voted} model(s) agree.`,
  }));
}

export function toSarif(report: AgenticReport, opts: { toolVersion: string; base?: string; root?: string; pathPrefix?: string }): unknown {
  const sarif = buildSarif(toScanFindings(report), opts) as { runs: { tool: { driver: { name: string } } }[] };
  for (const run of sarif.runs ?? []) run.tool.driver.name = 'ThreatCrush Agentic SAST';
  return sarif;
}
