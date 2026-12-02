# Clean-room record: agentic SAST (`threatcrush scan --agentic`)

This records how `packages/agentic-sast` was written, so anyone can check that
it is an independent implementation.

## Why a clean room

A vendor, Kolega Labs, sells an LLM-assisted SAST scanner, `kolega-scan`. Its
source is public, but it is **not open source**: it is under the Business
Source License 1.1. The Additional Use Grant excludes offering it to third
parties as a hosted or embedded competitive paid product, and it converts to
AGPL only on 2030-08-12. ThreatCrush is a paid product, so we may not copy,
port, vendor, translate or paraphrase that code.

## What we knew about kolega-scan

Only these facts from its public README summary:

- you point it at a directory;
- it emits Semgrep-JSON-compatible findings (`{"results":[...]}`);
- it can combine findings from several models;
- it has pluggable scanner/detector seams;
- it adapts Anthropic's public post "Using LLMs to secure source code".

No file in any `kolega-ai/*` or `kolega-ai-dev/*` GitHub repository was opened,
cloned, fetched or read. That covers source, `docs/`, `PUBLIC_API.md`,
`ground-truth/`, tests and demo apps. The author never saw their prompts,
pipeline code, data structures or scoring code.

## Sources consulted

| Source | Used for |
|---|---|
| Anthropic, "Using LLMs to secure source code" (claude.com/blog/using-llms-to-secure-source-code, 2026-05-27) | The five-phase shape: threat model, discovery tuned for recall, separate verifier tuned for precision, triage with dedupe by file/category/nearby lines, variant search |
| Semgrep CLI JSON output format (public docs: `results[]`, `check_id`, `path`, `start`/`end`, `extra.message/severity/metadata`) | `toSemgrepJson` in `src/output.ts` |
| SARIF 2.1.0 (OASIS) and GitHub code scanning docs | Reused our existing `buildSarif` (`@threatcrush/scan/node`) |
| MITRE CWE list and OWASP Top 10 / OWASP Benchmark category list | CWE table in `src/cwe.ts` |
| ThreatCrush's own code: `@threatcrush/scan` (pattern rules, walker, SARIF), `apps/cli/src/scanverify` (masking, evidence rule), `@profullstack/ai-providers` (house router) | Repo map signals, secret masking, the "quote your evidence or be dropped" rule, provider routing |
| RealVuln v2 **labels** from Hugging Face `Kolega-Dev/RealVuln-v2` (Apache-2.0 data card; files `repos.jsonl`, `findings.jsonl`) | Benchmark scoring only (see below) |
| OWASP Benchmark for Java (GPL-2.0), `expectedresults-1.2.csv` | Large-repo benchmark |

## The benchmark data

The RealVuln v2 data set is published separately from the scanner, on Hugging
Face, under Apache-2.0, which allows this use. We downloaded only the label files
(`repos.jsonl` and `findings.jsonl`) and its README to learn the format and the
scoring convention (same file, line within ±10, acceptable CWE list).

- `scan_results.jsonl` (other scanners' raw outputs) was downloaded with the
  rest, and its first two rows were printed once to check the file format.
  Those rows are bare location + CWE results. Nothing in it was used. The
  benchmark repository on GitHub was never opened.
- Targets are cloned from their upstream URLs at the pinned SHA. Any target
  whose URL is under the `kolega-ai` or `kolega-ai-dev` GitHub orgs is
  skipped by the harness (`BLOCKED_OWNERS` in `bench/realvuln.ts`). That rule
  excludes 48 of the 66 targets, including all 40 LLM-generated ones, leaving 18 human-authored apps.
- No prompt or heuristic was tuned against RealVuln labels. Prompts were
  developed against our own fixture (`packages/agentic-sast/fixtures/vulnshop`,
  written for this work) and then frozen before the benchmark runs.
- Nothing is vendored. Data and clones live under `~/scratch/realvuln` (or
  `$REALVULN_DIR`), outside the repository.

## Authorship

Written by riotcoder (Profullstack build agent) in December 2026, from the
sources above.
