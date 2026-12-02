# Agentic SAST: `threatcrush scan --agentic`

An LLM reviews your code the way a security engineer does. It works out where
attacker input enters, reads the riskiest code first, and has a second model
check every claim against the file. Nothing is reported unless it can be cited.

```sh
threatcrush scan --agentic ./my-app
threatcrush scan --agentic . --budget 2m --out findings.json --sarif agentic.sarif
threatcrush scan --agentic . --models c0mpute:qwen2.5-coder:7b,anthropic:claude-haiku-5-5 --consensus majority
threatcrush scan --agentic . --ai-url http://localhost:11434/v1 --models qwen2.5-coder:7b   # nothing leaves the machine
```

> **Your code leaves the machine.** The agentic scan uploads code chunks to
> the model provider(s) it lists before the first call. Credential-shaped
> strings are masked first. Use `--ai-url` with a local OpenAI-compatible
> server (Ollama, llama.cpp, vLLM) to keep code local. Use
> `--no-paid-fallback` to send code only to c0mpute.

## How it works

The pipeline follows the shape of Anthropic's public write-up "Using LLMs to
secure source code". It is a clean-room implementation; see
[clean-room.md](clean-room.md).

| Phase | What happens | Model calls |
|---|---|---|
| 1. Repo map + threat model | Walks the tree and records entry points (routes, handlers, servlets, CLI), input sources (request params/body/headers/cookies/files), sinks (SQL, shell, eval, deserialisation, templates, paths, outbound URLs, redirects, XML, crypto) and local import edges. Runs the pattern SAST from `@threatcrush/scan`. Ranks every file, and every window of a large file, by risk: sinks and pattern hits dominate, input and entry points add, reachability from an entry point multiplies, tests and docs sink. | 0, plus 1 optional call for attack hypotheses |
| 2. Discovery | Packs the ranked windows into chunks of about 3.5K tokens and has the model review them best-first, until its share of the budget is spent. If the whole repo fits with budget to spare, later passes tell the model what was already found and ask for what it missed. | 1 per chunk per pass per lane |
| 3. Verification | A fresh prompt, told to be strict, gets ±40 lines around each candidate and must quote the sink verbatim with its line, the attacker source (or `hardcoded`/`configuration` for intrinsic defects such as a committed key or MD5 passwords), and the source->sink path. The quotes are **checked against the file**: the sink must be within a few lines of where it is claimed, and the source must exist in the file or in a file linked to it by imports. Otherwise the finding is dropped, however confident the model sounded. Pattern-SAST hits the models did not raise are verified here too. | 1 per candidate per lane |
| 4. Triage | CWE normalisation, severity, confidence = mean verifier confidence × ensemble agreement, dedupe by file + CWE family + nearby line across chunks, passes and models. | 0 |
| 5. Variant hunt | For each confirmed finding, extract the dangerous call (`.execute(`, `pickle.loads(`, `render_template_string(`, …), grep the repo for it, and send each new site through verification. | 1 per site per lane |

### Large repositories

Kolega's claim is that scanners and frontier models "collapse to zero" on
codebases far above 50K LOC. Ours degrades instead of collapsing:

- **The budget is a ceiling, not a hope.** `--budget` (default 400K tokens)
  is split 60/30/10 between discovery, verification and variants. Unused
  share rolls forward, and no call is sent that would exceed it.
- **The riskiest code is read first.** Ranking is computed without any model
  call, so it costs the same on 5K and 500K LOC.
- **Unread code is not skipped.** When discovery cannot read everything,
  every dangerous call site in an unread risky file gets a cheap sink sweep:
  an 80-line window through the verifier instead of a full read.
- **Coverage is reported honestly.** Every run prints files and LOC read in
  full, risky files read, files swept, and whether the budget ran out.

### Ensembles

`--models a,b,c` runs one lane per model. Every lane reviews every chunk, and
every lane votes on every candidate. Agreement is counted over distinct
(provider, model) pairs that actually answered, so two lanes that both fell
back to the same model count as one opinion. `--consensus any` (the default)
keeps a finding any model confirmed, at reduced confidence.
`--consensus majority` needs more than half.

Model spec prefixes: `c0mpute:<model>`, `anthropic:<model>` (or a bare
`claude-…`), `openai:<model>` (or `gpt-…`), `local:<model>` (needs `--ai-url`).
A bare name is a c0mpute model.

### Providers (house rule)

With no `--models`, one lane runs on `@profullstack/ai-providers`. c0mpute
goes first. If it fails or takes longer than `--c0mpute-timeout` (default
30 s, stall timer half that, at least 15 s), the call falls back to OpenAI or Anthropic,
alternating per call. Only providers whose key is in the environment
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) are ever used. `C0MPUTE_API_KEY`
lifts the free tier's 10-calls-a-day limit, which a real scan needs.

## Output

- `--out file.json`, or `--format json` for stdout: Semgrep-compatible JSON
  (`results[]` with `check_id` `threatcrush.agentic.cwe-89`, `path`,
  `start`/`end`, `extra.message/severity/metadata`). Source, sink, path,
  agreement and origin are in `extra.metadata.threatcrush`, and coverage and
  budget are in a top-level `threatcrush` block.
- `--sarif file.sarif`, or `--format sarif`: SARIF 2.1.0 for GitHub code
  scanning (`github/codeql-action/upload-sarif`).
- `--fail-on high`: exit 1 on a confirmed finding at or above that severity.
- **Your org's findings.** When you are signed in (or `THREATCRUSH_API_KEY`
  is set in CI), results upload like any scan, with scope `agentic`. They
  appear in the web/PWA findings panel, `threatcrush findings`, and the MCP
  `findings_list` (filter `engine: "agentic"`). An agentic run never
  auto-closes a finding it did not repeat, because it samples and is not
  deterministic. Close those by triage.
- `THREATCRUSH_AGENTIC_TRACE=trace.jsonl` writes every prompt and raw answer
  for debugging. That file contains your code.

## Benchmarks

Every number below is from a real run on dev2 with the house router (c0mpute
`eriktonon/qwen3.8-uncensored:9b` first, Anthropic `claude-haiku-5-5` as
fallback). Nothing was tuned against the benchmark labels. "Pattern" is
`threatcrush scan` (the rule engine) scored the same way.

### ThreatCrush fixture (`fixtures/vulnshop`, 131 LOC, 13 labelled bugs, 5 safe look-alikes)

Scored on file + line ±2 + CWE family. Budget 400K.

| run | found | missed | false positives | precision | recall | tokens | pattern P / R |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 12 | 1 | 1 | 92.3% | 92.3% | 38,983 | 100% / 46.2% |
| 2 | 12 | 1 | 0 | 100% | 92.3% | 39,445 | 100% / 46.2% |

In run 1 all 13 bugs were located. The verifier labelled the template
injection CWE-770, so the strict scorer counts that one as a miss plus a false
positive. Run 2 missed the cross-file SQL injection in `reports.py`. No safe
look-alike was ever reported in either run: not the parameterised query, the
constant `uptime` call, the escaped HTML, or `git rev-parse`.

### RealVuln v2 (9 targets, human-authored, not Kolega-hosted)

Code at v0.26.0, budget 300K tokens per target, 2026-12-02. Targets were picked
to span sizes from the 18 the clean-room rule allows (48 of the 66 are hosted
under Kolega's GitHub orgs and are never cloned). Scoring follows the data
card: same file, line within ±10, CWE in the acceptable list (or the same
family; "strict-CWE R" drops the family rule). **FP counts every finding that
matches no label**, including real bugs the labels miss, so precision is a
floor. LOC is the dataset's figure.

| target | LOC | agentic TP/FN/FP | agentic P | agentic R | strict-CWE R | pattern P | pattern R | LOC read | tokens | s |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dvga | 2,007 | 8/28/3 | 72.7% | 22.2% | 19.4% | 3.2% | 2.8% | 100.0% | 205,309 | 2539 |
| djangoat | 5,231 | 15/37/6 | 71.4% | 28.8% | 28.8% | 26.9% | 13.5% | 100.0% | 245,254 | 3917 |
| dsvpwa | 608 | 13/19/0 | 100.0% | 40.6% | 40.6% | 71.4% | 15.6% | 100.0% | 137,134 | 1324 |
| dsvw | 93 | 10/17/3 | 76.9% | 37.0% | 37.0% | 100.0% | 22.2% | 100.0% | 96,190 | 1255 |
| flask-xss | 399 | 7/23/1 | 87.5% | 23.3% | 23.3% | 100.0% | 6.7% | 100.0% | 94,554 | 2050 |
| threatbyte | 710 | 7/19/1 | 87.5% | 26.9% | 23.1% | 62.5% | 19.2% | 100.0% | 129,421 | 855 |
| vampi | 452 | 4/11/4 | 50.0% | 26.7% | 26.7% | 66.7% | 13.3% | 100.0% | 113,386 | 1157 |
| vulnpy | 2,490 | 19/61/2 | 90.5% | 23.8% | 23.8% | 100.0% | 11.3% | 100.0% | 248,188 | 2283 |
| vulpy | 1,633 | 13/44/2 | 86.7% | 22.8% | 22.8% | 48.4% | 26.3% | 100.0% | 260,311 | 1406 |

| bucket | targets | agentic P | agentic R | agentic F1 | pattern P | pattern R |
|---|---:|---:|---:|---:|---:|---:|
| <1K | 5 | 82.0% | 31.5% | 45.6% | 76.9% | 15.4% |
| 1K-5K | 3 | 85.1% | 23.1% | 36.4% | 35.2% | 14.5% |
| 5K-50K | 1 | 71.4% | 28.8% | 41.1% | 26.9% | 13.5% |
| **all** | 9 | 81.4% | 27.0% | 40.6% | 42.3% | 14.6% |

The agentic pass finds about twice what the pattern engine finds (27.0% vs
14.6% recall) at almost twice its precision (81.4% vs 42.3%). Where it misses, by label (missed of total, location-only):
- CWE-400 resource exhaustion: 17 of 18
- CWE-352 CSRF: 14 of 17
- CWE-79 XSS: 28 of 44 (mostly template-side)
- CWE-200 info exposure: 11 of 17
- CWE-918 SSRF: 10 of 17
- CWE-306 missing auth: 8 of 9

Injection does better:
- CWE-89 SQLi: 11 of 19 found
- CWE-78 command injection: 6 of 12
- CWE-22 path traversal: 10 of 17

The missed classes are mostly absences (no rate limit, no CSRF token, no auth
check), which the verifier's "quote the sink" rule is built to be sceptical
of. That strictness is deliberate: it is why precision holds.

### OWASP Benchmark Java (>100K LOC)

2,740 labelled test servlets (1,415 real vulnerabilities, 1,325 safe
look-alikes) in a 388,181-LOC tree. Labels are per file, so a finding counts
if it names a labelled file with the right CWE. Code at the follow-up to
v0.26.0 (backoff and token fixes), budget **1M tokens**, 21 minutes,
2026-12-02. c0mpute was down for most of the run, so it went mostly to
Anthropic `claude-haiku-5-5`.

| | found | missed | false positives | precision | recall | LOC read in full |
|---|---:|---:|---:|---:|---:|---:|
| agentic | 60 | 1,355 | **0** | **100%** | 4.2% | 4.7% |
| pattern engine | | | | 59.5% | 22.1% | 100% |

This is the scale claim tested honestly. The agentic scan does **not
collapse to zero** at 388K LOC. It reads what the budget pays for,
riskiest-first, and everything it reports holds up: no safe look-alike was
confirmed. Recall scales with budget. At 1M tokens it read 4.7% of the
tree, and a uniform 4.7% share of the 1,415 real files would be about 67, so
60 found is consistent with most of what it read being caught. That is an
estimate, because the harness does not record which labelled files were
inside the read windows. Covering the whole tree at this rate would take on
the order of 20M tokens.

The first attempt at this run is the failure mode in Kolega's pitch:
**0 findings, 183 LOC read**. c0mpute was out of capacity and the Anthropic key
returned 429 (about 2 concurrent connections allowed), so the router parked
both, and ~8,000 queued calls failed instantly. The fixes ship in this
release:
- a shared backoff that waits for the soonest provider;
- an adaptive in-flight cap that halves on a 429;
- output caps with room for models that think before answering.

**For large repos, run the pattern engine for breadth and the agentic scan
for confirmed, cited findings in the riskiest code.** Raise `--budget` as far
as the spend allows.

Reproduce with `pnpm --filter @threatcrush/agentic-sast bench -- realvuln|owasp-java|fixture`.
The harness lives in `packages/agentic-sast/bench/`.
