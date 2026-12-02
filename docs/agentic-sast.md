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

### RealVuln v2 and OWASP Benchmark Java (>100K LOC)

Running at release time. Results go in a follow-up to this page: RealVuln v2
on the 18 targets not hosted by Kolega (9-target LOC-spread subset first), and
OWASP Benchmark Java (2,740 labelled servlets in a 388K-LOC tree), scored per
file.

Interim, from the first finished RealVuln target (dsvpwa, 608 LOC, 32
labelled vulnerabilities, budget 300K): **13 found, 0 false positives:
precision 100%, recall 40.6%.** The pattern engine gets 15.6% recall at 71.4%
precision on the same target. Many of the misses are classes a source review
rarely proves: CWE-209, CWE-16, CWE-1021 and CWE-326.

Reproduce with `pnpm --filter @threatcrush/agentic-sast bench -- realvuln|owasp-java|fixture`.
The harness lives in `packages/agentic-sast/bench/`.
