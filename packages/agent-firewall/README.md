# @threatcrush/agent-firewall

Inspect AI agent tool calls and tool results before they run or reach the model.

- **Secrets**: vendor-shaped keys (cloud, git hosts, payment, AI providers, databases, PEM blocks, bearer headers). Blocked in calls, redacted in results.
- **PII**: card numbers (Luhn-checked), US SSNs, IBANs (mod-97), emails, phone numbers.
- **Prompt injection** in results: "ignore previous instructions", chat-template markup, hidden Unicode, exfiltration requests.
- **Destructive actions** in calls: `rm -rf`, `DROP TABLE`, `DELETE` with no `WHERE`, force-push, disk wipes, infrastructure teardown, repo/database delete tools, mass email.
- **Your policies**: plain English (judged by a model only when everything above passed, with secrets and PII hidden from it, verdicts cached), regexes, and overrides of any built-in rule.

Verdicts merge to the strongest: `block` > `redact` > `flag` > `allow`. Redaction uses typed placeholders: `[REDACTED:aws_key]`.

```js
import { checkPayload, createAiJudge } from '@threatcrush/agent-firewall';

const r = await checkPayload(
  { direction: 'result', tool: 'github.get_issue', payload: issue, context: { session: 'run-42' } },
  {
    policies: [{ id: 'p1', name: 'Acme mail', kind: 'natural', enabled: true, action: 'block',
                 text: 'never send email outside @acme.com', tools: ['gmail.*'], direction: 'call' }],
    judge: createAiJudge(), // c0mpute first, OpenAI/Anthropic fallback
  },
);
// { verdict, reasons, rule_ids, redacted, latency_ms, findings }
```

The judge uses `@profullstack/ai-providers` (c0mpute first with a short timeout, then OpenAI / Anthropic). Set `C0MPUTE_API_KEY`, `OPENAI_API_KEY` and/or `ANTHROPIC_API_KEY`; `FIREWALL_C0MPUTE_TIMEOUT_MS` (default 5000) and `FIREWALL_FALLBACK_TIMEOUT_MS` (default 8000) bound it.

Hosted: `POST https://threatcrush.com/api/v1/firewall/check` with a ThreatCrush key logs every check, applies your org's policies, raises incidents on blocks and fires `firewall.blocked` webhooks. CLI: `threatcrush firewall check`, and `threatcrush firewall proxy -- <mcp server command>` wraps any MCP server.

MIT
