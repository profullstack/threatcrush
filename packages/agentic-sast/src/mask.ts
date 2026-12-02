/**
 * Mask credential-shaped literals before code leaves the machine.
 *
 * The agentic scan uploads code chunks to the configured model provider. A
 * real key committed to the repo should be described to the model ("a 40-char
 * high-entropy string"), never handed to it. The mask is length-preserving in
 * meaning only; line numbers never move, because each line is masked on its
 * own.
 */

function shannon(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Key material is a run of token characters with digits in it. Code is not:
 * `subprocess.check_output(` and `os.path.join(` have dots and parentheses and
 * must reach the model intact, or the verifier cannot quote the sink.
 */
export function looksSecret(value: string): boolean {
  if (value.length < 16 || /\s/.test(value)) return false;
  if (!/^[A-Za-z0-9+/=_\-]+$/.test(value)) return false;
  if (!/[0-9]/.test(value)) return false;
  if (/^[a-z][a-z0-9]*([_-][a-z0-9]+)*$/.test(value) && !/[0-9]{4}/.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(value)).length;
  return classes >= 2 && shannon(value) >= 3.5;
}

const masked = (v: string) => `<masked ${v.length}-char high-entropy string>`;

export function maskLine(line: string): string {
  if (line.length > 2000) return line;
  return line
    .replace(/(["'`])([^"'`\\\n]{16,})\1/g, (all, q: string, body: string) => (looksSecret(body) ? `${q}${masked(body)}${q}` : all))
    .replace(/([=:]\s*)([^\s"'`,;)]{16,})/g, (all, s: string, body: string) => (looksSecret(body) ? `${s}${masked(body)}` : all))
    .replace(/[A-Za-z0-9+/_-]{40,}={0,2}/g, (run) => (looksSecret(run) ? masked(run) : run));
}

/** Mask a whole file, line by line, and blank PEM bodies. */
export function maskFile(lines: readonly string[]): string[] {
  const out: string[] = [];
  let inPem = false;
  for (const line of lines) {
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line)) {
      inPem = !/-----END [A-Z ]*PRIVATE KEY-----/.test(line);
      out.push('<masked PEM private key>');
      continue;
    }
    if (inPem) {
      if (/-----END [A-Z ]*PRIVATE KEY-----/.test(line)) inPem = false;
      out.push('<masked PEM private key>');
      continue;
    }
    out.push(maskLine(line));
  }
  return out;
}
