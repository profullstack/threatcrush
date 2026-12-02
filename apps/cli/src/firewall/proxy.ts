/**
 * MCP proxy mode for the agent firewall: sits between an MCP client and any
 * MCP server and sends every tools/call (its arguments) and every result
 * through the firewall.
 *
 *   stdio: threatcrush firewall proxy -- npx some-mcp-server --flag
 *   http:  threatcrush firewall proxy --http 8787 --upstream https://mcp.example.com/mcp
 *
 * block  -> the client gets a tool error ("Blocked by ThreatCrush agent firewall: ...")
 *           and, for a call, the server never sees it;
 * redact -> the redacted arguments go to the server / the redacted result to the client;
 * allow / flag -> unchanged.
 */
import { spawn } from 'node:child_process';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createInterface } from 'node:readline';

export interface FirewallVerdict {
  verdict: 'allow' | 'flag' | 'redact' | 'block';
  reasons: string[];
  rule_ids?: string[];
  redacted: unknown | null;
}

export type Checker = (input: { direction: 'call' | 'result'; tool: string; payload: unknown; context?: Record<string, string | undefined> }) => Promise<FirewallVerdict>;

type Rpc = { jsonrpc?: string; id?: string | number | null; method?: string; params?: Record<string, unknown>; result?: unknown; error?: unknown };
type Id = string | number;

export interface ProxyState {
  /** Request id -> tool name, for calls whose result is still to come. */
  pending: Map<Id, string>;
  session: string;
  /** What to do when the checker itself fails. */
  failClosed: boolean;
  onEvent?: (e: { direction: 'call' | 'result'; tool: string; verdict: string; reasons: string[] }) => void;
}

export function blockedResult(reasons: string[]): { content: Array<{ type: 'text'; text: string }>; isError: true } {
  return { content: [{ type: 'text', text: `Blocked by ThreatCrush agent firewall: ${reasons.join('; ') || 'policy'}` }], isError: true };
}

async function safeCheck(check: Checker, state: ProxyState, input: Parameters<Checker>[0]): Promise<FirewallVerdict> {
  try {
    const v = await check(input);
    state.onEvent?.({ direction: input.direction, tool: input.tool, verdict: v.verdict, reasons: v.reasons });
    return v;
  } catch (err) {
    const reason = `firewall unavailable (${(err as Error).message})`;
    state.onEvent?.({ direction: input.direction, tool: input.tool, verdict: state.failClosed ? 'block' : 'allow', reasons: [reason] });
    return state.failClosed ? { verdict: 'block', reasons: [reason], redacted: null } : { verdict: 'allow', reasons: [], redacted: null };
  }
}

/**
 * A message from the client. Returns what to forward to the server (null =
 * nothing) and what to answer the client directly (null = nothing).
 */
export async function interceptClientMessage(msg: Rpc, check: Checker, state: ProxyState): Promise<{ forward: Rpc | null; reply: Rpc | null }> {
  if (msg?.method !== 'tools/call' || msg.id === undefined || msg.id === null) return { forward: msg, reply: null };
  const tool = String(msg.params?.name ?? '');
  const args = msg.params?.arguments ?? {};
  const v = await safeCheck(check, state, { direction: 'call', tool, payload: args, context: { session: state.session, source: 'mcp-proxy' } });
  if (v.verdict === 'block') return { forward: null, reply: { jsonrpc: '2.0', id: msg.id, result: blockedResult(v.reasons) } };
  state.pending.set(msg.id, tool);
  if (v.verdict === 'redact' && v.redacted !== null) {
    return { forward: { ...msg, params: { ...msg.params, arguments: v.redacted } }, reply: null };
  }
  return { forward: msg, reply: null };
}

/** A message from the server: results of calls we saw go through the firewall. */
export async function interceptServerMessage(msg: Rpc, check: Checker, state: ProxyState): Promise<Rpc> {
  if (msg?.id === undefined || msg.id === null || !state.pending.has(msg.id)) return msg;
  const tool = state.pending.get(msg.id)!;
  state.pending.delete(msg.id);
  if (msg.result === undefined) return msg;
  const v = await safeCheck(check, state, { direction: 'result', tool, payload: msg.result, context: { session: state.session, source: 'mcp-proxy' } });
  if (v.verdict === 'block') return { ...msg, result: blockedResult(v.reasons) };
  if (v.verdict === 'redact' && v.redacted !== null) return { ...msg, result: v.redacted };
  return msg;
}

/** Runs tasks one after another, so messages keep their order across async checks. */
function serial() {
  let tail: Promise<unknown> = Promise.resolve();
  return (task: () => Promise<void>) => {
    tail = tail.then(task, task);
  };
}

const parse = (line: string): Rpc | Rpc[] | null => {
  try {
    return JSON.parse(line);
  } catch {
    return null;
  }
};

/** stdio mode: spawn the server, filter both directions of newline-delimited JSON-RPC. */
export function runStdioProxy(command: string, args: string[], check: Checker, state: ProxyState): Promise<number> {
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'] });
  const toServer = serial();
  const toClient = serial();
  const writeClient = (m: Rpc | Rpc[]) => process.stdout.write(`${JSON.stringify(m)}\n`);
  const writeServer = (m: Rpc | Rpc[]) => child.stdin.write(`${JSON.stringify(m)}\n`);

  createInterface({ input: process.stdin }).on('line', (line) => {
    toServer(async () => {
      const parsed = parse(line);
      if (!parsed) return void child.stdin.write(`${line}\n`);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      const forwards: Rpc[] = [];
      for (const m of list) {
        const { forward, reply } = await interceptClientMessage(m, check, state);
        if (reply) writeClient(reply);
        if (forward) forwards.push(forward);
      }
      if (forwards.length) writeServer(Array.isArray(parsed) ? forwards : forwards[0]);
    });
  });
  process.stdin.on('end', () => child.stdin.end());

  createInterface({ input: child.stdout }).on('line', (line) => {
    toClient(async () => {
      const parsed = parse(line);
      if (!parsed) return void process.stdout.write(`${line}\n`);
      if (Array.isArray(parsed)) writeClient(await Promise.all(parsed.map((m) => interceptServerMessage(m, check, state))));
      else writeClient(await interceptServerMessage(parsed, check, state));
    });
  });

  return new Promise((resolve) => {
    child.on('exit', (code) => resolve(code ?? 0));
    child.on('error', (err) => {
      process.stderr.write(`threatcrush firewall proxy: ${err.message}\n`);
      resolve(127);
    });
  });
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

const HOP_HEADERS = new Set(['host', 'content-length', 'connection', 'transfer-encoding', 'accept-encoding']);

/**
 * HTTP mode: a Streamable HTTP MCP endpoint on localhost that forwards to
 * `upstream`. JSON and SSE responses are both rewritten (SSE is buffered per
 * response, which is how stateless MCP servers answer a POST).
 */
export function runHttpProxy(port: number, upstream: string, check: Checker, state: ProxyState) {
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) if (!HOP_HEADERS.has(k) && typeof v === 'string') headers[k] = v;
      if (req.method !== 'POST') {
        // `upstream` is the operator's own --upstream flag, fixed at startup; no request can change it.
        // threatcrush-disable-next-line js-ssrf-outbound-request
        const r = await fetch(upstream, { method: req.method, headers });
        res.writeHead(r.status, Object.fromEntries(r.headers));
        if (r.body) for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) res.write(chunk);
        return void res.end();
      }
      const raw = await readBody(req);
      const parsed = parse(raw);
      const list = parsed ? (Array.isArray(parsed) ? parsed : [parsed]) : [];
      const replies: Rpc[] = [];
      const forwards: Rpc[] = [];
      for (const m of list) {
        const { forward, reply } = await interceptClientMessage(m, check, state);
        if (reply) replies.push(reply);
        if (forward) forwards.push(forward);
      }
      if (parsed && !forwards.length) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return void res.end(JSON.stringify(Array.isArray(parsed) ? replies : replies[0]));
      }
      const body = parsed ? JSON.stringify(Array.isArray(parsed) ? forwards : forwards[0]) : raw;
      // threatcrush-disable-next-line js-ssrf-outbound-request
      const r = await fetch(upstream, { method: 'POST', headers, body });
      const type = r.headers.get('content-type') ?? '';
      const outHeaders: Record<string, string> = {};
      r.headers.forEach((v, k) => {
        if (!HOP_HEADERS.has(k) && k !== 'content-encoding') outHeaders[k] = v;
      });
      const text = await r.text();
      let out = text;
      if (type.includes('application/json')) {
        const answer = parse(text);
        if (answer) {
          const answers = Array.isArray(answer) ? answer : [answer];
          const rewritten = [...(await Promise.all(answers.map((m) => interceptServerMessage(m, check, state)))), ...replies];
          out = JSON.stringify(Array.isArray(answer) || rewritten.length > 1 ? rewritten : rewritten[0]);
        }
      } else if (type.includes('text/event-stream')) {
        const lines = [];
        for (const line of text.split('\n')) {
          const m = /^data:\s?(.*)$/.exec(line);
          const msg = m ? parse(m[1]) : null;
          if (msg && !Array.isArray(msg)) lines.push(`data: ${JSON.stringify(await interceptServerMessage(msg, check, state))}`);
          else lines.push(line);
        }
        for (const reply of replies) lines.push(`event: message\ndata: ${JSON.stringify(reply)}\n`);
        out = lines.join('\n');
      }
      res.writeHead(r.status, outHeaders);
      res.end(out);
    } catch (err) {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32000, message: `firewall proxy: ${(err as Error).message}` } }));
    }
  });
  server.listen(port, '127.0.0.1');
  return server;
}
