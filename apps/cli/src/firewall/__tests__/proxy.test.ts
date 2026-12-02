import { describe, expect, it } from 'vitest';
import { checkPayload, parseCheckInput } from '@threatcrush/agent-firewall';
import { interceptClientMessage, interceptServerMessage, type Checker, type ProxyState } from '../proxy';

const local: Checker = (input) => checkPayload(parseCheckInput(input));
const state = (failClosed = true): ProxyState => ({ pending: new Map(), session: 's', failClosed });

describe('MCP firewall proxy', () => {
  it('passes non-tool messages through untouched', async () => {
    const msg = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
    expect(await interceptClientMessage(msg, local, state())).toEqual({ forward: msg, reply: null });
  });

  it('answers a blocked call itself and never forwards it', async () => {
    const s = state();
    const out = await interceptClientMessage({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'db.query', arguments: { sql: 'DROP TABLE users' } } }, local, s);
    expect(out.forward).toBeNull();
    expect(out.reply).toMatchObject({ id: 7, result: { isError: true } });
    expect(s.pending.size).toBe(0);
  });

  it('redacts a result of a call it saw, and ignores results it did not', async () => {
    const s = state();
    await interceptClientMessage({ jsonrpc: '2.0', id: 'a', method: 'tools/call', params: { name: 'crm.get', arguments: {} } }, local, s);
    const card = ['4111', '1111', '1111', '1111'].join(' ');
    const res = await interceptServerMessage({ jsonrpc: '2.0', id: 'a', result: { content: [{ type: 'text', text: `card ${card}` }] } }, local, s);
    expect(res.result).toEqual({ content: [{ type: 'text', text: 'card [REDACTED:card_number]' }] });
    const other = { jsonrpc: '2.0', id: 'zz', result: { content: [{ type: 'text', text: card }] } };
    expect(await interceptServerMessage(other, local, s)).toBe(other);
  });

  it('fails closed by default and open on request when the firewall is down', async () => {
    const down: Checker = async () => {
      throw new Error('ECONNREFUSED');
    };
    const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x', arguments: {} } };
    expect((await interceptClientMessage(call, down, state(true))).forward).toBeNull();
    expect((await interceptClientMessage(call, down, state(false))).forward).toEqual(call);
  });
});
