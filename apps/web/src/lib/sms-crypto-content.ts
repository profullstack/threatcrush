/**
 * Texts about crypto never go out over Telnyx.
 *
 * Telnyx compliance (2026-12-21) flagged an alert text that named a crypto
 * product and threatened to block the account. Carriers treat crypto as
 * restricted content on toll-free and 10DLC whatever the intent, so the check
 * is on the words. It errs toward blocking: a blocked page still goes out
 * through smshub (our own SIM cards, or a call) and by email.
 * Same list as smshub src/lib/providers/crypto-content.ts.
 */

const TERMS: Array<[string, RegExp]> = [
  ["crypto", /\bcrypto(s|currency|currencies|coins?)?\b/],
  ["coinpay", /\bcoin\s?pay\w*/],
  ["coin", /\b[a-z]*coins?\b/],
  ["btc", /\bbtc\b/],
  ["ethereum", /\b(ethereum|eth)\b/],
  ["usdc", /\busd[ct]\b/],
  ["tether", /\btether\b/],
  ["solana", /\bsolana\b/],
  ["doge", /\bdoge\b/],
  ["monero", /\b(monero|xmr)\b/],
  ["xrp", /\bxrp\b/],
  ["matic", /\bmatic\b/],
  ["satoshi", /\bsatoshis?\b/],
  ["blockchain", /\bblock\s?chains?\b/],
  ["on-chain", /\bon[- ]?chain\b/],
  ["web3", /\bweb3\b/],
  ["defi", /\bdefi\b/],
  ["nft", /\bnfts?\b/],
  ["wallet", /\bwallets?\b/],
  ["seed phrase", /\bseed\s+phrases?\b/],
  ["airdrop", /\bairdrops?\b/],
  ["staking", /\bstaking\b/],
  ["hodl", /\bhodl\w*/],
  ["relayer", /\brelayers?\b/],
  ["coinbase", /\bcoinbase\b/],
  ["binance", /\bbinance\b/],
  ["metamask", /\bmetamask\b/],
  ["x402", /\bx402\b/],
  ["b1dz", /\bb1dz\b/],
];

/** The first crypto term the text mentions, or null when it mentions none. */
export function cryptoMention(text: string | null | undefined): string | null {
  if (!text) return null;
  // Zero-width characters and soft hyphens would split a word past the patterns.
  const flat = text.toLowerCase().replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, "");
  for (const [label, pattern] of TERMS) {
    if (pattern.test(flat)) return label;
  }
  return null;
}

export const cryptoBlockedError = (term: string) =>
  `Not sent: texts that mention crypto ("${term}") are not allowed over Telnyx`;
