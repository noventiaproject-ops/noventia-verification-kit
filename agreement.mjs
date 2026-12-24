/* global fetch, AbortSignal, TextEncoder, TextDecoder, URL, atob, crypto, setTimeout */
/**
 * Checks a Noventia agreement (version 1, Solana devnet) with no Noventia service in between: docs/agreement-format.md.
 * No dependency. The same file runs in Node 20 or later and in a browser: noventia.xyz/verify holds a copy, byte for byte.
 *
 * What is taken from the record: the text, the terms, the salt, the signatures, the statements and, as a hint of where
 * to look, the signature of the payment transaction. The fields that repeat the signed text (the amount, the addresses,
 * the dates) are compared with it, and a file where they differ does not pass. A file that says there was a payment has to
 * name its transaction. Whether it was paid is read from the chain, whatever state the file gives.
 * What is read from a Solana devnet server: the payment itself.
 *
 * Every check ends as one of three: "passed", "failed", or "unread" when it could not be made. Unread is not passed.
 */

export const PASSED = 'passed';
export const FAILED = 'failed';
export const UNREAD = 'unread';

export const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
export const DEVNET_SERVERS = ['https://api.devnet.solana.com', 'https://devnet.rpcpool.com'];
export const SYSTEM_PROGRAM = '11111111111111111111111111111111';
export const MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
/** The SOL vault program on devnet: github.com/noventiaproject-ops/protected-transfer. */
export const VAULT_PROGRAM = '98nkVrG2a1agCdsSVQxGjJDZsn5kVrjU7paHbUrkpR5D';
/** The token vault program on devnet, from the same repository. It takes classic SPL tokens. */
export const SPL_VAULT_PROGRAM = '8F9a5e1k4VsgUtiT43ZbdrvrRL3Rb8ptumqmqE2aomVo';
/** The classic SPL Token program. Version 1 knows no other. */
export const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_NAMES = { '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU': 'devnet USDC' };
/** A name for a mint that this check knows, or null. The mint's address decides; a name is for reading. */
export const tokenName = (mint) => TOKEN_NAMES[mint] ?? null;
const CLOCK = 'SysvarC1ock11111111111111111111111111111111';

/** Wrong input: a file that is no agreement record. The message is for the person who opened it. `early`: it is one, before its text exists. */
export class NotAnAgreement extends Error {
  early = false;
}

// ─── bytes ───────────────────────────────────────────────────────────────────

const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const sha256 = async (s) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(s))));

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58Decode(text) {
  if (typeof text !== 'string' || text.length > 2000) return null;
  let n = 0n;
  for (const c of text) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  const out = [];
  for (; n > 0n; n >>= 8n) out.push(Number(n & 255n));
  for (const c of text) {
    if (c !== '1') break;
    out.push(0);
  }
  return Uint8Array.from(out.reverse());
}
function base58Of(text, length) {
  const b = base58Decode(text);
  return b && b.length === length ? b : null;
}

// ─── ed25519 (RFC 8032), verification only ───────────────────────────────────
// The platform's own ed25519 does the check where it exists. Before it, three rules that platforms treat differently:
// the key is a canonical point, it is not a point of small order (a signature "by" such a key can be made by anyone),
// and S is below the group order. A browser without ed25519 uses the plain version below, which gives the same answers.

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (a) => ((a % P) + P) % P;
function pow(base, exp) {
  let r = 1n;
  let b = mod(base);
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
  }
  return r;
}
const inv = (a) => pow(a, P - 2n);
const D = mod(-121665n * inv(121666n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);
const little = (b) => b.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n);

/** 32 bytes to a point [X, Y, Z, T], or null when they are not the canonical form of a point of the curve. */
function pointOf(bytes) {
  const n = little(bytes);
  const sign = n >> 255n;
  const y = n & ((1n << 255n) - 1n);
  if (y >= P) return null;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  let x = mod(u * v * v * v * pow(u * pow(v, 7n), (P - 5n) / 8n));
  const vx2 = mod(v * x * x);
  if (vx2 !== u) {
    if (vx2 !== mod(-u)) return null;
    x = mod(x * SQRT_M1);
  }
  if (x === 0n && sign === 1n) return null;
  if ((x & 1n) !== sign) x = P - x;
  return [x, y, 1n, mod(x * y)];
}
function add([X1, Y1, Z1, T1], [X2, Y2, Z2, T2]) {
  const a = mod((Y1 - X1) * (Y2 - X2));
  const b = mod((Y1 + X1) * (Y2 + X2));
  const c = mod(2n * D * T1 * T2);
  const d = mod(2n * Z1 * Z2);
  const [e, f, g, h] = [b - a, d - c, d + c, b + a];
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}
const ZERO = [0n, 1n, 1n, 0n];
function times(k, point) {
  let r = ZERO;
  let q = point;
  for (let e = k; e > 0n; e >>= 1n) {
    if (e & 1n) r = add(r, q);
    q = add(q, q);
  }
  return r;
}
const same = ([X1, Y1, Z1], [X2, Y2, Z2]) => mod(X1 * Z2 - X2 * Z1) === 0n && mod(Y1 * Z2 - Y2 * Z1) === 0n;
const BASE = pointOf(Uint8Array.from([0x58, ...Array(31).fill(0x66)]));

/** The plain version. Exported for the self test, which compares it with the platform's. */
export async function verifyPlain(key, signature, message) {
  const A = pointOf(key);
  const R = pointOf(signature.subarray(0, 32));
  const S = little(signature.subarray(32));
  if (!A || !R || S >= L || same(times(8n, A), ZERO)) return false;
  const all = new Uint8Array(64 + message.length);
  all.set(signature.subarray(0, 32), 0);
  all.set(key, 32);
  all.set(message, 64);
  const k = little(new Uint8Array(await crypto.subtle.digest('SHA-512', all))) % L;
  return same(times(S, BASE), add(R, times(k, A)));
}

let native; // whether the platform's ed25519 verifies the first test vector of RFC 8032
async function nativeVerify(key, signature, message) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'Ed25519' }, k, signature, message);
}
const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
export function hasNative() {
  native ??= nativeVerify(
    fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
    fromHex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    new Uint8Array(0),
  ).catch(() => false);
  return native;
}

/** True when the holder of `address` signed the UTF-8 bytes of `text`. `signature` is base58, 64 bytes. */
export async function signedBy(address, text, signature) {
  const key = base58Of(address, 32);
  const sig = base58Of(signature, 64);
  if (!key || !sig) return false;
  const message = utf8(text);
  if (!(await hasNative())) return verifyPlain(key, sig, message);
  const A = pointOf(key);
  if (!A || same(times(8n, A), ZERO) || little(sig.subarray(32)) >= L) return false;
  return nativeVerify(key, sig, message).catch(() => false);
}

// ─── the record ──────────────────────────────────────────────────────────────

const CLAIMS = ['held', 'paid', 'cancelled', 'reclaimed', 'completed'];
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const string = (v) => (typeof v === 'string' ? v : null);

/** Takes the parts that can be checked out of a downloaded file, or of an answer of the core. Throws NotAnAgreement. */
export function readRecord(json) {
  let value = json;
  if (typeof json === 'string') {
    try {
      value = JSON.parse(json);
    } catch {
      throw new NotAnAgreement('This file is not an agreement file: it is not JSON.');
    }
  }
  if (isObject(value) && 'format' in value && (value.format !== 'noventia-agreement' || value.version !== 1)) {
    throw new NotAnAgreement('This file has another format or version. This check reads "noventia-agreement", version 1.');
  }
  const a = isObject(value) && isObject(value.agreement) ? value.agreement : value;
  if (!isObject(a) || !('text' in a) || !('terms' in a)) throw new NotAnAgreement('This file is not an agreement file: it has no agreement text.');
  if (a.text === null) throw Object.assign(new NotAnAgreement('This agreement has one side so far. Its text exists once both addresses are known, and then both sides can sign it.'), { early: true });
  const party = (p) => {
    const s = isObject(p) && isObject(p.statement) ? p.statement : null;
    return {
      signature: isObject(p) ? string(p.signature) : null,
      statement: s ? { statement: string(s.statement), at: string(s.at), signature: string(s.signature) } : null,
    };
  };
  const payment = isObject(a.payment) ? string(a.payment.signature) : null;
  return { text: string(a.text) ?? '', terms: string(a.terms), salt: string(a.salt), payer: party(a.payer), payee: party(a.payee), paymentHint: payment, beside: beside(a), claims: CLAIMS.includes(a.state) || (isObject(a.payment) && CLAIMS.includes(a.payment.state)) };
}

/** What a file repeats beside the signed text, for a reader. Kept as strings; a field that is not there stays undefined. */
function beside(a) {
  const plain = (v) => (v === undefined || v === null ? undefined : typeof v === 'string' || typeof v === 'number' ? String(v) : '');
  const amount = isObject(a.amount) ? a.amount : {};
  const of = (p) => (isObject(p) ? p : {});
  const said = (p) => plain(of(of(p).statement).text);
  return {
    id: plain(a.id), version: plain(a.version), network: plain(a.network), hash: plain(a.hash), termsHash: plain(a.termsHash), due: plain(a.dueAt), signBy: plain(a.signBy),
    amount: plain(amount.display), units: plain(amount.baseUnits), decimals: plain(amount.decimals), currency: plain(amount.currency), mint: 'mint' in amount ? (plain(amount.mint) ?? null) : undefined,
    payer: plain(of(a.payer).address), payee: plain(of(a.payee).address), payerSaid: said(a.payer), payeeSaid: said(a.payee),
  };
}

/** The names of the fields beside the text that do not say what the text says. */
function differing(record, facts, hash) {
  const b = record.beside;
  if (!b) return [];
  const said = (side) => (record[side].statement ? statementText(hash, record[side].statement, facts[side]) : undefined);
  const rows = [
    ['agreement number', b.id, facts.id], ['version', b.version, '1'], ['network', b.network, 'solana-devnet'], ['amount', b.amount, facts.amount], ['base units', b.units, facts.units.toString()],
    ['token', b.mint, facts.mint], ['payer', b.payer, facts.payer], ['payee', b.payee, facts.payee], ['due date', b.due, facts.due], ['last time to sign', b.signBy, facts.signBy],
    ['hash of the terms', b.termsHash, facts.termsHash], ['hash', b.hash, hash], ['text of the payer\'s statement', b.payerSaid, said('payer')], ['text of the payee\'s statement', b.payeeSaid, said('payee')],
  ];
  const out = rows.filter(([, shown, signed]) => shown !== undefined && shown !== signed).map(([name]) => name);
  if (b.currency !== undefined && b.currency !== (facts.mint === null ? 'SOL' : 'token')) out.push('currency');
  if (b.decimals !== undefined && !(/^(1?\d)$/.test(b.decimals) && decimal(facts.units, Number(b.decimals)) === facts.amount)) out.push('decimals');
  return out;
}

/** 250000000 with 9 decimals is "0.25". */
export function decimal(units, decimals) {
  const s = units.toString().padStart(decimals + 1, '0');
  const fraction = s.slice(s.length - decimals).replace(/0+$/, '');
  const whole = s.slice(0, s.length - decimals);
  return decimals === 0 ? s : fraction ? `${whole}.${fraction}` : whole;
}

const LAST_LINE = 'The hash of this text is written to the blockchain with the payment and stays there permanently. The terms themselves are not written.';
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const isTime = (t) => TIME.test(t) && !Number.isNaN(Date.parse(t)) && new Date(t).toISOString() === t.replace('Z', '.000Z');

/** The thirteen lines as values, or null when the text is not exactly in the form of version 1. */
export function parseText(text) {
  const lines = text.split('\n');
  if (lines.length !== 13 || lines[0] !== 'Noventia agreement v1' || lines[12] !== LAST_LINE) return null;
  const names = ['Network', 'Agreement', 'Payer', 'Payee', 'Amount', 'Currency', 'Base units', 'Due', 'Sign by', 'Terms hash', 'Salt'];
  const v = {};
  for (const [i, name] of names.entries()) {
    if (!lines[i + 1].startsWith(`${name}: `)) return null;
    v[name] = lines[i + 1].slice(name.length + 2);
  }
  if (v.Network !== 'solana-devnet') return null;
  if (!/^[0-9a-f]{32}$/.test(v.Agreement) || !/^[0-9a-f]{64}$/.test(v['Terms hash']) || !/^[0-9a-f]{32}$/.test(v.Salt)) return null;
  if (!base58Of(v.Payer, 32) || !base58Of(v.Payee, 32) || v.Payer === v.Payee) return null;
  if (!/^[1-9]\d{0,19}$/.test(v['Base units']) || !isTime(v.Due) || !isTime(v['Sign by'])) return null;
  const units = BigInt(v['Base units']);
  let mint = null;
  if (v.Currency === 'SOL') {
    if (v.Amount !== decimal(units, 9)) return null;
  } else {
    mint = v.Currency.startsWith('token ') ? v.Currency.slice(6) : '';
    if (!base58Of(mint, 32) || !Array.from({ length: 20 }, (_x, d) => decimal(units, d)).includes(v.Amount)) return null;
  }
  return { id: v.Agreement, payer: v.Payer, payee: v.Payee, amount: v.Amount, units, mint, due: v.Due, signBy: v['Sign by'], termsHash: v['Terms hash'], salt: v.Salt };
}

const statementText = (hash, s, by) => ['Noventia agreement v1 statement', `Agreement hash: ${hash}`, `Statement: ${s.statement}`, `By: ${by}`, `At: ${s.at}`].join('\n');

/**
 * Characters that change how a text reads on a screen without being seen: control characters other than a line break,
 * direction marks, separators, zero-width marks, a byte order mark, half a surrogate pair. Version 1 refuses most of them
 * when an agreement is made; a file can hold anything, so whoever shows the terms writes these out.
 */
export const HIDDEN = /(?!\n)[\p{Cc}\p{Cs}\u00ad\u061c\u200b\u200e\u200f\u202a-\u202e\u2028\u2029\u2060-\u2069\ufeff]/gu;

const check = (code, title, status, detail) => ({ code, title, status, detail });

/** The checks that need no network: the text, the terms, both signatures and the statements. */
export async function checkSigned(record) {
  const checks = [];
  const facts = parseText(record.text);
  const hash = await sha256(record.text);
  checks.push(facts
    ? check('text', 'Agreement text', PASSED, 'It has the exact form of version 1 and names both addresses, the amount and Solana devnet.')
    : check('text', 'Agreement text', FAILED, 'It does not have the exact form of version 1 for Solana devnet.'));
  if (!facts) {
    for (const [code, title] of [['terms', 'Terms'], ['payer_signature', 'Payer\'s signature'], ['payee_signature', 'Payee\'s signature']]) checks.push(check(code, title, UNREAD, 'It cannot be checked: the text above has another form.'));
    return { facts, hash, checks };
  }
  // Half a surrogate pair has no bytes of its own: two different texts would have one hash.
  const termsFit = record.terms !== null && !/\p{Cs}/u.test(record.terms) && record.salt === facts.salt && (await sha256(`${facts.salt}\n${record.terms}`)) === facts.termsHash;
  checks.push(termsFit
    ? check('terms', 'Terms', PASSED, 'The terms shown here are the ones the signed text stands for: their hash is the same.')
    : check('terms', 'Terms', FAILED, 'The terms in this record are not the ones the signed text stands for: their hash differs.'));
  // A person reads the file, and a program may show these fields. The names alone are given: the values are someone else's text.
  const other = differing(record, facts, hash);
  if (other.length) checks.push(check('beside', 'Fields beside the text', FAILED, `This file shows something else than the signed text in: ${other.join(', ')}. What both sides signed is the text.`));
  if (record.claims && !base58Of(record.paymentHint, 64)) checks.push(check('claim', 'Payment named by the file', FAILED, 'This file says there was a payment and names no transaction for it. The check below says what devnet holds for this text.'));
  for (const side of ['payer', 'payee']) {
    const title = side === 'payer' ? 'Payer\'s signature' : 'Payee\'s signature';
    const { signature } = record[side];
    if (signature === null) checks.push(check(`${side}_signature`, title, FAILED, `Not signed yet: this record holds no signature of the ${side}. The text sets ${when(facts.signBy)} as the last time to sign.`));
    else if (await signedBy(facts[side], record.text, signature)) checks.push(check(`${side}_signature`, title, PASSED, `The holder of ${facts[side]} signed exactly this text.`));
    else checks.push(check(`${side}_signature`, title, FAILED, `It is not a signature of ${facts[side]} over this text.`));
  }
  for (const side of ['payer', 'payee']) {
    const s = record[side].statement;
    if (!s) continue;
    const title = side === 'payer' ? 'Payer\'s statement' : 'Payee\'s statement';
    const ok = (s.statement === 'done' || s.statement === 'not done') && s.at !== null && isTime(s.at) && s.signature !== null && (await signedBy(facts[side], statementText(hash, s, facts[side]), s.signature));
    checks.push(ok ? check(`${side}_statement`, title, PASSED, `Signed: "${s.statement}", dated ${when(s.at)}.`) : check(`${side}_statement`, title, FAILED, 'It is not signed by this side for this agreement.'));
  }
  return { facts, hash, checks };
}

// ─── the chain ───────────────────────────────────────────────────────────────

const wait = (ms) => new Promise((r) => { setTimeout(r, ms); });

/** The server gave no usable answer. Checks that needed it end as "unread". */
export class NoAnswer extends Error {}

/**
 * JSON-RPC over a list of servers: the next one when a server fails, is busy or does not answer in time. A server is
 * used after it gave the genesis hash of devnet, so an answer from another network is not taken.
 */
export function devnet(servers = DEVNET_SERVERS, { timeoutMs = 10_000, pauseMs = 1_500, fetch: ask = (...a) => fetch(...a) } = {}) {
  const state = servers.map((url) => ({ url, genesis: null }));
  let answered = null;
  async function one(url, method, params) {
    const res = await ask(url, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(timeoutMs), credentials: 'omit', referrerPolicy: 'no-referrer',
    });
    if (!res.ok) throw new NoAnswer(`${new URL(url).host} answered ${res.status}`);
    const body = await res.json();
    if (!isObject(body) || !('result' in body)) throw new NoAnswer(`${new URL(url).host} gave an error`);
    return body.result;
  }
  async function call(method, params) {
    let last = 'no server in the list';
    for (let round = 0; round < 3; round += 1) {
      if (round > 0) await wait(pauseMs * round);
      for (const s of state) {
        if (s.genesis === false) continue;
        try {
          if (s.genesis === null) {
            s.genesis = (await one(s.url, 'getGenesisHash', [])) === DEVNET_GENESIS_HASH;
            if (!s.genesis) { last = `${new URL(s.url).host} is not a devnet server`; continue; }
          }
          const result = await one(s.url, method, params);
          answered = new URL(s.url).host;
          return result;
        } catch (e) {
          last = e instanceof NoAnswer ? e.message : `${new URL(s.url).host} did not answer`;
        }
      }
    }
    throw new NoAnswer(last);
  }
  return { call, server: () => answered };
}

const FINAL = { commitment: 'finalized' };
const u64 = (b, at) => little(b.subarray(at, at + 8));

/** One finalized transaction with its accounts written out, or null when the server does not have it. */
async function transaction(rpc, signature) {
  const tx = await rpc.call('getTransaction', [signature, { ...FINAL, encoding: 'json', maxSupportedTransactionVersion: 1 }]);
  if (tx === null) return null;
  const m = tx?.transaction?.message;
  if (!isObject(tx.meta) || !m || !Array.isArray(m.accountKeys) || !Array.isArray(m.instructions)) throw new NoAnswer('the server gave a transaction in another form');
  const keys = [...m.accountKeys, ...(tx.meta.loadedAddresses?.writable ?? []), ...(tx.meta.loadedAddresses?.readonly ?? [])];
  const balances = tokenBalances(tx.meta, keys);
  const open = (i) => ({ program: keys[i.programIdIndex], accounts: i.accounts.map((x) => keys[x]), data: base58Decode(i.data) ?? new Uint8Array(0) });
  return {
    signature,
    failed: tx.meta.err !== null,
    /** Did this address sign the transaction? The signers stand first among its accounts. */
    signed: (address) => keys.indexOf(address) >= 0 && keys.indexOf(address) < (m.header?.numRequiredSignatures ?? 0),
    time: typeof tx.blockTime === 'number' ? new Date(tx.blockTime * 1000).toISOString().replace('.000Z', 'Z') : null,
    top: m.instructions.map(open),
    inner: (tx.meta.innerInstructions ?? []).flatMap((x) => x.instructions.map(open)),
    /** What an address gained in this transaction, in lamports. The network fee it paid itself is not counted against it. */
    gained(address) {
      const i = keys.indexOf(address);
      if (i < 0) return 0n;
      return BigInt(tx.meta.postBalances[i]) - BigInt(tx.meta.preBalances[i]) + (i === 0 ? BigInt(tx.meta.fee) : 0n);
    },
    /** What an owner gained of one mint in this transaction, over all of the owner's token accounts in it. */
    gainedToken(owner, mint) {
      const sum = (rows) => rows.filter((b) => b.owner === owner && b.mint === mint).reduce((n, b) => n + b.units, 0n);
      const { pre, post } = balances();
      return sum(post) - sum(pre);
    },
    /** Whose token account it is: before the transaction, or after it when the transaction made the account. */
    holderBefore: (account) => { const { pre, post } = balances(); return (pre.find((b) => b.account === account) ?? post.find((b) => b.account === account))?.owner ?? null; },
    /** Whose token account it is after the transaction. */
    holderAfter: (account) => balances().post.find((b) => b.account === account)?.owner ?? null,
    /** The decimals of a mint as this transaction shows them. */
    decimalsOf: (mint) => { const { pre, post } = balances(); return [...post, ...pre].find((b) => b.mint === mint)?.decimals ?? null; },
  };
}

/** The token balances the server gives with a transaction. Read when a check needs them; a server that leaves a part out gave no answer. */
function tokenBalances(meta, keys) {
  const read = (rows) => {
    if (!Array.isArray(rows)) throw new NoAnswer('the server left out the token balances');
    return rows.map((b) => {
      const { amount, decimals } = b?.uiTokenAmount ?? {};
      if (typeof b?.owner !== 'string' || typeof b.mint !== 'string' || !/^\d+$/.test(amount ?? '') || !Number.isInteger(decimals)) throw new NoAnswer('the server left out whose token accounts these are');
      return { account: keys[b.accountIndex], owner: b.owner, mint: b.mint, units: BigInt(amount), decimals };
    });
  };
  return () => ({ pre: read(meta.preTokenBalances), post: read(meta.postTokenBalances) });
}

/**
 * The payments a transaction makes at its top level: SOL transfers, classic token transfers, and creates of a vault.
 * `mint` is null for SOL. The sender and the recipient of a token transfer are the owners of the two token accounts.
 * `signer` is the key that moved the amount: the sender, or another key the sender gave a permission to.
 */
function paymentsIn(tx) {
  const out = [];
  for (const i of tx.top) {
    const [a0, a1, a2, a3, a4] = i.accounts;
    if (i.program === TOKEN_PROGRAM && i.data.length === 10 && i.data[0] === 12 && i.accounts.length >= 4) {
      out.push({ kind: 'direct', mint: a1, signer: a3, sender: tx.holderBefore(a0), recipient: tx.holderAfter(a2), units: u64(i.data, 1) });
    }
    if (i.program === SPL_VAULT_PROGRAM && i.data.length >= 32 && i.accounts.length >= 10 && i.data[0] === 0) {
      out.push({ kind: 'vault', program: i.program, mint: a3, signer: a0, sender: a0, vault: a1, recipient: a2, units: u64(i.data, 8) });
    }
    if (i.program === SPL_VAULT_PROGRAM && i.data.length >= 32 && i.accounts.length >= 11 && i.data[0] === 4) {
      out.push({ kind: 'vault', program: i.program, mint: a4, signer: a0, sender: a1, vault: a2, recipient: a3, units: u64(i.data, 8) });
    }
    if (i.program === SYSTEM_PROGRAM && i.data.length === 12 && i.data[0] === 2 && i.data[1] + i.data[2] + i.data[3] === 0 && i.accounts.length >= 2) out.push({ kind: 'direct', mint: null, signer: a0, sender: a0, recipient: a1, units: u64(i.data, 4) });
    if (i.program === VAULT_PROGRAM && i.data.length >= 32 && i.data[0] === 0 && i.accounts.length >= 4) out.push({ kind: 'vault', program: i.program, mint: null, signer: a0, sender: a0, vault: a1, recipient: a2, units: u64(i.data, 8) });
  }
  return out;
}

const CLOSE = { 1: { by: 'cancel', at: 1 }, 2: { by: 'release', at: 0 }, 3: { by: 'reclaim', at: 1 } };
/** How many of a vault's later transactions one check opens, and how many lists of 1000 it goes back through. */
const MOST_READ = 40;
const MOST_LISTS = 10;
/** An open vault's account in each program: its size, its first eight bytes and where the end of the timer stands. */
const OPEN = { [VAULT_PROGRAM]: { size: 96, magic: 'NOVPTV01', releaseAt: 80 }, [SPL_VAULT_PROGRAM]: { size: 168, magic: 'NOPTKT01', releaseAt: 144 } };

const closeOf = (instructions, { vault, program }) => {
  for (const i of instructions) {
    const c = i.program === program ? CLOSE[i.data[0]] : undefined;
    if (c && i.accounts[c.at] === vault) return c.by;
  }
  return null;
};

/**
 * How the vault made by transaction `made` ended. An address can hold an earlier and a later vault of the same sender,
 * so the account alone says nothing: the end is the earliest close after this create, in the same transaction or later.
 */
async function endOfVault(rpc, payment, made, most) {
  const { vault, program } = payment;
  const create = made.top.findIndex((i) => i.program === program && i.data[0] === 0 && i.accounts[1] === vault);
  const atOnce = closeOf(made.top.slice(create + 1), payment);
  if (atOnce) return { state: atOnce, tx: made };
  // Anyone can name the vault's address in a transaction of their own, so the list can be longer than one answer.
  const rows = [];
  let from = -1;
  for (let i = 0; i < MOST_LISTS && from < 0; i += 1) {
    const page = await rpc.call('getSignaturesForAddress', [vault, { ...FINAL, limit: 1000, ...(rows.length ? { before: rows.at(-1).signature } : {}) }]);
    if (!Array.isArray(page)) throw new NoAnswer('the server gave no list of transactions');
    rows.push(...page);
    from = rows.findIndex((s) => s.signature === made.signature); // newest to oldest: what is before it came later
    if (page.length < 1000) break;
  }
  if (from < 0) return { state: null, why: 'The server\'s list of the vault\'s transactions does not reach back to this payment.' };
  const good = rows.slice(0, from).filter((s) => s.err === null).reverse();
  for (const s of good.slice(0, most)) {
    const tx = await transaction(rpc, s.signature);
    if (!tx) return { state: null, why: 'The server does not have one of the vault\'s transactions.' };
    const by = closeOf([...tx.top, ...tx.inner], payment);
    if (by) return { state: by, tx };
  }
  if (good.length > most) return { state: null, why: `${good.length} later transactions name the vault's address, and this check read ${most} of them. The script verify-agreement.mjs reads more with --most.` };
  const { value } = await rpc.call('getAccountInfo', [vault, { ...FINAL, encoding: 'base64' }]);
  const data = value ? Uint8Array.from(atob(value.data[0]), (c) => c.charCodeAt(0)) : null;
  const form = OPEN[program];
  if (!value || value.owner !== program || data.length !== form.size || new TextDecoder().decode(data.subarray(0, 8)) !== form.magic) return { state: null, why: 'The vault is closed, and the server did not give the transaction that closed it.' };
  const clock = await rpc.call('getAccountInfo', [CLOCK, { ...FINAL, encoding: 'base64' }]);
  const now = clock?.value ? u64(Uint8Array.from(atob(clock.value.data[0]), (c) => c.charCodeAt(0)), 32) : null;
  const releaseAt = u64(data, form.releaseAt);
  return { state: 'held', releaseAt: new Date(Number(releaseAt) * 1000).toISOString().replace('.000Z', 'Z'), open: now === null ? null : now < releaseAt };
}

/** "23 December 2026, 10:10 UTC". */
export function when(time) {
  const d = new Date(time);
  const month = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'][d.getUTCMonth()];
  return `${d.getUTCDate()} ${month} ${d.getUTCFullYear()}, ${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')} UTC`;
}

const TITLES = { memo: 'Hash on the blockchain', mint: 'Token', sender: 'Sender', recipient: 'Recipient', amount: 'Amount', paid: 'Paid to the recipient' };
/** The checks of a payment, all with one answer. An agreement in SOL has no token to check. */
const allOf = (facts, status, detail) => Object.entries(TITLES).filter(([code]) => code !== 'mint' || facts?.mint).map(([code, title]) => check(code, title, status, detail));

/** One transaction against one agreement. `rank`: how much it says; the caller keeps the transaction that says the most. */
async function onePayment(rpc, facts, hash, signature, most) {
  const tx = await transaction(rpc, signature);
  if (!tx) return { rank: 0, state: null, tx: signature, closing: null, checks: allOf(facts, UNREAD, 'The devnet server does not have the payment transaction named in this record.') };
  if (tx.failed) return { rank: 1, state: null, tx: signature, closing: null, checks: allOf(facts, FAILED, 'The transaction named in this record failed on devnet, so it moved nothing.') };
  const memos = tx.top.filter((i) => i.program === MEMO_PROGRAM);
  // Exactly the 64 characters, byte for byte, and no accounts: the form of version 1.
  const memo = memos.length === 1 && memos[0].accounts.length === 0 && memos[0].data.length === 64 && new TextDecoder().decode(memos[0].data) === hash;
  const all = paymentsIn(tx);
  const fits = (p) => p.mint === facts.mint && p.sender === facts.payer && p.signer === facts.payer && p.recipient === facts.payee && p.units === facts.units;
  const p = all.find(fits) ?? all.find((x) => x.mint === facts.mint) ?? all[0];
  const checks = [memo ? check('memo', TITLES.memo, PASSED, `The payment transaction carries the hash of this text: ${hash}.`)
    : check('memo', TITLES.memo, FAILED, memos.length > 1 ? 'The transaction carries more than one Memo.' : memos.length ? 'The Memo of the transaction is not exactly the hash of this text.' : 'The transaction carries no hash of an agreement.')];
  if (!p) {
    checks.push(...allOf(facts, FAILED, `The transaction makes no ${facts.mint ? 'token' : 'SOL'} payment in a form that version 1 knows.`).slice(1));
    return { rank: 1, state: null, tx: signature, closing: null, checks };
  }
  // The decimals come from the chain: with them the amount people read in the text must be the amount that moves.
  const decimals = p.mint === null ? 9 : tx.decimalsOf(p.mint);
  if (decimals === null) throw new NoAnswer('the server left out the decimals of the token');
  const unit = p.mint === null ? 'test SOL' : tokenName(p.mint) ?? 'of the token';
  const money = `${decimal(p.units, decimals)} ${unit}`;
  const add = (code, ok, good, bad) => checks.push(check(code, TITLES[code], ok ? PASSED : FAILED, ok ? good : bad));
  const sameMint = p.mint === facts.mint;
  if (facts.mint) add('mint', sameMint, `${tokenName(p.mint) ? `${tokenName(p.mint)}, ` : ''}${p.mint}, the token in the text.`, `It pays in ${p.mint ?? 'SOL'}, and the text names another token.`);
  const whose = p.mint !== null && p.kind === 'direct';
  if (p.sender === facts.payer && p.signer !== facts.payer) add('sender', false, '', `${p.signer} sent it with a permission of the payer. Version 1 does not cover a payment by another key.`);
  else add('sender', p.sender === facts.payer, whose ? `It left a token account of ${p.sender}, the payer in the text, who signed it.` : `${p.sender} sent it, the payer in the text.`, `${p.sender ?? 'An unknown address'} sent it, and the payer in the text is another address.`);
  add('recipient', p.recipient === facts.payee, whose ? `It goes to a token account of ${p.recipient}, the payee in the text.` : `It goes to ${p.recipient}, the payee in the text.`, `It goes to ${p.recipient ?? 'an unknown address'}, and the payee in the text is another address.`);
  const sameAmount = p.units === facts.units && decimal(p.units, decimals) === facts.amount;
  add('amount', sameMint && sameAmount, `${money}, as in the text.`, `${money}, and the text says ${facts.amount} ${facts.mint === null ? 'test SOL.' : `${tokenName(facts.mint) ?? 'of the token'}, or ${facts.units} base units.`}`);
  const paid = (status, detail) => checks.push(check('paid', TITLES.paid, status, detail));
  if (!memo || !fits(p) || !sameAmount) {
    paid(FAILED, 'This transaction does not pay this agreement.');
    return { rank: 1, state: null, tx: signature, closing: null, checks };
  }
  const reached = (t) => (p.mint === null ? t.gained(facts.payee) : t.gainedToken(facts.payee, p.mint)) >= facts.units;
  const at = (t) => (t.time ? ` on ${when(t.time)}` : '');
  const short = 'The program reports a payment, but the balance of the payee did not grow by the amount in that transaction.';
  if (p.kind === 'direct') {
    paid(reached(tx) ? PASSED : FAILED, reached(tx) ? `Paid. It was sent straight to the payee${at(tx)}.` : short);
    return { rank: reached(tx) ? 4 : 1, state: reached(tx) ? 'paid' : null, tx: signature, closing: null, checks };
  }
  // A release pays the payee named at the create. When the balance did not grow, the payee must have signed that same
  // transaction: then it is the payee who moved the amount on at once.
  const releasedTo = (t) => reached(t) || t.signed(facts.payee);
  const end = await endOfVault(rpc, p, tx, most);
  const r = { tx: signature, vault: p.vault, closing: end.tx?.signature ?? null, checks };
  if (end.state === 'release') {
    paid(releasedTo(end.tx) ? PASSED : FAILED, releasedTo(end.tx) ? `Paid. The vault released it to the payee${at(end.tx)}${reached(end.tx) ? '' : ', who moved it on in the same transaction'}.` : short);
    return { ...r, rank: releasedTo(end.tx) ? 4 : 1, state: releasedTo(end.tx) ? 'paid' : null };
  }
  if (end.state === 'cancel') { paid(FAILED, `Not paid. The payer cancelled the vault payment${at(end.tx)}, and the amount went back.`); return { ...r, rank: 2, state: 'cancelled' }; }
  if (end.state === 'reclaim') { paid(FAILED, `Not paid. Nobody released the vault, and the payer took the amount back${at(end.tx)}.`); return { ...r, rank: 2, state: 'reclaimed' }; }
  if (end.state === 'held') {
    paid(FAILED, end.open === false ? `Not paid yet. A vault holds the amount. The timer ended on ${when(end.releaseAt)}, and any wallet can release it to the payee.`
      : `Not paid yet. A vault holds the amount until ${when(end.releaseAt)}. Until then the payer can cancel.`);
    return { ...r, rank: 3, state: 'held' };
  }
  paid(UNREAD, end.why);
  return { ...r, rank: 3, state: null };
}

/**
 * The payment of an agreement. Starts from the transaction the record names; when that one is not a finished payment,
 * looks for the hash among the payer's latest transactions, so an old file or a missing hint does not hide a payment.
 */
export async function checkPayment(rpc, facts, hash, hint, most = MOST_READ) {
  let best = null;
  let trouble = null;
  const tried = new Set();
  const attempt = async (signature) => {
    if (tried.has(signature) || !base58Of(signature, 64)) return;
    tried.add(signature);
    try {
      const r = await onePayment(rpc, facts, hash, signature, most);
      if (!best || r.rank > best.rank) best = r;
    } catch (e) {
      if (!(e instanceof NoAnswer)) throw e;
      trouble = e.message;
    }
  };
  if (hint) await attempt(hint);
  let searched = null;
  const settled = () => best?.state === 'paid' || best?.state === 'held';
  if (!settled()) {
    try {
      const rows = await rpc.call('getSignaturesForAddress', [facts.payer, { ...FINAL, limit: 1000 }]);
      searched = rows.length;
      for (const s of rows.filter((x) => x.err === null && typeof x.memo === 'string' && x.memo.includes(hash)).slice(0, 10)) {
        await attempt(s.signature);
        if (settled()) break;
      }
    } catch (e) {
      if (!(e instanceof NoAnswer)) throw e;
      trouble = e.message;
    }
  }
  // Something was not answered, and what was read is no proof of a payment: a paid one may be behind the silence.
  if (trouble && !settled()) return { state: null, tx: best?.tx ?? null, closing: null, checks: allOf(facts, UNREAD, `A devnet server did not give the answer: ${trouble}. Try again in a minute.`) };
  if (best) return best;
  return { state: 'not_found', tx: null, closing: null, checks: allOf(facts, UNREAD, searched === 0 ? 'The devnet server knows no transaction of the payer, so there is no payment to read.' : `No payment with this hash was found among the payer's ${searched === 1 ? 'one devnet transaction' : `latest ${searched} devnet transactions`}.`) };
}

/**
 * What the checks say together, in one line. A held or cancelled vault is not paid, whatever else passed. `missing`: the
 * sides with no signature in the record. An agreement on its way is told apart from one that does not check out.
 */
export function summary(checks, state, missing = []) {
  const by = (s) => checks.filter((c) => c.status === s && c.code !== 'paid');
  const paid = checks.find((c) => c.code === 'paid');
  if (missing.length && by(FAILED).length === missing.length) {
    return { status: 'not_signed', line: missing.length === 2 ? 'This agreement is not signed yet: both signatures are missing.' : `This agreement is not signed by both sides yet: the ${missing[0]}'s signature is missing.` };
  }
  if (by(FAILED).length) return { status: FAILED, line: 'This record does not check out. The failed checks are below.' };
  if (by(UNREAD).length || paid?.status === UNREAD) {
    const signed = ['text', 'terms', 'payer_signature', 'payee_signature'].every((c) => checks.find((x) => x.code === c)?.status === PASSED);
    if (signed && state === 'not_found') return { status: 'no_payment', line: 'Both sides signed this text. No payment for it was found on devnet.' };
    return { status: UNREAD, line: signed ? 'Both sides signed this text. The payment could not be read.' : 'Some checks could not be made.' };
  }
  if (paid?.status === PASSED) return { status: PASSED, line: 'Every check passed. Both sides signed this text, and the payment reached the payee on devnet.' };
  const why = { held: 'a vault holds the amount.', cancelled: 'the payer cancelled the vault payment.', reclaimed: 'the payer took the amount back from the vault.' }[state] ?? 'see the check below.';
  return { status: 'not_paid', line: `Both sides signed this text. It is not paid: ${why}` };
}

/**
 * Everything: the signed part, then the payment. `onStep` gets the checks as they come in. `most`: how many of the
 * vault's later transactions are opened while looking for its close.
 */
export async function checkAgreement(record, { rpc = devnet(), onStep = () => {}, most = MOST_READ } = {}) {
  const signed = await checkSigned(record);
  onStep(signed);
  const payment = signed.facts ? await checkPayment(rpc, signed.facts, signed.hash, record.paymentHint, most)
    : { state: null, tx: null, closing: null, checks: allOf(null, UNREAD, 'It cannot be looked up: the text above has another form.') };
  const missing = signed.facts ? ['payer', 'payee'].filter((side) => record[side].signature === null) : [];
  const statements = signed.checks.filter((c) => c.code.endsWith('_statement'));
  const checks = [...signed.checks.filter((c) => !statements.includes(c)), ...payment.checks, ...statements];
  return { facts: signed.facts, hash: signed.hash, checks, payment: { state: payment.state, transaction: payment.tx, closing: payment.closing, vault: payment.vault ?? null, server: rpc.server?.() ?? null }, summary: summary(checks, payment.state, missing) };
}
