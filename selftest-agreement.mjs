#!/usr/bin/env node
/**
 * Checks agreement.mjs against known answers, with no network: `node selftest-agreement.mjs`.
 *
 * 1. The signed part: the three published test vectors (keys of RFC 8032, section 7.1), and the same records with one
 *    thing changed. Both signature checks, the platform's and the plain one, must agree.
 * 2. The payment: a stand-in devnet with a direct payment, a vault in each of its states, wrong payments, an address
 *    used by two vaults, and servers that do not answer. What is not read must come out as "unread" and not as passed.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
  DEVNET_GENESIS_HASH, HIDDEN, MEMO_PROGRAM, NotAnAgreement, SPL_VAULT_PROGRAM, SYSTEM_PROGRAM, TOKEN_PROGRAM, VAULT_PROGRAM, base58Decode, checkAgreement, checkSigned, decimal, devnet, hasNative, parseText, readRecord, signedBy, verifyPlain,
} from './agreement.mjs';

let failed = 0;
const check = (what, ok) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}`);
  if (!ok) failed += 1;
};

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const b58 = (buf) => {
  let n = BigInt(`0x${Buffer.from(buf).toString('hex') || '0'}`);
  let s = '';
  for (; n > 0n; n /= 58n) s = ALPHABET[Number(n % 58n)] + s;
  for (const b of buf) { if (b !== 0) break; s = `1${s}`; }
  return s;
};
const keyOf = (seed) => {
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]), format: 'der', type: 'pkcs8' });
  return { key, address: b58(createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(12)) };
};
const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const signs = (k, text) => b58(sign(null, Buffer.from(text, 'utf8'), k.key));
// The published test keys of RFC 8032: nobody's wallets.
const A = keyOf('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
const B = keyOf('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb');

const vectors = JSON.parse(readFileSync(new URL('./docs/agreement-vectors.json', import.meta.url), 'utf8'));
const record = (v) => ({ format: 'noventia-agreement', version: 1, agreement: v.agreement });
const status = (r, code) => r.checks.find((c) => c.code === code)?.status;
const clone = (v) => structuredClone(v);

// ─── 1. the signed part ──────────────────────────────────────────────────────

for (const v of vectors) {
  const r = await checkSigned(readRecord(JSON.stringify(record(v))));
  check(`${v.name}: the hash, the terms and both signatures`, r.hash === v.hash && r.checks.every((c) => c.status === 'passed') && r.checks.length === 4 + (v.agreement.payee.statement ? 1 : 0));
}
const [one] = vectors;
const changed = async (edit) => { const v = clone(one); edit(v.agreement); return checkSigned(readRecord(record(v))); };
check('other terms: the terms fail, the signatures stay', await changed((a) => { a.terms += ' '; }).then((r) => status(r, 'terms') === 'failed' && status(r, 'payer_signature') === 'passed'));
check('one digit of the amount changed: the text fails', await changed((a) => { a.text = a.text.replace('Amount: 0.25', 'Amount: 0.35'); }).then((r) => status(r, 'text') === 'failed' && status(r, 'payer_signature') === 'unread'));
check('amount and base units changed together: both signatures fail', await changed((a) => { a.text = a.text.replace('Amount: 0.25', 'Amount: 0.35').replace('250000000', '350000000'); }).then((r) => status(r, 'text') === 'passed' && status(r, 'payer_signature') === 'failed' && status(r, 'payee_signature') === 'failed'));
check('the signatures swapped: both fail', await changed((a) => { [a.payer.signature, a.payee.signature] = [a.payee.signature, a.payer.signature]; }).then((r) => status(r, 'payer_signature') === 'failed' && status(r, 'payee_signature') === 'failed'));
check('a missing signature fails', await changed((a) => { a.payee.signature = null; }).then((r) => status(r, 'payee_signature') === 'failed'));
{
  const nothingPaid = { call: async () => [] };
  const got = async (edit) => { const v = clone(one); edit(v.agreement); return (await checkAgreement(readRecord(record(v)), { rpc: nothingPaid })).summary; };
  const without = (...sides) => (a) => { for (const s of sides) a[s].signature = null; };
  const said = [await got(without('payee')), await got(without('payer', 'payee')), await got((a) => { without('payee')(a); a.terms += '.'; }), await got((a) => { without('payee')(a); a.payer.signature = one.agreement.payee.signature; })];
  check('one signature or both missing: not signed yet', said[0].status === 'not_signed' && /payee's/.test(said[0].line) && said[1].status === 'not_signed' && /both signatures/.test(said[1].line));
  check('a missing signature does not hide changed terms or a wrong signature', said[2].status === 'failed' && said[3].status === 'failed');
  let early = null;
  try { readRecord({ text: null, terms: 'x' }); } catch (e) { early = e.early; }
  check('an agreement with one side is told apart from a wrong file', early === true);
}
{
  // What a file repeats beside the text. A reader sees these fields, so they have to say what was signed.
  const full = clone(one); const text = one.agreement.text; const line = (n) => new RegExp(`^${n}: (.*)$`, 'm').exec(text)[1];
  Object.assign(full.agreement, { id: line('Agreement'), network: 'solana-devnet', hash: one.hash, termsHash: line('Terms hash'), dueAt: line('Due'), signBy: line('Sign by'), state: 'completed', amount: { display: line('Amount'), baseUnits: line('Base units'), currency: 'SOL', mint: null } });
  full.agreement.payer.address = A.address; full.agreement.payee.address = B.address;
  const got = async (edit) => { const v = clone(full); edit(v.agreement); return checkSigned(readRecord(record(v))); };
  full.agreement.payment = { state: 'paid', signature: b58(Buffer.alloc(64, 7)) }; full.agreement.version = 1; full.agreement.amount.decimals = 9;
  const honest = await got(() => {});
  check('the same facts beside the text: nothing to report', honest.checks.every((c) => c.status === 'passed' && c.code !== 'beside'));
  for (const [what, edit, name] of [
    ['another amount', (a) => { a.amount.display = '2'; }, 'amount'], ['other base units', (a) => { a.amount.baseUnits = '2000000000'; }, 'base units'], ['another currency', (a) => { a.amount.currency = 'USDC'; }, 'currency'],
    ['a token where the text has SOL', (a) => { a.amount.mint = TOKEN_PROGRAM; }, 'token'], ['another payee', (a) => { a.payee.address = A.address; }, 'payee'], ['another payer', (a) => { a.payer.address = B.address; }, 'payer'],
    ['another due date', (a) => { a.dueAt = '2099-01-01T00:00:00Z'; }, 'due date'], ['another hash', (a) => { a.hash = '0'.repeat(64); }, 'hash'], ['mainnet', (a) => { a.network = 'solana-mainnet'; }, 'network'],
    ['an amount that is an object', (a) => { a.amount.display = {}; }, 'amount'], ['another version', (a) => { a.version = 2; }, 'version'], ['other decimals', (a) => { a.amount.decimals = 6; }, 'decimals'],
  ]) {
    const r = await got(edit); const c = r.checks.find((x) => x.code === 'beside');
    check(`beside the text, ${what}: it fails and says where`, c?.status === 'failed' && c.detail.includes(`in: ${name}`) && status(r, 'payer_signature') === 'passed');
  }
}
check('a statement turned from "done" to "not done" fails', await changed((a) => { a.payee.statement.statement = 'not done'; }).then((r) => status(r, 'payee_statement') === 'failed'));
for (const [what, from, to] of [['mainnet', 'solana-devnet', 'solana-mainnet'], ['another version', 'agreement v1', 'agreement v2'], ['a Windows line end', 'v1\n', 'v1\r\n'], ['the same address twice', B.address, A.address], ['a date that does not exist', '2026-12-30T12', '2026-02-30T12']]) check(`${what} in the text is refused`, parseText(one.agreement.text.replace(from, to)) === null);
check('a line more or less is refused', parseText(`${one.agreement.text}\n`) === null && parseText(one.agreement.text.split('\n').slice(0, 12).join('\n')) === null);
for (const bad of ['{', '[]', '{"format":"other","version":1,"agreement":{}}', '{"format":"noventia-agreement","version":2,"agreement":{}}', '{"agreement":{"text":null,"terms":"x"}}']) {
  let message = '';
  try { readRecord(bad); } catch (e) { message = e instanceof NotAnAgreement ? e.message : ''; }
  check(`not an agreement file: ${bad.slice(0, 44)}`, message.length > 20);
}
check('amounts: decimals of a mint, no trailing zeros', decimal(250000000n, 9) === '0.25' && decimal(1n, 9) === '0.000000001' && decimal(5000000n, 6) === '5' && decimal(7n, 0) === '7');
check('hidden characters are found', ['\u202e', '\r', '\t', '\u0000', '\u0085', '\u061c', '\u200b', '\u2028', '\ufeff', '\ud800'].every((c) => `a${c}b`.match(HIDDEN)?.length === 1) && 'слово 👩‍💻\nдалі'.match(HIDDEN) === null);

let agree = await hasNative();
for (let i = 0; i < 40; i += 1) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  const text = `message ${i}`;
  const s = Buffer.from(sign(null, Buffer.from(text), privateKey));
  if (i % 2) s[i % 64] ^= 1;
  const plain = await verifyPlain(new Uint8Array(key), new Uint8Array(s), new TextEncoder().encode(text));
  agree &&= plain === (i % 2 === 0) && plain === (await signedBy(b58(key), text, b58(s)));
}
check('40 signatures, half of them damaged: the plain check and the platform agree', agree);
// The neutral point as a key: S = 1 and R = the base point fit every message. No such "signature" may pass.
const neutral = Buffer.from([1, ...Array(31).fill(0)]);
const forged = Buffer.concat([Buffer.from([0x58, ...Array(31).fill(0x66)]), Buffer.from([1, ...Array(31).fill(0)])]);
check('a key of small order signs nothing', !(await signedBy(b58(neutral), 'anything', b58(forged))) && !(await verifyPlain(new Uint8Array(neutral), new Uint8Array(forged), new TextEncoder().encode('anything'))));

// ─── 2. the payment, on a stand-in devnet ────────────────────────────────────

const SOL = one.agreement;
const VAULT = b58(Buffer.alloc(32, 7));
const OTHER = b58(Buffer.alloc(32, 9));
const sigOf = (n) => { const b = Buffer.alloc(64, n < 256 ? n : 1); if (n > 255) b.writeUInt32BE(n); return b58(b); };
const le = (n, size) => { const b = Buffer.alloc(size); b.writeBigUInt64LE(BigInt(n)); return b; };
const memo = (text) => ({ program: MEMO_PROGRAM, accounts: [], data: Buffer.from(text, 'utf8') });
const transfer = (from, to, units) => ({ program: SYSTEM_PROGRAM, accounts: [from, to], data: Buffer.concat([Buffer.from([2, 0, 0, 0]), le(units, 8)]) });
const create = (from, to, units, vault = VAULT) => ({ program: VAULT_PROGRAM, accounts: [from, vault, to, SYSTEM_PROGRAM, OTHER], data: Buffer.concat([Buffer.alloc(8), le(units, 8), le(60, 8), le(1000, 8)]) });
const close = (op, vault = VAULT) => ({ program: VAULT_PROGRAM, accounts: op === 2 ? [vault, B.address, A.address] : [A.address, vault], data: Buffer.from([op]) });
const UNITS = 250000000;

/** Transactions oldest to newest: { n, ixs, gain: { address: lamports }, tokens: [{ account, owner, mint, pre, post, decimals }], err, payer }. */
function chain(txs, { accounts = {}, missing = [], down = false, genesis = DEVNET_GENESIS_HASH } = {}) {
  const rows = txs.map((t, i) => {
    const keys = [...new Set([...(t.signers ?? [t.payer ?? A.address]), ...t.ixs.flatMap((x) => [...x.accounts, x.program])])];
    const tokens = (when) => (t.tokens === null ? undefined : (t.tokens ?? []).filter((b) => b[when] !== null).map((b) => ({ accountIndex: keys.indexOf(b.account), owner: b.owner, mint: b.mint, uiTokenAmount: { amount: String(b[when]), decimals: b.decimals } })));
    const pre = keys.map(() => 10_000_000_000);
    const post = keys.map((k, j) => pre[j] + (t.gain?.[k] ?? 0) - (j === 0 ? 5000 : 0));
    return {
      signature: sigOf(t.n), v: t.v ?? 0, keys, err: t.err ?? null, memo: t.ixs.filter((x) => x.program === MEMO_PROGRAM).map((x) => `[${x.data.length}] ${x.data}`).join('; ') || null,
      tx: { blockTime: 1_798_000_000 + i * 60, slot: 100 + i, meta: { err: t.err ?? null, fee: 5000, preBalances: pre, postBalances: post, preTokenBalances: tokens('pre'), postTokenBalances: tokens('post'), innerInstructions: [], loadedAddresses: { writable: [], readonly: [] } }, transaction: { message: { header: { numRequiredSignatures: t.signers ? t.signers.length : 1 }, accountKeys: keys, instructions: t.ixs.map((x) => ({ programIdIndex: keys.indexOf(x.program), accounts: x.accounts.map((a) => keys.indexOf(a)), data: b58(x.data) })) } } },
    };
  }).reverse();
  const answer = (method, params) => {
    if (method === 'getGenesisHash') return genesis;
    if (method === 'getTransaction') return missing.includes(params[0]) ? null : rows.find((r) => r.signature === params[0])?.tx ?? null;
    if (method === 'getSignaturesForAddress') {
      const all = rows.filter((r) => r.keys.includes(params[0]));
      const after = params[1].before ? all.findIndex((r) => r.signature === params[1].before) + 1 : 0;
      return all.slice(after, after + params[1].limit).map((r) => ({ signature: r.signature, err: r.err, memo: r.memo }));
    }
    if (method === 'getAccountInfo') return { value: accounts[params[0]] ?? null };
    throw new Error(method);
  };
  const calls = [];
  const ask = async (url, init) => {
    const { method, params } = JSON.parse(init.body);
    calls.push([url, method]);
    if (down === true || (Array.isArray(down) && down.includes(method))) throw new TypeError('fetch failed');
    // A real server refuses a transaction of a newer version than the request allows.
    if (method === 'getTransaction' && rows.find((r) => r.signature === params[0])?.v > params[1].maxSupportedTransactionVersion) return Response.json({ jsonrpc: '2.0', id: 1, error: { code: -32015, message: 'Transaction version (1) is not supported by the requesting client' } });
    return Response.json({ jsonrpc: '2.0', id: 1, result: answer(method, params) });
  };
  const rpc = devnet(['https://one.example', 'https://two.example'], { fetch: ask, pauseMs: 0 });
  rpc.calls = calls;
  return rpc;
}
const vaultAccount = (releaseAt) => {
  const d = Buffer.alloc(96);
  d.write('NOVPTV01');
  d.writeBigUInt64LE(BigInt(UNITS), 72);
  d.writeBigUInt64LE(BigInt(releaseAt), 80);
  return { owner: VAULT_PROGRAM, data: [d.toString('base64'), 'base64'] };
};
const clockAt = (t) => { const d = Buffer.alloc(40); d.writeBigInt64LE(BigInt(t), 32); return { owner: 'Sysvar1111111111111111111111111111111111111', data: [d.toString('base64'), 'base64'] }; };
const CLOCK = 'SysvarC1ock11111111111111111111111111111111';
const run = (rpc, hint = 1, v = one, most = undefined) => {
  const r = record(clone(v));
  r.agreement.payment = hint === null ? null : { signature: sigOf(hint), state: 'paid' };
  return checkAgreement(readRecord(r), { rpc, most });
};
const expect = async (what, rpc, want, hint) => {
  const r = await run(rpc, hint);
  const got = { summary: r.summary.status, state: r.payment.state, ...Object.fromEntries(['memo', 'sender', 'recipient', 'amount', 'paid'].map((c) => [c, status(r, c)])) };
  const wrong = Object.entries(want).filter(([k, x]) => got[k] !== x);
  check(wrong.length ? `${what}: ${JSON.stringify(got)}` : what, wrong.length === 0);
  return r;
};
const H = one.hash;
const ALL = { memo: 'passed', sender: 'passed', recipient: 'passed', amount: 'passed' };
const NONE = { memo: 'unread', sender: 'unread', recipient: 'unread', amount: 'unread', paid: 'unread', summary: 'unread', state: null };
const direct = { n: 1, ixs: [transfer(A.address, B.address, UNITS), memo(H)], gain: { [B.address]: UNITS } };
const held = { n: 1, ixs: [create(A.address, B.address, UNITS), memo(H)] };
const released = { n: 2, payer: OTHER, ixs: [close(2)], gain: { [B.address]: UNITS } };
const PAID = { ...ALL, paid: 'passed', summary: 'passed', state: 'paid' };

await expect('a direct payment: every check passes', chain([direct]), PAID);
await expect('a payment in a transaction of version 1: every check passes', chain([{ ...direct, v: 1 }]), PAID);
await expect('a vault created and released in transactions of version 1: paid', chain([{ ...held, v: 1 }, { ...released, v: 1 }]), PAID);
await expect('a vault released by anyone: paid', chain([held, released]), PAID);
await expect('a vault released by the payee, who paid the network fee: paid', chain([held, { ...released, payer: B.address }]), PAID);
const open = { [VAULT]: vaultAccount(1_900_000_000), [CLOCK]: clockAt(1_800_000_000) };
await expect('a held vault is not paid, though the record says "paid"', chain([held], { accounts: open }), { ...ALL, paid: 'failed', summary: 'not_paid', state: 'held' });
await expect('a vault whose timer ended is not paid until it is released', chain([held], { accounts: { ...open, [CLOCK]: clockAt(1_950_000_000) } }), { ...ALL, paid: 'failed', summary: 'not_paid', state: 'held' });
await expect('a cancelled vault is not paid', chain([held, { n: 2, ixs: [close(1)], gain: { [A.address]: UNITS } }]), { ...ALL, paid: 'failed', summary: 'not_paid', state: 'cancelled' });
await expect('a vault taken back after seven days is not paid', chain([held, { n: 2, ixs: [close(3)] }]), { ...ALL, paid: 'failed', summary: 'not_paid', state: 'reclaimed' });
await expect('created and cancelled in one transaction: cancelled', chain([{ n: 1, ixs: [create(A.address, B.address, UNITS), close(1), memo(H)] }]), { paid: 'failed', summary: 'not_paid', state: 'cancelled' });
await expect('an earlier vault at the same address was released: this one is still held', chain([{ n: 5, ixs: [create(A.address, B.address, UNITS)] }, { ...released, n: 6 }, held], { accounts: open }), { ...ALL, paid: 'failed', state: 'held' });
await expect('a later vault stands at the same address: this one was released', chain([held, released, { n: 7, ixs: [create(A.address, OTHER, UNITS)] }], { accounts: open }), PAID);
await expect('cancelled, then paid again: the second payment is found by its hash', chain([held, { n: 2, ixs: [close(1)] }, { ...direct, n: 3 }]), PAID);
await expect('no transaction named in the record: the payment is found by its hash', chain([direct]), PAID, null);
await expect('a hash of another text', chain([{ ...direct, ixs: [direct.ixs[0], memo(sha('x'))] }]), { memo: 'failed', sender: 'passed', paid: 'failed', summary: 'failed', state: null });
await expect('a hash with a space after it', chain([{ ...direct, ixs: [direct.ixs[0], memo(`${H} `)] }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('a hash after a byte order mark', chain([{ ...direct, ixs: [direct.ixs[0], memo(`\ufeff${H}`)] }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('a Memo with an account', chain([{ ...direct, ixs: [direct.ixs[0], { ...memo(H), accounts: [A.address] }] }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('two Memos', chain([{ ...direct, ixs: [...direct.ixs, memo('hello')] }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('no Memo', chain([{ ...direct, ixs: [direct.ixs[0]] }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('another recipient', chain([{ n: 1, ixs: [transfer(A.address, OTHER, UNITS), memo(H)], gain: { [OTHER]: UNITS } }]), { ...ALL, recipient: 'failed', paid: 'failed', summary: 'failed' });
await expect('one lamport less', chain([{ n: 1, ixs: [transfer(A.address, B.address, UNITS - 1), memo(H)], gain: { [B.address]: UNITS - 1 } }]), { ...ALL, amount: 'failed', paid: 'failed', summary: 'failed' });
await expect('sent by someone else', chain([{ n: 1, payer: OTHER, ixs: [transfer(OTHER, B.address, UNITS), memo(H)], gain: { [B.address]: UNITS } }]), { ...ALL, sender: 'failed', paid: 'failed', summary: 'failed' });
await expect('paid and handed back in one transaction', chain([{ n: 1, ixs: [transfer(A.address, B.address, UNITS), transfer(B.address, A.address, UNITS), memo(H)] }]), { ...ALL, paid: 'failed', state: null });
await expect('a transaction that failed on devnet', chain([{ ...direct, err: { InstructionError: [0, 'Custom'] } }]), { memo: 'failed', paid: 'failed', summary: 'failed' });
await expect('a wallet\'s own extra instructions change nothing', chain([{ ...direct, ixs: [{ program: 'ComputeBudget111111111111111111111111111111', accounts: [], data: Buffer.from([2, 1, 0, 0, 0]) }, ...direct.ixs] }]), PAID);
await expect('the server does not have the transaction: unread', chain([direct], { missing: [sigOf(1)] }), NONE);
await expect('no server answers: unread', chain([direct], { down: true }), NONE);
await expect('servers of another network: unread', chain([direct], { genesis: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d' }), NONE);
await expect('nothing was paid: unread, not passed', chain([]), { ...NONE, summary: 'no_payment', state: 'not_found' }, null);
await expect('the release is not on the server: the payment is unread', chain([held, released], { missing: [sigOf(2)] }), { ...ALL, paid: 'unread', summary: 'unread', state: null });
{
  // Strangers name the vault's address in their own transactions, between the payment and its release and after it.
  const noise = (from, many) => Array.from({ length: many }, (_x, i) => ({ n: from + i, payer: OTHER, ixs: [{ program: MEMO_PROGRAM, accounts: [VAULT], data: Buffer.from('hello', 'utf8') }] }));
  const early = chain([held, ...noise(300, 45), released]);
  await expect('45 foreign transactions before the release: unread, and not "held"', early, { ...ALL, paid: 'unread', summary: 'unread', state: null });
  const r = await run(early, 1, one, 100);
  check('the same with a higher limit: paid', r.summary.status === 'passed' && r.payment.state === 'paid');
  await expect('2500 foreign transactions after the release: paid, through three lists', chain([held, released, ...noise(300, 2500)]), PAID);
  await expect('more foreign transactions than the check goes back through: unread', chain([held, released, ...noise(300, 10000)]), { ...ALL, paid: 'unread', summary: 'unread', state: null });
}
await expect('the vault\'s list does not answer: unread', chain([held, released], { down: ['getSignaturesForAddress'] }), NONE);
// ─── 3. the same in a token: vector 2, 5 devnet USDC from B to A ─────────────

{
  const two = vectors[1];
  const M = parseText(two.agreement.text).mint;
  const N = 5_000_000;
  const [FROM, TO, HOLD] = [21, 22, 23].map((n) => b58(Buffer.alloc(32, n)));
  const move = (o = {}) => ({ program: o.program ?? TOKEN_PROGRAM, accounts: [FROM, o.mint ?? M, TO, o.signer ?? B.address], data: Buffer.concat([Buffer.from([o.tag ?? 12]), le(o.units ?? N, 8), Buffer.from([6])]) });
  const lock = (o = {}) => ({ program: SPL_VAULT_PROGRAM, accounts: [...(o.by ? [o.by] : []), B.address, VAULT, o.to ?? A.address, o.mint ?? M, FROM, HOLD, SYSTEM_PROGRAM, TOKEN_PROGRAM, OTHER, OTHER], data: Buffer.concat([Buffer.from([o.by ? 4 : 0, 0, 0, 0, 0, 255, 0, 0]), le(o.units ?? N, 8), le(60, 8), le(1000, 8)]) });
  const settle = (op, program = SPL_VAULT_PROGRAM) => ({ program, accounts: op === 2 ? [VAULT, M, HOLD, TO, B.address, TOKEN_PROGRAM] : [B.address, VAULT, M, HOLD, FROM, TOKEN_PROGRAM], data: Buffer.from([op]) });
  const row = (account, owner, pre, post, mint = M, decimals = 6) => ({ account, owner, mint, pre, post, decimals });
  const moved = (n = N) => [row(FROM, B.address, 9_000_000, 9_000_000 - n), row(TO, A.address, null, n)];
  const locked = [row(FROM, B.address, 9_000_000, 4_000_000), row(HOLD, VAULT, null, N)];
  const paidOut = [row(HOLD, VAULT, N, null), row(TO, A.address, 0, N)];
  const m2 = memo(two.hash);
  const GOOD = { ...ALL, mint: 'passed' };
  const all = (s) => ({ memo: s, mint: s, sender: s, recipient: s, amount: s, paid: s });
  const test = async (what, rpc, want, { hint = 1, edit = () => {} } = {}) => {
    const v = clone(two); edit(v.agreement);
    const r = await run(rpc, hint, v);
    const got = { summary: r.summary.status, state: r.payment.state, ...Object.fromEntries(['memo', 'mint', 'sender', 'recipient', 'amount', 'paid'].map((c) => [c, status(r, c)])) };
    const wrong = Object.entries(want).filter(([k, x]) => got[k] !== x);
    check(wrong.length ? `token: ${what}: ${JSON.stringify(got)}` : `token: ${what}`, wrong.length === 0);
    return r;
  };
  const direct2 = { n: 1, payer: B.address, ixs: [move(), m2], tokens: moved() };
  const held2 = { n: 1, payer: B.address, ixs: [lock(), m2], tokens: locked };
  const released2 = { n: 2, payer: OTHER, ixs: [settle(2)], tokens: paidOut };
  const PAID2 = { ...GOOD, paid: 'passed', summary: 'passed', state: 'paid' };
  const account = (at, size = 168, magic = 'NOPTKT01') => { const d = Buffer.alloc(size); d.write(magic); d.writeBigUInt64LE(BigInt(at), 144); return { owner: SPL_VAULT_PROGRAM, data: [d.toString('base64'), 'base64'] }; };
  const openNow = { [VAULT]: account(1_900_000_000), [CLOCK]: clockAt(1_800_000_000) };

  const r = await test('a direct payment: every check passes', chain([direct2]), PAID2);
  check('token: the amount is in the token\'s own units and the token is named', /^5 devnet USDC, as in the text/.test(r.checks.find((c) => c.code === 'amount').detail) && r.checks.find((c) => c.code === 'mint').detail.includes(M));
  await test('a direct payment is found by its hash', chain([direct2]), PAID2, { hint: null });
  await test('a vault released by anyone: paid', chain([held2, released2]), PAID2);
  const movedOn = [row(HOLD, VAULT, N, null), row(TO, A.address, 0, 0)];
  await test('a release the payee signed and moved on at once: paid', chain([held2, { ...released2, signers: [OTHER, A.address], tokens: movedOn }]), PAID2);
  await test('a release that reached nobody, not signed by the payee: not passed', chain([held2, { ...released2, tokens: movedOn }]), { ...GOOD, paid: 'failed', state: null });
  await test('a held vault is not paid', chain([held2], { accounts: openNow }), { ...GOOD, paid: 'failed', summary: 'not_paid', state: 'held' });
  await test('a cancelled vault is not paid', chain([held2, { n: 2, payer: B.address, ixs: [settle(1)], tokens: [row(FROM, B.address, 4_000_000, 9_000_000)] }]), { ...GOOD, paid: 'failed', summary: 'not_paid', state: 'cancelled' });
  await test('a vault taken back is not paid', chain([held2, { n: 2, payer: B.address, ixs: [settle(3)] }]), { ...GOOD, paid: 'failed', summary: 'not_paid', state: 'reclaimed' });
  await test('a release of the SOL program at that address closes nothing', chain([held2, { ...released2, ixs: [settle(2, VAULT_PROGRAM)] }], { accounts: openNow }), { ...GOOD, paid: 'failed', state: 'held' });
  await test('an account that is no open vault: unread', chain([held2], { accounts: { ...openNow, [VAULT]: account(1_900_000_000, 168, 'XXXXXXXX') } }), { ...GOOD, paid: 'unread', summary: 'unread', state: null });
  await test('another mint', chain([{ ...direct2, ixs: [move({ mint: OTHER }), m2], tokens: moved().map((x) => ({ ...x, mint: OTHER })) }]), { memo: 'passed', mint: 'failed', amount: 'failed', paid: 'failed', summary: 'failed', state: null });
  await test('the same number in SOL', chain([{ n: 1, payer: B.address, ixs: [transfer(B.address, A.address, N), m2], gain: { [A.address]: N } }]), { mint: 'failed', amount: 'failed', paid: 'failed', summary: 'failed' });
  await test('one base unit less', chain([{ ...direct2, ixs: [move({ units: N - 1 }), m2], tokens: moved(N - 1) }]), { ...GOOD, amount: 'failed', paid: 'failed', summary: 'failed' });
  await test('to a token account of someone else', chain([{ ...direct2, tokens: [moved()[0], row(TO, OTHER, null, N)] }]), { ...GOOD, recipient: 'failed', paid: 'failed', summary: 'failed' });
  await test('from a token account of someone else', chain([{ ...direct2, tokens: [row(FROM, OTHER, 9_000_000, 4_000_000), moved()[1]] }]), { ...GOOD, sender: 'failed', paid: 'failed', summary: 'failed' });
  const byKey = await test('sent by another key with the payer\'s permission', chain([{ ...direct2, ixs: [move({ signer: OTHER }), m2] }]), { ...GOOD, sender: 'failed', paid: 'failed', summary: 'failed' });
  check('token: a payment by another key says so', /permission of the payer/.test(byKey.checks.find((c) => c.code === 'sender').detail));
  await test('a vault made by another key with the payer\'s permission', chain([{ ...held2, ixs: [lock({ by: OTHER }), m2] }], { accounts: openNow }), { ...GOOD, sender: 'failed', paid: 'failed', summary: 'failed', state: null });
  await test('sent and handed back in one transaction', chain([{ ...direct2, tokens: [row(FROM, B.address, 9_000_000, 9_000_000), row(TO, A.address, 0, 0)] }]), { ...GOOD, paid: 'failed', state: null });
  await test('a transfer in the old form, with no mint in it', chain([{ ...direct2, ixs: [{ ...move(), accounts: [FROM, TO, B.address], data: Buffer.concat([Buffer.from([3]), le(N, 8)]) }, m2] }]), { memo: 'passed', mint: 'failed', paid: 'failed', summary: 'failed' });
  await test('a transfer by another token program', chain([{ ...direct2, ixs: [move({ program: OTHER }), m2] }]), { memo: 'passed', mint: 'failed', paid: 'failed', summary: 'failed' });
  await test('no Memo', chain([{ ...direct2, ixs: [move()] }]), { ...GOOD, memo: 'failed', paid: 'failed', summary: 'failed' });
  await test('the server leaves out the token balances: unread', chain([{ ...direct2, tokens: null }]), { ...all('unread'), summary: 'unread', state: null });
  await test('the server leaves out the owners: unread', chain([{ ...direct2, tokens: moved().map((x) => ({ ...x, owner: undefined })) }]), { ...all('unread'), summary: 'unread', state: null });
  await test('nobody answers: unread', chain([direct2], { down: true }), { ...all('unread'), summary: 'unread', state: null });
  // The text shows 5 and the chain's decimals make the same base units another number: what people read is not what moved.
  await test('the amount people read is not the amount that moved', chain([{ ...direct2, tokens: moved().map((x) => ({ ...x, decimals: 4 })) }]), { ...GOOD, amount: 'failed', paid: 'failed', summary: 'failed' });
  await expect('a SOL agreement paid in a token', chain([{ n: 1, ixs: [{ ...move({ units: UNITS, signer: A.address }) }, memo(H)], tokens: [row(FROM, A.address, UNITS, 0), row(TO, B.address, 0, UNITS)] }]), { memo: 'passed', amount: 'failed', paid: 'failed', summary: 'failed' });
  check('a SOL agreement shows no token check', (await run(chain([direct]))).checks.every((c) => c.code !== 'mint'));
}
{
  // the server that answers after a busy one
  let n = 0;
  const rpc = devnet(['https://busy.example', 'https://two.example'], { pauseMs: 0, fetch: async (url, init) => { n += 1; if (url.includes('busy')) return new Response('', { status: 429 }); return Response.json({ result: JSON.parse(init.body).method === 'getGenesisHash' ? DEVNET_GENESIS_HASH : 'ok' }); } });
  check('a busy server: the next one answers', (await rpc.call('getHealth', [])) === 'ok' && rpc.server() === 'two.example' && n === 3);
}
{
  // A file that says there was a payment names it. The chain here holds one, and the file still does not pass.
  const hold = async (edit) => { const r = record(clone(one)); edit(r.agreement); return checkAgreement(readRecord(r), { rpc: chain([direct]) }); };
  for (const state of ['held', 'paid', 'cancelled', 'reclaimed', 'completed']) {
    const r = await hold((a) => { a.state = state; });
    check(`"${state}" with no transaction in the file: it does not pass, and the payment is shown`, r.summary.status === 'failed' && status(r, 'claim') === 'failed' && r.payment.state === 'paid');
  }
  const old = await hold((a) => { a.state = 'signed'; });
  check('a file from before the payment makes no such claim: the payment is found and it passes', old.summary.status === 'passed' && status(old, 'claim') === undefined);
}
check('base58: nothing outside the alphabet', base58Decode('0OIl') === null && base58Decode('1111').length === 4);

console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
