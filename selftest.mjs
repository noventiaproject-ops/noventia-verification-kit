#!/usr/bin/env node
/**
 * Checks this kit against known answers, with no network: `node selftest.mjs`. With `--live` it also reads Solana
 * devnet once through its public node.
 *
 * 1. The addresses: the derivation gives the real devnet addresses of Noventia's attestation drill of 17 November
 *    2026 (credential, schemas, and the address of an attestation that was created and then closed).
 * 2. The signature: a verdict signed in the documented form with a key made here is verified, and the same answer
 *    with anything changed is refused.
 * 3. The data: a verdict and a passport fact in their byte layouts are read back field by field, and bytes that are
 *    not these layouts are refused.
 */
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { attestationAddress, credentialAddress, decodePassportFact, decodeVerdict, readAttestation, schemaAddress } from './read-attestation.mjs';

let failed = 0;
const check = (what, ok) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}`);
  if (!ok) failed += 1;
};

// ─── 1. addresses ────────────────────────────────────────────────────────────

const DEVNET = {
  issuer: '4Z2Qwit6SseX6mEsjBiKXNp8KUSVfAqLA1eUCrRwi8vQ',
  // The drill's credential account.
  issuerAccount: '9sN11a9uEdQS8JuzKwLPoTUDmYdeTLENibKV97Gpk8Lq',
  holder: 'AQoYyRU29MXUmBwmo1eVyr7R35sTVnx9z2YntEeB1LKs',
  trader: 'D2r9EUHMqtRcwiUwhvuP3Yi5S343pQM1MKpLS9jqgNnB',
  builder: 'HBkevMbz9b5ZtuTukk3bNaBVpq9JxeCTHbAeLFRq5pRb',
  subject: 'AttRa6mhXposP1rFguEeiYjZDhGZpm3JHbw1hz8CTLyq',
  attestation: '6KB5u8Qb52cFNFwr1rcsUGWutxfngsED77ShbxiwYR1W',
};
check('the credential address of the devnet drill', credentialAddress(DEVNET.issuer, 'noventia-devnet-v0') === DEVNET.issuerAccount);
check('the three schema addresses of the devnet drill', schemaAddress(DEVNET.issuerAccount, 'noventia-holder', 1) === DEVNET.holder && schemaAddress(DEVNET.issuerAccount, 'noventia-trader', 1) === DEVNET.trader && schemaAddress(DEVNET.issuerAccount, 'noventia-builder', 1) === DEVNET.builder);
check('the attestation address of the devnet drill', attestationAddress(DEVNET.issuerAccount, DEVNET.holder, DEVNET.subject) === DEVNET.attestation);

// ─── 2. signatures ───────────────────────────────────────────────────────────

const canonical = (v) =>
  Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v !== null && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v);

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const publicKeyText = publicKey.export({ format: 'jwk' }).x;
const answer = {
  meta: { apiVersion: 1, asOf: '2026-11-29T12:00:00Z' },
  contract: '1.50',
  subject: { from: null, to: 'ExouW1DscagfRN12T5LBdk2JBcQdnaNJw6ULs2a3tn5C', mint: null, amount: null },
  verdict: {
    decision: 'review',
    complete: true,
    reasons: [{ code: 'not_read.sender', decision: 'review', factIds: [], messageCode: 'verdict.recipient.add_your_wallet', params: {}, proofs: [], text: 'No sending wallet was given, so only the address was checked. Add your wallet to check this transfer in full.' }],
  },
};
const signedForm = { v: 1, kind: 'recipient', subject: answer.subject, verdict: answer.verdict, asOf: answer.meta.asOf, contract: answer.contract };
answer.signature = { alg: 'ed25519', keyId: 'selftest', value: sign(null, Buffer.from(canonical(signedForm), 'utf8'), privateKey).toString('base64url'), signed: 'noventia.verdict.v1' };

const dir = mkdtempSync(join(tmpdir(), 'noventia-verify-'));
const verifier = fileURLToPath(new URL('./verify-verdict.mjs', import.meta.url));
const run = (value) => {
  const file = join(dir, 'answer.json');
  writeFileSync(file, JSON.stringify(value));
  try {
    return execFileSync(process.execPath, [verifier, file, '--public-key', publicKeyText], { encoding: 'utf8' }).trim();
  } catch (err) {
    return String(err.stdout ?? '').trim();
  }
};
try {
  check('a signed verdict is verified', run(answer).startsWith('verified'));
  check('a changed decision is refused', run({ ...answer, verdict: { ...answer.verdict, decision: 'allow' } }).startsWith('not verified'));
  check('a changed time is refused', run({ ...answer, meta: { ...answer.meta, asOf: '2026-11-30T12:00:00Z' } }).startsWith('not verified'));
  check('a changed recipient is refused', run({ ...answer, subject: { ...answer.subject, to: '11111111111111111111111111111111' } }).startsWith('not verified'));
  check('an answer with no signature is refused', run({ ...answer, signature: undefined }).startsWith('not verified'));
} finally {
  rmSync(dir, { recursive: true, force: true });
}

// ─── 3. data layouts ─────────────────────────────────────────────────────────

const u16 = (n) => [n & 0xff, (n >> 8) & 0xff];
const u32 = (n) => [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff];
const i64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigInt64LE(BigInt(n));
  return [...b];
};
const hash = Array.from({ length: 32 }, (_, i) => i);
const reasons = [...Buffer.from('notOfficialMint,mintAuthority')];
const verdictBytes = Uint8Array.from([1, 3, 1, 0, ...u16(4), ...u16(1050), ...i64(1_800_000_000), ...u32(32), ...hash, ...u32(reasons.length), ...reasons]);
const v = decodeVerdict(verdictBytes);
check('a block verdict reads back', v !== null && v.decision === 'block' && v.complete && !v.reasonsCut && v.rules === 4 && v.contract === '1.50' && v.checkedAt === '2027-01-15T08:00:00.000Z' && v.reasons.join(',') === 'notOfficialMint,mintAuthority' && v.answerHash.startsWith('000102'));
const bad = new Uint8Array(verdictBytes);
bad[1] = 9;
check('a verdict with an unknown decision is refused', decodeVerdict(bad) === null);
check('a verdict cut short is refused', decodeVerdict(verdictBytes.subarray(0, 60)) === null);
const fact = decodePassportFact(Uint8Array.from([1, 3, ...u16(400), ...u16(3), 1, ...i64(1_800_000_000)]));
check('a passport fact reads back', fact !== null && fact.schema === 'noventia-holder' && fact.level === 3 && fact.epBand === 400 && fact.method === 3 && fact.readState === 'complete');
check('a passport fact with level 0 is refused', decodePassportFact(Uint8Array.from([1, 0, ...u16(0), ...u16(3), 1, ...i64(1_800_000_000)])) === null);

// ─── live, on request ────────────────────────────────────────────────────────

if (process.argv.includes('--live')) {
  const r = await readAttestation({ subject: DEVNET.subject, credential: DEVNET.issuerAccount, schema: DEVNET.holder, rpcUrl: 'https://api.devnet.solana.com' });
  check('devnet: the closed drill attestation reads as none', r.live === false && r.address === DEVNET.attestation && /no attestation/.test(r.reason));
}

console.log(failed === 0 ? '\nAll checks passed.' : `\n${String(failed)} check(s) failed.`);
process.exitCode = failed === 0 ? 0 : 1;
