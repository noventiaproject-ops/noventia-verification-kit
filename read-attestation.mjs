#!/usr/bin/env node
/* global fetch, AbortSignal */
/**
 * Reads a Noventia attestation from Solana, with no Noventia service in between (docs/attestation-schemas.md).
 * Node 20 or later, no dependency: it derives the attestation's address, reads the account from a public node, checks
 * that the Solana Attestation Service owns it, that its credential and schema are the ones you give, and that it has
 * not expired, then decodes the data.
 *
 *   node read-attestation.mjs <subject> --credential <address> --schema <address> [--rpc <url>] [--json]
 *
 *   <subject>     a token mint (verdict attestation) or a wallet (passport fact attestation): the attestation's nonce
 *   --credential  Noventia's credential address, as Noventia publishes it
 *   --schema      the schema address: noventia-verdict, or noventia-holder, -trader, -builder
 *   --rpc         a Solana JSON-RPC node; default the public mainnet node. For devnet: https://api.devnet.solana.com
 *
 * Exit 0: a live attestation was found and read. Exit 1: none, expired, or something does not add up; the reason is
 * printed. A credential or a schema address that came with the answer you are checking proves nothing: take them from
 * where Noventia publishes them.
 */
import { createHash } from 'node:crypto';

export const SAS_PROGRAM = '22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG';
const DEFAULT_RPC = 'https://api.mainnet-beta.solana.com';

// ─── base58 and the ed25519 curve, for program derived addresses ─────────────

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Decode(text) {
  let n = 0n;
  for (const c of text) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.unshift(Number(n % 256n));
    n /= 256n;
  }
  for (const c of text) {
    if (c !== '1') break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let text = '';
  while (n > 0n) {
    text = ALPHABET[Number(n % 58n)] + text;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    text = `1${text}`;
  }
  return text;
}

const P = 2n ** 255n - 19n;
const mod = (a) => ((a % P) + P) % P;
function pow(base, exp) {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}
const D = mod(-121665n * pow(121666n, P - 2n));

/** True when the 32 bytes are a point of the ed25519 curve: a key someone can hold. An address from a program is not. */
export function onCurve(bytes) {
  if (bytes.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i -= 1) y = (y << 8n) | BigInt(bytes[i]);
  y &= (1n << 255n) - 1n;
  if (y >= P) return false;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x = mod(u * pow(v, 3n) * pow(mod(u * pow(v, 7n)), (P - 5n) / 8n));
  const vx2 = mod(v * x * x);
  return vx2 === u || vx2 === mod(-u);
}

/** Solana's findProgramAddress: the first bump from 255 down whose hash is off the curve. */
export function findProgramAddress(seeds, programId) {
  const program = base58Decode(programId);
  if (program === null || program.length !== 32) throw new Error(`not a program id: ${programId}`);
  for (let bump = 255; bump >= 0; bump -= 1) {
    const h = createHash('sha256');
    for (const seed of seeds) h.update(seed);
    h.update(Uint8Array.of(bump));
    h.update(program);
    h.update(Buffer.from('ProgramDerivedAddress'));
    const candidate = new Uint8Array(h.digest());
    if (!onCurve(candidate)) return base58Encode(candidate);
  }
  throw new Error('no program address for these seeds');
}

const addressBytes = (address, what) => {
  const b = base58Decode(address);
  if (b === null || b.length !== 32) throw new Error(`${what} is not a Solana address: ${address}`);
  return b;
};
const text = (s) => Buffer.from(s, 'utf8');

/** The addresses of the Solana Attestation Service: ["credential", authority, name], ["schema", credential, name, version], ["attestation", credential, schema, nonce]. */
export const credentialAddress = (authority, name) => findProgramAddress([text('credential'), addressBytes(authority, 'the authority'), text(name)], SAS_PROGRAM);
export const schemaAddress = (credential, name, version = 1) => findProgramAddress([text('schema'), addressBytes(credential, 'the credential'), text(name), Uint8Array.of(version)], SAS_PROGRAM);
export const attestationAddress = (credential, schema, nonce) => findProgramAddress([text('attestation'), addressBytes(credential, 'the credential'), addressBytes(schema, 'the schema'), addressBytes(nonce, 'the subject')], SAS_PROGRAM);

// ─── the account and the two data layouts ────────────────────────────────────

/** An attestation account: kind 2, nonce, credential, schema, data (u32 length and bytes), signer, expiry, token account. */
export function decodeAttestationAccount(bytes) {
  if (bytes.length < 173 || bytes[0] !== 2) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const length = view.getUint32(97, true);
  if (bytes.length !== 173 + length) return null;
  const at = 101 + length;
  const expiry = view.getBigInt64(at + 32, true);
  if (expiry < 0n || expiry > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return { nonce: base58Encode(bytes.subarray(1, 33)), credential: base58Encode(bytes.subarray(33, 65)), schema: base58Encode(bytes.subarray(65, 97)), data: bytes.slice(101, at), signer: base58Encode(bytes.subarray(at, at + 32)), expiry: Number(expiry) };
}

const DECISIONS = { 1: 'allow', 2: 'review', 3: 'block' };
const REASON = /^[A-Za-z0-9_.]{1,48}$/;

/** noventia-verdict, version 1: 56 bytes and the reason codes. Null when the bytes are not this layout. */
export function decodeVerdict(bytes) {
  if (bytes.length < 56) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decision = DECISIONS[bytes[1]];
  if (bytes[0] !== 1 || decision === undefined || bytes[2] > 1 || bytes[3] > 1) return null;
  if (view.getUint32(16, true) !== 32) return null;
  const reasonsLength = view.getUint32(52, true);
  if (bytes.length !== 56 + reasonsLength) return null;
  const checkedAt = view.getBigInt64(8, true);
  if (checkedAt <= 0n || checkedAt > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  const textOf = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(56));
  const reasons = textOf === '' ? [] : textOf.split(',');
  if (reasons.some((r) => !REASON.test(r))) return null;
  const contract = view.getUint16(6, true);
  return {
    schema: 'noventia-verdict',
    subjectKind: 'token',
    decision,
    complete: bytes[2] === 1,
    reasonsCut: bytes[3] === 1,
    rules: view.getUint16(4, true),
    contract: `${String(Math.floor(contract / 1000))}.${String(contract % 1000).padStart(2, '0')}`,
    checkedAt: new Date(Number(checkedAt) * 1000).toISOString(),
    answerHash: Buffer.from(bytes.subarray(20, 52)).toString('hex'),
    reasons,
  };
}

const BRANCHES = { 1: 'holder', 2: 'trader', 3: 'builder' };
const READ_STATES = { 1: 'complete', 2: 'partial' };

/** noventia-holder, -trader, -builder, version 1: 15 bytes. Null when the bytes are not this layout. */
export function decodePassportFact(bytes) {
  if (bytes.length !== 15) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const branch = BRANCHES[bytes[0]];
  const readState = READ_STATES[bytes[6]];
  const level = bytes[1];
  const issuedAt = view.getBigInt64(7, true);
  if (branch === undefined || readState === undefined || level < 1 || level > 5 || issuedAt <= 0n) return null;
  return { schema: `noventia-${branch}`, branch, level, epBand: view.getUint16(2, true), method: view.getUint16(4, true), readState, issuedAt: new Date(Number(issuedAt) * 1000).toISOString() };
}

// ─── reading it ──────────────────────────────────────────────────────────────

async function rpc(url, method, params) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`the node answered HTTP ${String(res.status)}`);
  const body = await res.json();
  if (body.error !== undefined) throw new Error(`the node refused ${method}: ${String(body.error.message)}`);
  return body.result;
}

/** Reads and checks one attestation. Resolves to { live, address, ... } or { live: false, reason }. */
export async function readAttestation({ subject, credential, schema, rpcUrl = DEFAULT_RPC }) {
  const address = attestationAddress(credential, schema, subject);
  const info = await rpc(rpcUrl, 'getAccountInfo', [address, { encoding: 'base64', commitment: 'confirmed' }]);
  const value = info?.value;
  if (value === null || value === undefined) return { live: false, address, reason: 'no attestation at this address: nothing was attested about this subject under this credential and schema' };
  if (value.owner !== SAS_PROGRAM) return { live: false, address, reason: `the account is owned by ${String(value.owner)}, not by the Solana Attestation Service` };
  const account = decodeAttestationAccount(new Uint8Array(Buffer.from(value.data[0], 'base64')));
  if (account === null) return { live: false, address, reason: 'the account is not an attestation' };
  if (account.credential !== credential || account.schema !== schema || account.nonce !== subject) return { live: false, address, reason: 'the account names another credential, schema or subject' };
  const slot = info.context?.slot;
  const now = slot === undefined ? null : await rpc(rpcUrl, 'getBlockTime', [slot]).catch(() => null);
  const clock = typeof now === 'number' ? now : Math.floor(Date.now() / 1000);
  const data = decodeVerdict(account.data) ?? decodePassportFact(account.data);
  if (data === null) return { live: false, address, reason: 'the data is in no Noventia layout' };
  const expired = account.expiry !== 0 && account.expiry <= clock;
  return { live: !expired, address, signer: account.signer, expiry: account.expiry === 0 ? null : new Date(account.expiry * 1000).toISOString(), readAtSlot: slot ?? null, data, ...(expired ? { reason: 'expired' } : {}) };
}

function parseArgs(argv) {
  const o = { subject: null, credential: null, schema: null, rpcUrl: DEFAULT_RPC, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const value = () => {
      i += 1;
      if (argv[i] === undefined) throw new Error(`${a} needs a value`);
      return argv[i];
    };
    if (a === '--credential') o.credential = value();
    else if (a === '--schema') o.schema = value();
    else if (a === '--rpc') o.rpcUrl = value();
    else if (a === '--json') o.json = true;
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else if (o.subject === null) o.subject = a;
    else throw new Error('one subject at a time');
  }
  if (o.subject === null || o.credential === null || o.schema === null) throw new Error('usage: node read-attestation.mjs <subject> --credential <address> --schema <address> [--rpc <url>] [--json]');
  if (!/^https?:\/\//.test(o.rpcUrl)) throw new Error('--rpc is an http(s) address');
  return o;
}

const isMain = process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  try {
    const o = parseArgs(process.argv.slice(2));
    const r = await readAttestation(o);
    if (o.json) console.log(JSON.stringify(r, null, 2));
    else if (r.live) console.log(`live attestation at ${r.address}, expires ${String(r.expiry)}, signed by ${r.signer}\n${JSON.stringify(r.data, null, 2)}`);
    else console.log(`no live attestation (${r.address}): ${r.reason}${r.data === undefined ? '' : `\n${JSON.stringify(r.data, null, 2)}`}`);
    process.exitCode = r.live ? 0 : 1;
  } catch (err) {
    console.log(`not read: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}
