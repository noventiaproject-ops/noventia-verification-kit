#!/usr/bin/env node
/* global fetch, AbortSignal */
/**
 * Checks the Noventia signature of a verdict (docs/verdict-format.md). Node 20 or later, no dependency.
 *
 *   node verify-verdict.mjs answer.json
 *   curl -s ... | node verify-verdict.mjs -
 *   node verify-verdict.mjs answer.json --keys-url https://core.noventia.app/v1/public/keys
 *   node verify-verdict.mjs answer.json --public-key <base64url raw 32 bytes>
 *
 * The answer is the JSON of a check as it was received: a token, wallet or recipient answer of /v1/check or
 * /v1/public, or an MCP tool result (its structuredContent is taken). With no --public-key the keys are read from
 * --keys-url (default: the production core) and the one named by signature.keyId is used. --kind token|wallet|recipient
 * says what the answer is when it cannot be told from its fields.
 *
 * Prints "verified" with the key id and exits 0, or the exact reason it failed and exits 1.
 */
import { Buffer } from 'node:buffer';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const DEFAULT_KEYS_URL = 'https://core.noventia.app/v1/public/keys';
const SIGNED_FORM = 'noventia.verdict.v1';
/** What an answer with no `contract` field of its own signs. */
const VERDICT_CONTRACT = '1.49';

class Refused extends Error {}
const refuse = (reason) => {
  throw new Refused(reason);
};

const BS = String.fromCharCode(0x5c);
const NAMED = { 0x08: 'b', 0x09: 't', 0x0a: 'n', 0x0c: 'f', 0x0d: 'r' };

/** A string as RFC 8785 writes it. */
function canonicalString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) refuse('the answer holds a string with a lone surrogate, which has no canonical form');
      out += s.slice(i, i + 2);
      i += 1;
    } else if (c >= 0xdc00 && c <= 0xdfff) refuse('the answer holds a string with a lone surrogate, which has no canonical form');
    else if (c === 0x22 || c === 0x5c) out += BS + s.charAt(i);
    else if (c < 0x20) out += NAMED[c] === undefined ? `${BS}u${c.toString(16).padStart(4, '0')}` : BS + NAMED[c];
    else out += s.charAt(i);
  }
  return `${out}"`;
}

/** The canonical JSON of a value JSON.parse returned (RFC 8785). */
function canonical(v) {
  if (v === null || v === true || v === false) return String(v);
  if (typeof v === 'number') return Number.isFinite(v) ? (Object.is(v, -0) ? '0' : String(v)) : refuse('the answer holds a number that is not finite');
  if (typeof v === 'string') return canonicalString(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (typeof v === 'object') {
    // Names compared as UTF-16 code units: the plain comparison of JavaScript strings.
    const names = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${names.map((n) => `${canonicalString(n)}:${canonical(v[n])}`).join(',')}}`;
  }
  return refuse('the answer holds a value that is not JSON');
}

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The kind and the subject of an answer, by the table of docs/verdict-format.md. */
function kindAndSubject(answer, asked) {
  const subject = answer.subject;
  // The sender is optional (a recipient check without one answers `from: null`), and null is what was signed.
  const transfer = isObject(subject) && (typeof subject.from === 'string' || subject.from === null) && typeof subject.to === 'string';
  const kind = asked ?? (transfer ? 'recipient' : isObject(subject) && (subject.kind === 'token' || subject.kind === 'wallet') ? subject.kind : typeof answer.mint === 'string' ? 'token' : typeof answer.address === 'string' ? 'wallet' : null);
  if (kind === null) refuse('cannot tell whether the answer is about a token, a wallet or a recipient; say it with --kind');
  if (kind === 'recipient') {
    if (!transfer) refuse('a recipient answer needs subject with to, and from (an address or null)');
    return { kind, subject: { from: subject.from, to: subject.to, mint: subject.mint ?? null, amount: subject.amount ?? null } };
  }
  if (kind !== 'token' && kind !== 'wallet') refuse('--kind is token, wallet or recipient');
  const own = kind === 'token' ? answer.mint : answer.address;
  const named = isObject(subject) && typeof subject.address === 'string' ? subject.address : typeof own === 'string' ? own : null;
  if (named === null) refuse(`the answer does not name its ${kind === 'token' ? 'mint' : 'address'}`);
  return { kind, subject: named };
}

function fromBase64url(text, bytes, what) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) refuse(`${what} is not base64url`);
  const raw = Buffer.from(text, 'base64url');
  if (raw.length !== bytes) refuse(`${what} is ${String(raw.length)} bytes, expected ${String(bytes)}`);
  return raw;
}

async function keyFromUrl(url, keyId) {
  let res;
  try {
    res = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(15_000) });
  } catch {
    return refuse(`the key list could not be read from ${url}`);
  }
  if (!res.ok) refuse(`the key list at ${url} answered HTTP ${String(res.status)}`);
  const list = await res.json().catch(() => null);
  if (!isObject(list) || !Array.isArray(list.keys)) refuse(`the answer of ${url} is no key list`);
  if (list.keys.length === 0) refuse(`the key list at ${url} is empty: no key is published there, so no answer from it is signed yet`);
  const found = list.keys.find((k) => isObject(k) && k.keyId === keyId);
  if (found === undefined) refuse(`the key list at ${url} has no key "${keyId}"`);
  if (found.alg !== 'ed25519') refuse(`the key "${keyId}" is not an ed25519 key`);
  return found.publicKey;
}

function parseArgs(argv) {
  const o = { file: null, keysUrl: DEFAULT_KEYS_URL, publicKey: null, kind: null };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const value = () => {
      i += 1;
      return argv[i] ?? refuse(`${a} needs a value`);
    };
    if (a === '--keys-url') o.keysUrl = value();
    else if (a === '--public-key') o.publicKey = value();
    else if (a === '--kind') o.kind = value();
    else if (a.startsWith('--')) refuse(`unknown option ${a}`);
    else if (o.file === null) o.file = a;
    else refuse('one answer at a time');
  }
  return o;
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  let text;
  try {
    text = readFileSync(o.file === null || o.file === '-' ? 0 : o.file, 'utf8');
  } catch {
    return refuse(o.file === null || o.file === '-' ? 'no answer on stdin' : `cannot read ${o.file}`);
  }
  let answer;
  try {
    answer = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch {
    return refuse('the answer is not JSON');
  }
  // An MCP tool result carries the answer as structuredContent.
  if (isObject(answer) && isObject(answer.result) && isObject(answer.result.structuredContent)) answer = answer.result.structuredContent;
  else if (isObject(answer) && isObject(answer.structuredContent)) answer = answer.structuredContent;
  // A saved example ({ request, response }) keeps the answer under `response`.
  else if (isObject(answer) && isObject(answer.response) && answer.verdict === undefined) answer = answer.response;
  if (!isObject(answer)) refuse('the answer is not a JSON object');
  if (!isObject(answer.verdict)) refuse('the answer has no verdict');
  const sig = answer.signature;
  if (!isObject(sig)) refuse('the answer has no signature: it is not signed');
  if (sig.alg !== 'ed25519') refuse(`the signature's alg is ${JSON.stringify(sig.alg)}, expected "ed25519"`);
  if (sig.signed !== SIGNED_FORM) refuse(`the signed form is ${JSON.stringify(sig.signed)}, expected "${SIGNED_FORM}"`);
  if (typeof sig.keyId !== 'string' || !/^[A-Za-z0-9._-]{1,32}$/.test(sig.keyId)) refuse('the signature names no key id');
  const signature = fromBase64url(sig.value, 64, 'the signature value');
  if (!isObject(answer.meta) || typeof answer.meta.asOf !== 'string') refuse('the answer has no meta.asOf');
  const { kind, subject } = kindAndSubject(answer, o.kind);
  const contract = typeof answer.contract === 'string' ? answer.contract : VERDICT_CONTRACT;
  const message = Buffer.from(canonical({ v: 1, kind, subject, verdict: answer.verdict, asOf: answer.meta.asOf, contract }), 'utf8');

  const publicKey = o.publicKey ?? (await keyFromUrl(o.keysUrl, sig.keyId));
  const raw = fromBase64url(publicKey, 32, 'the public key');
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
  if (!verify(null, message, key, signature)) refuse(`the signature does not match the verdict (key "${sig.keyId}", ${kind}, as of ${answer.meta.asOf}): the answer was changed, or another key signed it`);
  console.log(`verified: key "${sig.keyId}", ${kind}, decision ${String(answer.verdict.decision)}, as of ${answer.meta.asOf}`);
}

main().catch((err) => {
  console.log(`not verified: ${err instanceof Refused ? err.message : 'the check itself failed'}`);
  process.exitCode = 1;
});
