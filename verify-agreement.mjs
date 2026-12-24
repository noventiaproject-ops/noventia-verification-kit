#!/usr/bin/env node
/**
 * Checks a Noventia agreement on your own machine (docs/agreement-format.md). Node 20 or later, no dependency.
 *
 *   node verify-agreement.mjs noventia-agreement-00010203.json
 *   node verify-agreement.mjs - < file.json
 *   node verify-agreement.mjs file.json --rpc https://your.devnet.server     another Solana devnet server
 *   node verify-agreement.mjs file.json --most 400                          open more of a busy vault's transactions (40)
 *   node verify-agreement.mjs file.json --json                               the result as JSON
 *
 * The file is the one either side downloads from the agreement's page. It is read here and sent nowhere; a Solana devnet
 * server is asked for the payment. No Noventia server is asked for anything.
 *
 * Exit 0: every check passed and the payment reached the payee. Exit 1: a check failed, or it is not paid.
 * Exit 2: nothing failed, and something could not be read.
 */
import { readFileSync } from 'node:fs';

import { DEVNET_SERVERS, HIDDEN, NotAnAgreement, checkAgreement, devnet, readRecord, tokenName, when } from './agreement.mjs';

const args = process.argv.slice(2);
const option = (name) => { const i = args.indexOf(name); return i < 0 ? null : args.splice(i, 2)[1] ?? ''; };
const rpcUrl = option('--rpc');
const mostText = option('--most');
const most = mostText === null ? undefined : Number(mostText);
const json = args.includes('--json');
const [file] = args.filter((a) => a !== '--json');
if (!file || (most !== undefined && !(Number.isInteger(most) && most > 0 && most <= 10000))) {
  console.error('usage: node verify-agreement.mjs <file.json | -> [--rpc <devnet server>] [--most <1 to 10000>] [--json]');
  process.exit(1);
}

let record;
try {
  record = readRecord(readFileSync(file === '-' ? 0 : file, 'utf8'));
} catch (e) {
  console.error(e instanceof NotAnAgreement ? e.message : `The file could not be read: ${e.message}`);
  process.exit(1);
}

const result = await checkAgreement(record, { rpc: devnet(rpcUrl ? [rpcUrl] : DEVNET_SERVERS), most });
if (json) console.log(JSON.stringify(result, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
else {
  const { facts, hash, checks, payment, summary } = result;
  // The file is someone else's text: control characters could move the cursor of the terminal, so they are written out.
  const plain = (s) => s.replace(HIDDEN, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
  console.log(`\n${summary.line}\n`);
  for (const c of checks) console.log(`${{ passed: 'PASSED ', failed: 'FAILED ', unread: 'NOT READ' }[c.status].padEnd(9)} ${c.title}: ${plain(c.detail)}`);
  if (facts) {
    console.log(`\nPayer:  ${facts.payer}\nPayee:  ${facts.payee}\nAmount: ${facts.amount} ${facts.mint ? `${tokenName(facts.mint) ?? 'of token'} (${facts.mint})` : 'test SOL'}, Solana devnet\nDue:    ${when(facts.due)}\nHash:   ${hash}`);
    if (record.terms !== null) console.log(`Terms:\n${plain(record.terms).split('\n').map((l) => `  ${l}`).join('\n')}`);
  }
  for (const [what, s] of [['Payment', payment.transaction], ['Close of the vault', payment.closing]]) if (s) console.log(`${what}: https://explorer.solana.com/tx/${s}?cluster=devnet`);
  if (payment.server) console.log(`Read from: ${payment.server}`);
  if (['payer', 'payee'].every((s) => checks.find((c) => c.code === `${s}_signature`)?.status === 'passed')) console.log('\nThe signatures show that the holders of these two addresses signed. Who they are is for you to confirm with them.');
}
process.exitCode = { passed: 0, failed: 1, not_signed: 1, not_paid: 1, no_payment: 2, unread: 2 }[result.summary.status];
