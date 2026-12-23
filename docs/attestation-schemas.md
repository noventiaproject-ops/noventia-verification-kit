# Noventia attestations on Solana

Noventia writes two kinds of attestation with the Solana Attestation Service (SAS), program `22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`, the same address on mainnet and devnet. Anyone can read them from the chain, and any program can read them inside its own transaction.

| | Verdict attestation | Passport fact attestation |
|---|---|---|
| Schema | `noventia-verdict`, version 1 | `noventia-holder`, `noventia-trader`, `noventia-builder`, version 1 |
| About | a token mint | one branch of one person's passport |
| Subject (the attestation's nonce) | the mint | the wallet the person chose |
| Who decides it exists | Noventia, for a token it checked | the person, for a branch they made public, on a wallet they picked |
| What is attested | `review` and `block`. An `allow` is not attested | a level of 1 to 5 in the branch |
| Which subjects | listed assets and the tokens that use a listed asset's name or ticker | any wallet the person links and picks |
| Lives | a review 1 day, a block 7 days | 30 days, renewed by the person |
| Personal data | none | none: no name, email, account id or other wallet |
| State on 23 December 2026 | format fixed, none issued | format fixed, tested on devnet 17 November 2026, none on mainnet |

**No attestation means nothing was said on chain about the subject.** For a token it does not mean allow.

A wallet address cannot be the subject of a verdict attestation.

## Addresses

Every address is a program derived address of the SAS program, so anyone can compute it:

| Account | Seeds |
|---|---|
| Credential | `"credential"`, the authority's address, the credential's name |
| Schema | `"schema"`, the credential, the schema's name, the version as one byte |
| Attestation | `"attestation"`, the credential, the schema, the subject |

Noventia's credential and schema addresses are published on noventia.xyz once they exist on a network. Take them from there.

## The account

An attestation account is 173 bytes plus its data:

| Bytes | Field |
|---|---|
| 0 | kind: 2 for an attestation |
| 1 to 32 | nonce: the subject |
| 33 to 64 | credential |
| 65 to 96 | schema |
| 97 to 100 | data length, u32 little endian |
| 101 onward | data |
| then 32 | signer: the key that issued it |
| then 8 | expiry, Unix seconds, i64 little endian |
| then 32 | token account (unused here) |

## `noventia-verdict`, version 1

All numbers little endian.

| Field | SAS type | Bytes | Meaning |
|---|---|---|---|
| `subjectKind` | U8 | 1 | 1: a token mint. No other value is written |
| `decision` | U8 | 1 | 2 review, 3 block. Value 1 (allow) has a place in the format and is not issued |
| `complete` | Bool | 1 | 0: a part of the chain was not read |
| `reasonsCut` | Bool | 1 | 1: a reason code did not fit; the full list is in the answer the hash names |
| `rules` | U16 | 2 | the version of the token check's rules |
| `contract` | U16 | 2 | the answer's contract: 1050 for 1.50 |
| `checkedAt` | I64 | 8 | Unix seconds: `meta.asOf` of the answer |
| `answerHash` | VecU8 | 4 + 32 | sha256 of the signed form of the answer (see verdict-format.md): the link to the full answer and its proofs |
| `reasons` | String | 4 + up to 120 | reason codes joined by commas, the heaviest first, for example `notOfficialMint,mintAuthority` |

So within the account: `decision` at byte 102, `complete` at 103, `checkedAt` at 109 to 116, the hash at 121 to 152, the reasons from 157.

A verdict attestation is closed when a later check of the token changes the verdict (to allow: closed, and nothing new is created), on a correction, or at its expiry.

## `noventia-holder`, `-trader`, `-builder`, version 1

15 bytes, little endian.

| Field | SAS type | Bytes | Meaning |
|---|---|---|---|
| `branch` | U8 | 1 | 1 Holder, 2 Trader, 3 Builder |
| `level` | U8 | 1 | 1 to 5, within this branch |
| `epBand` | U16 | 2 | the lower bound of the band the branch's points fall in: 0, 30, 50, 100, 200, 250, 400, 500, 600, 1,000, 1,500, 2,000, 3,000, 5,000 |
| `method` | U16 | 2 | the version of the branch rules |
| `readState` | U8 | 1 | 1 complete, 2 partial: some history was not read, so the points and the level are lower bounds |
| `issuedAt` | I64 | 8 | Unix seconds |

There is no total across branches and no single score. A program that wants a threshold writes its own rule over the branches it reads.

## Checking one

1. Take the credential and the schema from where Noventia publishes them.
2. Derive the attestation's address from the credential, the schema and the subject.
3. Read the account. None: no attestation. Check that the SAS program owns it, byte 0 is 2, and its credential, schema and nonce are the ones you derived from.
4. Check that the expiry is later than the chain's clock.
5. Read the data by the layout of its schema.
6. Optionally compare the signer with the issuing key Noventia publishes.

`read-attestation.mjs` does these steps.
