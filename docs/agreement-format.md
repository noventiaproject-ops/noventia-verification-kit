# Agreement format, version 1

An agreement is a text that two wallets sign, with a payment on Solana that carries the hash of that text. Version 1 is for Solana **devnet**: test money, no value.

## The file

```json
{ "format": "noventia-agreement", "version": 1, "agreement": { "text": "…", "terms": "…", "salt": "…", "payer": { "address": "…", "signature": "…", "statement": null }, "payee": { … }, "payment": { "signature": "…" }, … } }
```

The kit takes these fields:

| Field | Use |
|---|---|
| `text` | the text both sides signed |
| `terms`, `salt` | rebuild the hash of the terms |
| `payer.signature`, `payee.signature` | ed25519 over the UTF-8 bytes of `text`, base58, 64 bytes |
| `payer.statement`, `payee.statement` | `statement`, `at`, `signature`: "done" or "not done" from one side; may be null |
| `payment.signature` | where to look for the payment. With none, the payer's latest transactions are searched for the hash |

The addresses, the amount and the dates are taken from `text`, because that is what was signed.

A file can repeat them beside the text: `id`, `version`, `network`, `hash`, `termsHash`, `signBy`, `dueAt`, `amount`, `payer.address`, `payee.address` and the text of a statement. `amount.currency` is `SOL` or `token`, and for a token `amount.mint` is the address in the text. The kit compares them with the signed text, and a file where one of them differs does not pass. A field that is not there is not compared.

Whether it was paid is read from the chain, whatever `state` and `payment.state` say. A file where one of them is `held`, `paid`, `cancelled`, `reclaimed` or `completed` has to name the transaction in `payment.signature`: without it the file does not pass, also when the chain holds a payment for the hash. The check says what it found.

A file proves nothing by itself: anyone can write one. What was signed is `text`, by both sides, and a statement, by the side that gave it. Everything else in the file, such as an explanation in `howToCheck`, can be changed by whoever passes the file on. Take the address of this kit from noventia.xyz and not from the file.

## The text

Thirteen lines joined by one line feed, none at the end:

```
Noventia agreement v1
Network: solana-devnet
Agreement: <32 lowercase hex>
Payer: <address>
Payee: <address>
Amount: <decimal>
Currency: <SOL | token <mint address>>
Base units: <integer>
Due: <YYYY-MM-DDTHH:MM:SSZ>
Sign by: <YYYY-MM-DDTHH:MM:SSZ>
Terms hash: <64 lowercase hex>
Salt: <32 lowercase hex>
The hash of this text is written to the blockchain with the payment and stays there permanently. The terms themselves are not written.
```

- `Terms hash` = SHA-256 of `salt`, one line feed, `terms` (UTF-8), as lowercase hex.
- The terms are 1 to 2,000 code points in Unicode NFC with line feeds as the line breaks. When an agreement is made, these characters are refused: U+0000 to U+0009, U+000B to U+001F, U+007F to U+009F, U+061C, U+200E, U+200F, U+202A to U+202E, U+2028, U+2029, U+2066 to U+2069, U+FEFF and half a surrogate pair. A file can hold anything, so whoever shows the terms writes hidden characters out.
- The agreement hash = SHA-256 of the text (UTF-8), as lowercase hex.

## A statement

```
Noventia agreement v1 statement
Agreement hash: <64 lowercase hex>
Statement: <done | not done>
By: <address>
At: <YYYY-MM-DDTHH:MM:SSZ>
```

Signed the same way by the address in `By`. A statement is a word of one side. It does not move money.

## The payment

One finalized, successful transaction whose instructions hold, at the top level, exactly one Memo (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) with no accounts and the agreement hash as its 64 characters, and one of:

- **direct, SOL**: a System Program transfer from payer to payee of exactly `Base units`;
- **direct, token**: a `TransferChecked` of the classic SPL Token program (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`) of exactly `Base units` of the mint in the text, out of a token account the payer owns, signed by the payer, into a token account the payee owns;
- **vault**: a create of the SOL vault program (`98nkVrG2a1agCdsSVQxGjJDZsn5kVrjU7paHbUrkpR5D`) or, for a token, of the token vault program (`8F9a5e1k4VsgUtiT43ZbdrvrRL3Rb8ptumqmqE2aomVo`), with the payer as sender, the payee as recipient, the mint in the text and exactly `Base units`. The Memo is in this transaction, and the release that pays the payee is a later one.

The owners of token accounts are read from the token balances that a Solana server gives with the transaction. For a token, `Amount` must be `Base units` divided by 10 to the power of the mint's decimals as the chain has them. A payment by another key, with a permission of the payer, is not covered by version 1: the text does not name that key.

Other instructions, such as those a wallet adds, change nothing.

It counts as **paid** when the direct transfer succeeded and the balance of the payee grew by at least the amount in that transaction, or when the vault was released. A release pays the payee named at the create; if the payee's balance did not grow in it, the payee must have signed the same transaction, which means that the payee moved the amount on at once. A vault that is held, cancelled or taken back is not paid. A vault address can be used again after a close, so the end of a vault is the earliest close after its own create.

## What the check shows, and what it does not

It shows that the holders of two addresses signed one text, and what the chain says about its payment. It does not show who the two are, whether the work was done, or when they signed: the times of the signatures are not in what was signed.

The vault programs run on devnet and are upgradeable. The answer about the payment is as good as the Solana server you ask: give your own with `--rpc`.

Test vectors: [agreement-vectors.json](agreement-vectors.json), made with the published test keys of RFC 8032, section 7.1.
