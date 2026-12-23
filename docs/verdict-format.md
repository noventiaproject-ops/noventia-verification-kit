# The verdict and its signature

Format `noventia.verdict.v1`. This page is the whole contract a verifier needs.

## The verdict

Every check answer of the Noventia API (a token, a wallet, a recipient of a transfer) carries a `verdict`:

```json
"verdict": {
  "decision": "review",
  "complete": true,
  "reasons": [
    {
      "code": "not_read.sender",
      "decision": "review",
      "messageCode": "verdict.recipient.add_your_wallet",
      "params": {},
      "text": "No sending wallet was given, so only the address was checked. Add your wallet to check this transfer in full.",
      "factIds": [],
      "proofs": []
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `decision` | `allow`, `review` or `block`: the heaviest decision among the reasons |
| `complete` | `false` when a part of the chain was not read; such a verdict is `review` or `block` |
| `reasons[].code` | a stable reason code |
| `reasons[].decision` | what this one reason asks for |
| `reasons[].messageCode`, `params`, `text` | the sentence for people: a stable code, its values, and the English text |
| `reasons[].factIds`, `proofs` | the chain facts the reason stands on: a transaction signature, or an account and the slot it was read at |

A verdict describes what public chain data showed under published rules. It makes no statement that something is free of risk.

## The signature

Beside the verdict, while Noventia publishes a key:

```json
"signature": {
  "alg": "ed25519",
  "keyId": "<key id>",
  "value": "<base64url signature, 86 characters>",
  "signed": "noventia.verdict.v1"
}
```

* `value`: the 64-byte ed25519 signature, base64url with no padding.
* `keyId`: the key that signed, as the key list names it.
* `signed`: the name of the signed form below.

### The key list

`GET https://core.noventia.app/v1/public/keys`:

```json
{ "keys": [ { "keyId": "<key id>", "alg": "ed25519", "publicKey": "<base64url, 32 bytes>" } ] }
```

An empty list means no answer is signed.

## What is signed

The UTF-8 bytes of the canonical JSON (RFC 8785, the JSON Canonicalization Scheme) of six fields:

```json
{ "v": 1, "kind": "<kind>", "subject": <subject>, "verdict": <the verdict as answered>, "asOf": "<meta.asOf>", "contract": "<contract>" }
```

| Answer | `kind` | `subject` | `contract` |
|---|---|---|---|
| `GET /v1/check/token/{mint}` | `token` | the answer's `mint` | the answer's `contract` |
| `GET /v1/check/wallet/{address}` | `wallet` | the answer's `address` | the answer's `contract` |
| `POST /v1/check/recipient` | `recipient` | the answer's `subject`: `{ "from", "to", "mint", "amount" }`, with `mint` and `amount` null when not given, and `from` null for a check with no sender | the answer's `contract` |
| `GET /v1/public/token/{mint}` | `token` | `subject.address` | `"1.49"` |
| `GET /v1/public/wallet/{address}` | `wallet` | `subject.address` | `"1.49"` |
| `POST /v1/public/recipient` | `recipient` | `subject` | the answer's `contract` |
| MCP `check_token`, `check_wallet`, `check_recipient` | as the public answers | in `structuredContent` | as the public answers |

The rule for `contract`: the answer's own `contract` field, or `"1.49"` when the answer has none.

### The canonical form

* Object members sorted by name at every depth, comparing names as UTF-16 code units. Arrays keep their order.
* No whitespace between tokens.
* Strings: `"` and `\` are escaped; controls below U+0020 are escaped as `\b`, `\t`, `\n`, `\f`, `\r` or `\u00hh` in lower case; every other character is written as it is.
* Numbers as JavaScript writes them (`4.5`, `0.002`, `1e+30`).
* `null`, `true`, `false` as they are.

## How to check an answer

1. Read the key list once over HTTPS and keep it. Read it again when an answer names a key id you do not hold, and about once a day.
2. Find the key whose `keyId` equals `signature.keyId`. An id you cannot find after one fresh read: the answer is not verified.
3. Check that `alg` is `ed25519` and `signed` is `noventia.verdict.v1`.
4. Rebuild the six fields from the answer exactly as you received it, by the table above.
5. Make their canonical JSON and take its UTF-8 bytes.
6. Verify the signature `value` over those bytes with the public key.
7. Look at `asOf`. A signature stays valid forever: it says what the chain showed at that moment and nothing about later. Decide how old an answer you accept.

`verify-verdict.mjs` does these steps. In Python, with the `cryptography` package:

```python
import base64, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def unb64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

answer = json.loads(answer_text)
signed = {
    "v": 1,
    "kind": "wallet",
    "subject": answer["subject"]["address"],
    "verdict": answer["verdict"],
    "asOf": answer["meta"]["asOf"],
    "contract": answer.get("contract", "1.49"),
}
message = json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
key = Ed25519PublicKey.from_public_bytes(unb64url("<base64url public key>"))
key.verify(unb64url(answer["signature"]["value"]), message)
```

`json.dumps` with `sort_keys` matches the canonical form for every value a verdict holds.
