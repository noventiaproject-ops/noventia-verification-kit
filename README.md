# Noventia verification kit

Check what Noventia says without trusting Noventia's servers. This kit holds the open formats of Noventia's agreements, verdicts and attestations, and small scripts that check them on your own machine.

* **An agreement between two wallets.** Both sign one text, and the payment on Solana carries its hash. `verify-agreement.mjs` checks both signatures, the hash and the payment from the file either side downloads.
* **A signed verdict.** Every verdict of the Noventia check API (allow, review or block, with its reasons) can carry an ed25519 signature. `verify-verdict.mjs` checks that an answer you hold is exactly what Noventia signed.
* **An attestation on Solana.** A verdict about a token, or a fact of a person's passport, can be written to Solana with the Solana Attestation Service. `read-attestation.mjs` reads it straight from the chain, with no call to Noventia.

Node 20 or later. No dependencies, nothing to install.

## Where things stand

| | State |
|---|---|
| Agreements | version 1, Solana devnet, in testing on 23 December 2026 |
| Verdict format | in use: every check answer of the public API carries a verdict |
| Signed verdicts | the format and the check are fixed. No signing key was published on 23 December 2026: `GET https://core.noventia.app/v1/public/keys` answers `{ "keys": [] }`, and answers carry no signature until a key is listed there |
| Verdict attestations | the format is fixed; none is issued on any network yet |
| Passport fact attestations | the format is fixed; a test on Solana devnet ran on 17 November 2026; none is issued on mainnet |

A signing key that goes live is published at `GET https://core.noventia.app/v1/public/keys`, an attestation address on noventia.xyz. Take them from there: a key or an address that comes with the answer you are checking proves nothing.

## Check an agreement

Download the agreement file from the agreement's page, then:

```
node verify-agreement.mjs noventia-agreement-00010203.json
```

A file proves nothing by itself: anyone can write one. The result of the check is what counts. Take the address of this kit from noventia.xyz and not from an agreement file. A file can carry an explanation or an address next to the agreement; neither is part of what was signed.

Each check ends as `PASSED`, `FAILED` or `NOT READ`. A check that could not be made is `NOT READ`, and nothing counts as passed because of it. A payment that a vault still holds, or that was cancelled, is not paid.

It reads payments in SOL and in classic SPL tokens, sent directly or through a Noventia vault. The payment comes from a Solana devnet server, and no Noventia server is asked for anything. `--rpc <url>` takes a Solana devnet server of your choice. The file holds the full terms, so give it to people who may read them. The format is in [docs/agreement-format.md](docs/agreement-format.md).

| Option | What it does |
|---|---|
| `--rpc <url>` | asks this Solana devnet server for the payment |
| `--most <number>` | how many later transactions that name the vault are opened, from 1 to 10000. The default is 40. Raise it when the answer says that more of them exist |
| `--json` | prints the result as JSON |
| `-` in place of the file | reads the file from standard input |

| Exit code | Meaning |
|---|---|
| 0 | every check passed and the payment reached the payee |
| 1 | a check failed, a signature is missing, it is not paid, or the file could not be read as an agreement |
| 2 | nothing failed, and a part could not be read or no payment was found |

## Check a signed verdict

Save the answer exactly as you received it, then:

```
node verify-verdict.mjs answer.json
```

It reads the published keys, finds the key named in `signature.keyId`, rebuilds the signed form and checks the signature. It prints `verified` and exits 0, or prints the reason and exits 1.

```
node verify-verdict.mjs answer.json --public-key <base64url key>   # a key you already keep
curl -s <answer url> | node verify-verdict.mjs -                    # from standard input
```

A signature says that Noventia gave this verdict about this subject at the time in `meta.asOf`, and that nothing in it changed since. It says nothing about what happened on chain after that time. The format is in [docs/verdict-format.md](docs/verdict-format.md).

## Read an attestation

```
node read-attestation.mjs <mint or wallet> --credential <address> --schema <address> [--rpc <url>] [--json]
```

It derives the attestation's address from the credential, the schema and the subject, reads the account from a Solana node (the public mainnet node unless you give `--rpc`), and checks that the attestation service owns it, that it names this credential, schema and subject, and that it has not expired. Then it decodes the data.

No account at that address means no attestation under that credential and schema. For a verdict it does not mean allow: Noventia attests review and block, and says nothing on chain about an allow. The layouts are in [docs/attestation-schemas.md](docs/attestation-schemas.md).

## Check the kit itself

```
node selftest.mjs          # no network
node selftest.mjs --live   # also one read of Solana devnet
node selftest-agreement.mjs
```

The self test derives the real devnet addresses of the 17 November test, verifies a verdict signed in the documented form with a key it makes, refuses the same answer with any field changed, and reads both data layouts back.

## What this kit does not do

* It does not judge a token or a wallet. A verdict is Noventia's reading of public chain facts by published rules, at one moment.
* It does not tell you who the two people of an agreement are. The signatures show that the holders of two addresses signed.
* It holds no signing key and no attestation address of Noventia's. The two vault programs in `agreement.mjs` run on devnet and are upgradeable; their source is at https://github.com/noventiaproject-ops/protected-transfer.
* It sends nothing anywhere except the reads you ask for: the key list, and a Solana server.

## Questions

A check that gives a wrong answer is a bug we want to hear about: support@noventia.xyz.

## License

MIT. See [LICENSE](LICENSE).
