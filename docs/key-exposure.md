# Key exposure check

> Prototype warning: vault.js has not been audited. Signet and testnet only. Fake data only.

`node vault.js exposure` is **read-only and offline**. It makes no network calls, needs no private keys and writes nothing. It tells you, for each output, whether the public key is already visible on the chain. It reduces quantum exposure by showing where to look. It does not make any coin immune, and Bitcoin has no quantum-resistant signatures today.

## Prior art: draft BIP-362

The four levels, the fail-closed rule and the advice lines come from the draft **BIP-362, "Output Public Key Exposure Classification"** (version 0.8.1, by duncan0k; [bitcoin/bips#2294](https://github.com/bitcoin/bips/pull/2294); reference code and vectors at [duncan0k/pubkey-exposure-classification](https://github.com/duncan0k/pubkey-exposure-classification)). It is a **draft**: not merged, not a standard, and it may change. vault.js implements the subset below and is checked against the reference's script-level vectors.

Thank you to **LearnBitcoin** on Bitcoin Stack Exchange for a careful answer on how a timelocked P2WSH heir path is classified, including the BIP-32 caveat that levels read from the chain cannot see a leaked descriptor or xpub ([answer](https://bitcoin.stackexchange.com/a/133230/126964)).

| Level | Action key | When (as vault.js applies it) |
| --- | --- | --- |
| `EXPOSED_AT_REST` | `MIGRATE` | P2PK, bare multisig, Taproot (the output key is the key); or P2PKH / P2WPKH / P2SH / P2WSH with `spent_before: true` |
| `EXPOSED_ON_SPEND` | `SWEEP_WHEN_SPENDING` | A hash type (or P2MR) with `history_complete: true` and no spend |
| `NOT_EXPOSED` | `NONE` | Never reported: no output type qualifies today |
| `UNDETERMINED` | `MIGRATE` | Missing history, no valid key in a key output, or an unknown script type |

**Fail closed.** A never-spent hash address is only `EXPOSED_ON_SPEND` when you say the history is complete, because its key may be public elsewhere (for example in a P2PK output). Without that, it is `UNDETERMINED`. Missing data never gives a safer level.

## What it does not do

- It does not look anything up. You supply the spend history, for example from your own full node. `history_complete: true` means *you* checked every confirmed transaction through a chosen block.
- Levels use confirmed chain data only. A key shared as an xpub, or seen in an unconfirmed transaction or on a fork, is not counted. As draft BIP-362 notes, anyone holding the descriptor can rebuild the script and its keys, so keep watch-only xpubs and descriptors private and offline.
- It reads a P2WSH script only if you give it as `witness_script` (hex, checked against the output). Then it adds one line saying how many raw keys the script shows on any spend and how many keys it holds only as a hash ([heir-key-hash.md](heir-key-hash.md)). The level does not change.
- It does not read revealed scripts or leaves from the chain, so it cannot find outputs that BIP-362's "derived" rule would flag from another transaction's published key or script. Where it matters, the answer stays `UNDETERMINED` unless you say the history is complete.
- A Taproot output with no usable key-path key still counts as `EXPOSED_AT_REST`, as in BIP-362.
- Descriptor checksums are accepted but not verified.

## Input

```json
{
  "history_complete": false,
  "outputs": [
    { "label": "old coin", "script": "21026ba3...ac", "amount_sats": 50000 },
    { "address": "tb1q...", "spent_before": true },
    { "address": "tb1q...", "spent_before": false, "history_complete": true, "times_funded": 3 }
  ]
}
```

A bare list `[...]` also works. Each entry has exactly one of `address` (signet/testnet) or `script` (scriptPubKey hex). Optional: `spent_before` (true or false), `history_complete` (per entry, or once for the file), `times_funded`, `amount_sats`, `label`. Unknown fields are refused. Any mainnet-style address (`bc1...`, `1...`, `3...`) stops the whole run.

## Commands

```bash
# From a list of outputs
node vault.js exposure --input outputs.json

# You checked every confirmed transaction: applies to entries with no own history_complete
node vault.js exposure --input outputs.json --history-complete

# Public descriptor (tpub only). Types: wpkh(), pkh(), sh(wpkh()), tr(KEY), pk()
node vault.js exposure --descriptor "wpkh([fp/84h/1h/0h]tpub.../<0;1>/*)" --count 20

# A bare tpub, with a type (default wpkh)
node vault.js exposure --descriptor tpub... --type tr

# Descriptor plus input: input outputs that match get their path shown
node vault.js exposure --descriptor "wpkh(...)" --input outputs.json

# From vault shares (asks for the passphrase; shows public data only)
node vault.js exposure share-1.json share-3.json share-5.json
```

`--count N` is how many addresses to derive per chain (default 20, up to 1000). `xpub`, `ypub` and `zpub` keys and `--network mainnet` are refused. A private key (`tprv...`) is refused and not printed.

## Example (Signet, throwaway keys)

```
  #0 EXPOSED_AT_REST (MIGRATE)
       P2PK  (script 21026ba36f35dfb3979ab761...)  "old P2PK"  50000 sats
       the public key is in the output
  #3 EXPOSED_ON_SPEND (SWEEP_WHEN_SPENDING)
       P2WPKH  tb1qfjzk0kjrwyecrkngvm2x783rz8utxxchcgfrwm  "never spent"  75000 sats
       hash only; nothing found that shows its key, and you say every confirmed transaction was checked
  #5 UNDETERMINED (MIGRATE)
       P2WPKH  tb1q2r7v422gsjl4lw99jvasqmm65qc3dqeq02luml  "no history"
       no spend history given
```

## Tests

`vault/test/exposure.test.cjs` covers the script-level vectors from the BIP-362 reference, Signet vectors for each output type, the fail-closed cases, descriptor derivation checked against an independent derivation, mainnet and private-key refusal, and that the command reads only.
