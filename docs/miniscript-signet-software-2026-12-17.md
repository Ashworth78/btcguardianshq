# Software-key miniscript inheritance, both paths on Signet (17 December 2026)

> **BTCGuardiansHQ is an unaudited prototype.**
> This is a **Signet test only**, using Signet test coins and **fake, throwaway keys** made by Bitcoin Core for this run.
> It is **not for mainnet funds** until an independent outside review says so.

## What this proves

A timelocked inheritance wallet, built and signed with **plain Bitcoin Core v32.1 descriptor wallets and PSBTs**, behaves as designed on public Signet:

1. **The owner can spend at any time.** The owner path was spent and confirmed in the next block.
2. **The heir cannot spend early.** A fully signed heir transaction was refused by the network with `non-BIP68-final` while the coin had fewer than 6 confirmations.
3. **The heir can spend alone after the delay.** The **same signed heir transaction** was accepted and confirmed once the coin had 6 or more confirmations, with only the heir's signature.

Anyone can check all of this from the public transactions below.

## The policy

```
wsh(or_d(pk(OWNER/<0;1>/*),and_v(v:pkh(HEIR/<0;1>/*),older(6))))
```

- **Owner key (`OWNER`):** can spend at any time.
- **Heir key (`HEIR`):** can spend only after the coin has **6 confirmations** (`older(6)`, a relative timelock checked by the network under BIP-68).
- **6 blocks is for testing only.** A real inheritance setup would use a much longer delay, such as months.

The witness script revealed by each spend, decoded:

```
<OWNER_PUBKEY> OP_CHECKSIG OP_IFDUP OP_NOTIF
  OP_DUP OP_HASH160 <HASH160(HEIR_PUBKEY)> OP_EQUALVERIFY OP_CHECKSIGVERIFY
  OP_6 OP_CHECKSEQUENCEVERIFY
OP_ENDIF
```

This is exactly the compiled form of the policy above.

## The three transactions

| Step | Txid | Block | Block time (UTC) |
|---|---|---|---|
| Funding | [`5dd335fd…1d15e`](https://mempool.space/signet/tx/5dd335fd4cc18c21e7dcea09a1523c4467ed09631f2e1a465dd2bd588361d15e) | 335,603 | 2026-12-17 14:46:59 UTC |
| Owner spend (coin A) | [`bc0b6e4d…be328d`](https://mempool.space/signet/tx/bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d) | 335,604 | 2026-12-17 15:14:40 UTC |
| Heir spend (coin B) | [`fbf0cac5…51eff1`](https://mempool.space/signet/tx/fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1) | 335,610 | 2026-12-17 16:30:05 UTC |

Full txids:

```
Funding:     5dd335fd4cc18c21e7dcea09a1523c4467ed09631f2e1a465dd2bd588361d15e
Owner spend: bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d
Heir spend:  fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1
```

### Funding (block 335,603)

A Signet faucet payment with many outputs. Two of them pay the two test coins:

| Output | Role | Address | Amount |
|---|---|---|---|
| vout 16 | **Coin A**, owner path | `tb1qn0vuvdhhxtdptgsxapnj8jayjkk52zkn9xw7t0v4n9j4genlzkxq5hcdqr` | 2,433,418 sats (0.02433418 sBTC) |
| vout 15 | **Coin B**, heir path | `tb1q2pkz0q6xzlsh706vgs8j4eryxpqr0tpdw5yv9glm6fkuh6dr4lzsnzeh0m` | 2,433,418 sats (0.02433418 sBTC) |

Both are P2WSH outputs. The SHA-256 of each revealed witness script matches its output's script hash (see "How anyone can verify").

### Owner spend (block 335,604)

| Field | Value |
|---|---|
| Spends | funding vout **16** (coin A) |
| Input sequence | `4294967293` (`0xfffffffd`, the usual default; no relative timelock needed) |
| Witness items | **2**: owner signature, witness script |
| Fee | 182 sats |
| Outputs | vout 0: 89,818 sats to `tb1qeqat6h2xp5ayramg2lx32fh23eqk8hc2qnmn0d22rdk7rqtcfnkq9heqcc` · vout 1: 2,343,418 sats to `tb1q8e5e5yqk3c7l9k48u7shwqa9vhfe3hgu7wvx7sh86d6a3294g50sh7uu56` |

The 2-item witness shows the **owner branch** was used. It was confirmed in the block straight after funding, so there was no waiting period.

### Heir spend (block 335,610)

| Field | Value |
|---|---|
| Spends | funding vout **15** (coin B) |
| Input sequence | **6** (required by `older(6)`) |
| Witness items | **4**: heir signature, heir public key, empty item (owner branch not taken), witness script |
| Fee | 182 sats |
| Outputs | vout 0: 2,343,418 sats to `tb1q2yx83nr5pgvxjh309zqdr0nvzu75v90kg47qdzxfqw7he8kkadasq29fgv` · vout 1: 89,818 sats to `tb1qll06katu9ls08qwcny2mycaruja222n03k8awqh023gulzxqwcyq9de3ms` |

The 4-item witness shows the **heir branch** was used, signed by the heir key alone.

**Timing:** coin B was confirmed in block 335,603. The heir spend was confirmed in block 335,610, which is 7 blocks later, so the 6-block relative timelock was met.

## The early refusal (recorded during the test)

Before coin B reached 6 confirmations, the heir transaction was signed and checked with `testmempoolaccept`. The node replied:

```
"allowed": false
"reject-reason": "non-BIP68-final"
```

The txid in that reply was `fbf0cac5…51eff1`, the same transaction that was later confirmed in block 335,610.

**Please note:** a mempool refusal is not written to the blockchain, so this step rests on the test record rather than on public chain data. What anyone *can* check publicly is that the confirmed heir spend carries `sequence: 6` and was mined only after the delay. Wallets can finalise a signed transaction before the delay; it is the **network** that enforces the timelock.

## How the test was set up

- **Software:** Bitcoin Core **v32.1** descriptor wallets, Signet, PSBT version 0.
- **Keys:** fake keys made by Bitcoin Core for this test only. No real seed was used.
- **Two test wallets:**
  - one holding both fake private keys, used for the **owner path**;
  - one holding only the owner **public** key and the heir **private** key, used for the **heir path**.
- **Why two wallets:** in the regtest rehearsal, a wallet holding both keys always chose the owner branch, even after the timelock. The heir-only wallet makes the heir branch provable.
- **Before Signet:** the whole flow was rehearsed on private regtest first (owner path confirmed; heir path refused with `non-BIP68-final` at 2 and 5 confirmations, accepted at 6).

## How anyone can verify

Use your own Signet node, or the mempool.space Signet pages linked above.

**1. Fetch the transactions**

```
bitcoin-cli -signet getrawtransaction 5dd335fd4cc18c21e7dcea09a1523c4467ed09631f2e1a465dd2bd588361d15e true
```

```
bitcoin-cli -signet getrawtransaction bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d true
```

```
bitcoin-cli -signet getrawtransaction fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1 true
```

**2. Check the owner spend**

- Its input spends `5dd335fd…1d15e` vout **16**.
- `txinwitness` has **2** items.
- It is confirmed in block **335,604**.

**3. Check the heir spend**

- Its input spends `5dd335fd…1d15e` vout **15**.
- `txinwitness` has **4** items, and the third item is empty.
- The input `sequence` is **6**.
- It is confirmed in block **335,610**.

**4. Check the witness script is the policy**

The last witness item of each spend is the witness script. Decode it:

```
bitcoin-cli -signet decodescript "<LAST_WITNESS_ITEM_HEX>"
```

Expected assembly (with that coin's own keys):

```
<OWNER_PUBKEY> OP_CHECKSIG OP_IFDUP OP_NOTIF OP_DUP OP_HASH160 <HEIR_PUBKEY_HASH> OP_EQUALVERIFY OP_CHECKSIGVERIFY 6 OP_CSV OP_ENDIF
```

For the heir spend, also check that `HASH160` of the second witness item (the heir public key) equals the `<HEIR_PUBKEY_HASH>` in the script.

**5. Check the witness script matches the funded output**

The P2WSH output commits to `SHA256(witness script)`. Compare:

```
echo -n "<LAST_WITNESS_ITEM_HEX>" | xxd -r -p | sha256sum
```

| Coin | SHA-256 of witness script | Funded output scriptPubKey |
|---|---|---|
| Coin A (vout 16) | `9bd9c636f732da15a206e86723cba495ad450ad3299de5bd95996554667f158c` | `00209bd9c636f732da15a206e86723cba495ad450ad3299de5bd95996554667f158c` |
| Coin B (vout 15) | `506c27834617e17f3f4c440f2ae464304037ac2d7508c2a3fbd26dcbe9a3afc5` | `0020506c27834617e17f3f4c440f2ae464304037ac2d7508c2a3fbd26dcbe9a3afc5` |

(`0020` marks a P2WSH output.)

**6. Or check on mempool.space**

- Funding: https://mempool.space/signet/tx/5dd335fd4cc18c21e7dcea09a1523c4467ed09631f2e1a465dd2bd588361d15e
- Owner spend: https://mempool.space/signet/tx/bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d
- Heir spend: https://mempool.space/signet/tx/fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1

Open "Details" on each spend to see the witness items and the input sequence.

## Limits

- **Signet only**, with fake, throwaway keys and test coins.
- **Software keys only in this run.** The keys were held in Bitcoin Core software wallets. Signing on a separate offline signer is a planned next step, not part of this proof.
- **The early refusal is from the test record**, not from chain data (see above).
- **Short timelock.** `older(6)` is for testing only.
- **No outside audit yet.** BTCGuardiansHQ remains an unaudited prototype and is not for mainnet funds until independent outside review.

## Related write-ups

- [Miniscript heir path (Signet test, Plan 2)](miniscript-heir-path.md)
- [Earlier Signet tests with a vault.js seed in Liana](miniscript-signet-test.md)
- [Heir key held as a hash](heir-key-hash.md)

## Credits

BTCGuardiansHQ builds alongside hard-working prior art. Thank you to:

- [Liana](https://wizardsardine.com/liana/) by Wizardsardine, who pioneered timelocked miniscript inheritance wallets. This policy has the same shape as Liana's Simple inheritance.
- [Bitcoin Core](https://bitcoincore.org/), for miniscript, descriptor wallets and PSBT, which did all the work in this test.
- LearnBitcoin on [Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/a/133230/126964), for the split descriptor method used in the earlier heir tests, and for the reminder that watch-only xpubs and descriptors must stay private.
- [Sparrow Wallet](https://sparrowwallet.com/) and [Trezor](https://trezor.io/), used in earlier BTCGuardiansHQ tests.
- The [Tails](https://tails.net/) project, the offline system BTCGuardiansHQ is built around.
- [mempool.space](https://mempool.space/), for the public Signet explorer used to check these transactions.
- Community reviewers, including critical feedback, whose comments keep improving this work.
