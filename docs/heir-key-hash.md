# Heir key as a hash, fresh index on every refresh

> Prototype warning: vault.js has not been audited. Regtest, Signet and testnet only. Fake data only.

`node vault.js heir-vault` is **read-only and offline**. It takes public keys only, makes no network calls, and writes nothing. It builds the inheritance script for an "owner at any time, heir after a delay" vault, with two habits that keep the heir key out of view for longer:

1. **The heir key is held as a hash** (miniscript `pkh()`), not as a raw public key.
2. **Every refresh moves to a new index**, so a new heir key (and a new hash) is used each cycle.

## Prior art

Decaying-timelock miniscript wallets were pioneered by **Liana** (Wizardsardine), and this follows the same idea in a small, offline-first tool. The draft **BIP-362** (Output Public Key Exposure Classification, by duncan0k; a draft, not merged, not a standard) is the prior art for looking at where keys are visible; `vault.js exposure` uses its levels. **Bitcoin Core** (`v32.1.0`) and its miniscript compiler were used on private regtest to check the descriptors independently, offline on **Tails**.

Thank you to **LearnBitcoin** on Bitcoin Stack Exchange for a critical regtest review of `pk()` versus `pkh()` heir branches, fresh-index refreshes, and the BIP-32 xpub-privacy caveat ([answer](https://bitcoin.stackexchange.com/a/133230/126964)).

## Policy

```
or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N)))
```

Descriptor (Bitcoin Core): `wsh(or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N))))`. The script is:

```
<OWNER> CHECKSIG IFDUP NOTIF DUP HASH160 <hash160(HEIR)> EQUALVERIFY CHECKSIGVERIFY <N> CHECKSEQUENCEVERIFY ENDIF
```

`older(N)` counts blocks (1 to 65535). The earlier [miniscript heir path write-up](miniscript-heir-path.md) uses the same shape.

## Use

```bash
node vault.js heir-vault --network regtest \
  --owner-key "[fp/48h/1h/0h/2h]tpub..." --heir-key "[fp/48h/1h/0h/2h]tpub..." \
  --older 144 --refresh-index 0
```

- `--owner-key`, `--heir-key`: public `tpub` keys (an optional `[fingerprint/path]` in front). The heir shares only the tpub. Private keys and mainnet-style keys are refused.
- `--refresh-index I`: the index of the vault you hold now (default 0). Owner and heir keys are both taken at `/0/I`.
- The output shows the **current** vault and the **fresh vault for the next refresh** (index `I+1`). To refresh, spend the current vault to the fresh address, and use `--refresh-index I+1` next time. Never send a refresh back to an index already used.
- `--json` prints the same data as JSON. `--network` is `regtest` (default for testing), `signet` or `testnet`. Mainnet is refused.

Signing the refresh uses the existing `vault.js sign` flow on the owner key (`m/48'/1'/0'/2'/0/I`), which already finds P2WSH keys by the hash or the raw key in the script.

## What this protects

- A P2WSH spend shows the **whole witnessScript**. When the owner refreshes, the script shows `HASH160(HEIR)`, **not** the heir's public key. The heir's raw key stays off the chain during owner refreshes, and while the vault sits there.
- Because each refresh uses a **new index**, the heir key and the heir hash are not used twice. Nothing from one cycle can be matched to the next from the heir side.
- The raw owner key, the heir hash and the vault address all differ from one cycle to the next.

## What this does not do

- The **owner's** raw public key is shown on every spend, owner path or heir path.
- When the **heir** path is used, the heir's raw key is shown then (it has to be, to sign).
- Whoever has the heir tpub can derive every heir key. Treat the tpub as private to the people who need it.
- **BIP-32 xpub privacy.** The child keys used here are not hardened. BIP-32 warns that a parent extended public key, together with any non-hardened child private key derived from it, is equivalent to the parent extended private key. So a published child key is harmless to its siblings only while the parent xpub or descriptor stays private. Keep watch-only xpubs and descriptors private and offline. (Caveat kindly flagged by LearnBitcoin.)
- LearnBitcoin also pointed out that refreshing **back to the same address**, or leaving other coins at it, makes those outputs `EXPOSED_AT_REST` once the spend confirms, because the owner's key is then public. Always refresh to the fresh index.
- A hash is not a post-quantum signature. Bitcoin has no quantum-resistant signatures today, and this adds none. It keeps one key out of view for longer. It is an unaudited prototype.
- The descriptors printed by the command name the heir key, because Bitcoin Core needs it to build the script. That is only on your screen, not on the chain.

## Exposure check

`vault.js exposure` accepts an optional `witness_script` (hex) on an entry. It must hash to the P2WSH output, or the run stops. The report then adds one line: how many raw public keys that script shows on any spend, and how many keys it holds only as a hash. The level itself is unchanged: it still comes from the output type and the history you supply, as in BIP-362.

## Tested

- `test/heir.test.cjs`: script bytes, hash instead of raw key, distinct keys, hashes and addresses per refresh, mainnet and private-key refusals, the exposure line. Fake data only.
- The full unit suite (`npm test` in `vault/`) passes 301/301.
- `test/heir-regtest.cjs` (run with `npm run test:regtest`, needs your own `bitcoind` and `bitcoin-cli`): starts a private regtest node with no peers. All 25 checks pass: Bitcoin Core builds the same addresses from the descriptors, funds a vault, refreshes it to the fresh index, shows that the raw heir key is not in the refresh transaction, and spends as the heir after the delay. It also shows that the previous heir key cannot spend the fresh vault.
