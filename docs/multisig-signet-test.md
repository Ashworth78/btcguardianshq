# 2-of-3 multisig spend (Signet test)

Status: tested on Signet only, with fake keys and test coins. Not audited. `vault.js` refuses mainnet.

## What was tested
A 2-of-3 `wsh(sortedmulti)` wallet, with three separate test keys (signers A, B, C), made with `vault.js xpub` on the BIP48 path `m/48'/1'/0'/2'`. Fingerprints: A `4a270ac2`, B `648a90aa`, C `6e2aea91`.

## Steps
1. Bitcoin Core built the PSBT in a watch-only wallet (`bgh-multisig`).
2. On an offline Tails session, `vault.js sign` showed the inputs, outputs and fee, then signed with signer A. It then signed a second copy with signer B. Each signer used its own shares and passphrase.
3. Only the two signed PSBTs went to a USB stick. No share files.
4. On the online computer, Bitcoin Core ran `combinepsbt`, `finalizepsbt` (complete: true), `testmempoolaccept` (allowed: true) and `sendrawtransaction`.

## Result
- Txid: `2a8d00340b70815a993204dc392d799274336252525fb7fb190edb4fa049aa37`
- Broadcast 27 Nov 2026 about 22:45 London time. Confirmed in Signet block 332,767 at 22:49.
- Input 877,081 sats, 800,000 sats back to the wallet, 76,679 sats change, fee 402 sats, 201 vbytes.
- mempool.space (Signet) labels the input "Multisig 2 of 3".

## Limits (read these)
- Fake keys and test coins only. Signet only.
- Signers A and B signed in the same offline Tails session, so this does **not** show separate devices or people.
- No timelock and no heir path. Multisig and the miniscript heir path have been tested **separately**, not together.
- `vault.js sign` shows the outputs but does not yet check that change belongs to your own wallet. Check the amounts yourself.
- Not independently reviewed.

Related: [miniscript heir path](miniscript-heir-path.md), [README](../README.md).
