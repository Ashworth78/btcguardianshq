# Verify Pack #001: Offline Tails 2-of-3 Signet PSBT Verification

> **Signet only. Unaudited prototype. Functional testing, not a formal audit.**
> Web version: https://btcguardianshq.info/verify-pack-001.html

3 December 2026. An independent functional test of signing a 2-of-3 P2WSH multisig spend offline on Tails with a Trezor One and Sparrow Wallet, using throwaway test keys and Signet coins with no value.

## Verdict

End-to-end 2-of-3 signing and broadcast succeeded on Signet. Trezor One clear signing passed. Three reproducible Sparrow v2.5.7 observations are listed below. No public servers were used: the PSBT and broadcast went through a self-hosted Bitcoin Core Signet node, and all signing happened on Tails with the network off.

## Environment and scope

| Item | Detail |
|---|---|
| Network | Bitcoin Signet only |
| Hardware signer | Trezor One, official Bitcoin-only firmware v1.14.3 (throwaway test seed) |
| Coordinator | Sparrow Wallet v2.5.7 (signature verified on Tails) |
| Signing OS | Tails, offline for every key and PSBT signing step |
| Node and broadcast | Self-hosted Bitcoin Core Signet node, watch-only descriptor wallet |
| Policy | 2-of-3 native SegWit (P2WSH, sortedmulti) |

## Flow

1. Sparrow on offline Tails exports the public descriptor.
2. The Signet node imports it (`importdescriptors`) into a watch-only wallet, which is funded.
3. The node builds the unsigned PSBT (`walletcreatefundedpsbt`, 49,708 sats out, 292 sats fee).
4. The PSBT moves to Tails by USB. Tails is confirmed offline before the Trezor is connected.
5. The Trezor One shows amount, destination, total, fee and 2 sat/vB, and signs once confirmed. A second test cosigner completes 2 of 3.
6. The finalized transaction returns by USB and is broadcast with `sendrawtransaction` on Signet.

## Findings

| # | Component | Status | Observation |
|---|---|---|---|
| 1 | Trezor One v1.14.3 | Pass | While offline on Tails, the device signed a 2-of-3 P2WSH Signet PSBT from Sparrow v2.5.7. The screen clearly showed 0.00049708 TEST, the full destination address, the 0.0005 TEST total, the 0.00000292 TEST fee and the 2 sat/vB rate before confirmation. |
| 2 | Sparrow v2.5.7 | Medium | With a 2-of-3 P2WSH wallet holding one hardware wallet and two software (hot) test seeds, opening an unsigned PSBT and clicking Sign signed immediately with both software keys. Sparrow completed the transaction without prompting the connected hardware wallet or offering a choice of cosigners. Converting one software cosigner to watch-only restored the hardware prompt. |
| 3 | Sparrow v2.5.7 | Medium | Replacing a software cosigner via Replace, then tpub / watch-only wallet, cleared the master fingerprint field to 00000000 while keeping the derivation path and tpub. Apply stayed enabled, which could break PSBT origin matching if the real fingerprint is not re-entered. |
| 4 | Sparrow v2.5.7 on Tails | Low | Over Tor on Tails, two public Signet Electrum servers timed out or refused connections, and the locked Use Proxy switch looked faint. Building the PSBT on a self-hosted Signet node avoided public servers. |

Observations 2 to 4 are the three Sparrow UX findings. They are shared in good faith, on specific versions, with respect for the Sparrow and Trezor teams.

## On-chain Signet proof

- Funding: [`93f7b449b2ffb850c2b482c372354569e3df90f0d21bf562f2ca15c3781b653b`](https://mempool.space/signet/tx/93f7b449b2ffb850c2b482c372354569e3df90f0d21bf562f2ca15c3781b653b) (Signet block 333,555, 165 sats fee, about 1 sat/vB)
- Hardware-signed 2-of-3 spend: [`e20f53dd3452bf89a5e5cf7ac984752e8179aacb385dec05dbfa8a2fbbbb87ca`](https://mempool.space/signet/tx/e20f53dd3452bf89a5e5cf7ac984752e8179aacb385dec05dbfa8a2fbbbb87ca) (Signet block 333,579, 292 sats fee, about 2 sat/vB)

## Credit

Sparrow Wallet, Trezor, Liana, Bitcoin Core and Tails are hard-working open-source prior art that BTCGuardiansHQ builds alongside. This is an independent Signet-only functional test with throwaway keys. It is not a cryptographic audit, and BTCGuardiansHQ is an unaudited prototype.

**Request a Verify Pack:** [btcguardianshq@proton.me](mailto:btcguardianshq@proton.me?subject=Verify%20Pack%20request)
