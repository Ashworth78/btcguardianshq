# Project Status

> **Status:** Regtest, Signet and testnet only. Unaudited prototype. Not for real funds. `vault.js` refuses mainnet.

This table is the single source of truth for what works today and what does not. Update it in the same PR whenever capabilities change, and keep `README.md` and the landing site aligned with it.

| Feature | Status | Evidence | Outside review |
| --- | --- | --- | --- |
| Shamir `M-of-N` secret sharing (`vault.js create` / `reconstruct`) | Works on fake data | `vault/test/cli.test.cjs` (CI green; 301 tests in the full suite) | No |
| Share encryption (`Argon2id` + `AES-256-GCM` + AAD, KDF bounds) | Works on fake data | `vault/test/cli.test.cjs` | No |
| Offline workflow on Tails | Works on fake data | [docs/opsec.md](opsec.md), [docs/heir-runbook.md](heir-runbook.md) | No |
| Plain-English Heir Runbook | Works on fake data | [docs/heir-runbook.md](heir-runbook.md) | No |
| Miniscript timelocked heir path (`older()`) | Signet only | [docs/miniscript-heir-path.md](miniscript-heir-path.md), [docs/miniscript-signet-test.md](miniscript-signet-test.md) | No |
| Offline PSBT inspect & sign (`vault.js sign`) | Signet / testnet only | `vault/test/psbt.test.cjs`, [docs/multisig-signet-test.md](multisig-signet-test.md) | No |
| BIP32 key lookup in `vault.js sign` (`findKey` reads the PSBT's `bip32Derivation`; 1,000-index gap-limit fallback, `--gap-limit`) | Signet / testnet only | `vault/test/psbt.test.cjs` ([PR #34](https://github.com/Ashworth78/btcguardianshq/pull/34)) | No |
| Offline key exposure check (`vault.js exposure`, levels from draft BIP-362 by duncan0k; optional P2WSH `witness_script` inspection) | Signet / testnet only | `vault/test/exposure.test.cjs`, [docs/key-exposure.md](key-exposure.md) | No |
| Heir key held as a hash (`pkh()`) with a fresh heir index on every refresh (`vault.js heir-vault`) | Regtest / Signet / testnet only | `vault/test/heir.test.cjs`, `vault/test/heir-regtest.cjs` (25/25 checks, Bitcoin Core `v32.1.0`, private regtest), [docs/heir-key-hash.md](heir-key-hash.md) | No |
| Miniscript heir path repeat with Bitcoin Core v32.1 software keys (17 Dec 2026) | Signet only | [docs/miniscript-signet-software-2026-12-17.md](miniscript-signet-software-2026-12-17.md) (owner spend block 335,604, txid `bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d`; heir spend block 335,610, txid `fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1`) | No |
| Signing the miniscript heir path on a separate offline signer | Not yet | Software keys only so far; planned next step | No |
| 2-of-3 `wsh(sortedmulti)` multisig spend | Signet only | [docs/multisig-signet-test.md](multisig-signet-test.md) (Signet block 332,767, txid `2a8d00340b70815a993204dc392d799274336252525fb7fb190edb4fa049aa37`) | No |
| Offline hardware-wallet address verification (Trezor One Bitcoin-only v1.14.3 + Sparrow v2.5.7 on Tails) | Signet only | [docs/inheritance-model.md](inheritance-model.md) (single-sig + 2-of-3 `wsh(sortedmulti)` verified on device screen) | No |
| Private, LAN-only Mempool explorer | Local / private only | Blocks & transactions work; full address history needs an indexer (not set up yet). Never exposed to the internet. | No |
| Archival Bitcoin Core node proofs | Read-only proofs | [docs/Node-proofs.md](Node-proofs.md) | No |
| Long-horizon absolute timelock (`after()`) | Not yet | Documented in [docs/inheritance-model.md](inheritance-model.md); not yet tested | No |
| Multisig combined with miniscript heir path | Not yet | Multisig and heir path tested separately only | No |
| Multisig across separate physical hardware devices | Not yet | Planned | No |
| Change-output ownership check in `vault.js sign` | Not yet | Known limitation in [SECURITY.md](../SECURITY.md) and [REVIEW.md](../REVIEW.md) | No |
| Mainnet support | Refused | `vault.js` explicitly refuses mainnet until independent review | No |

Limits of the hashed heir key: it is not a post-quantum signature and adds none. The owner's raw public key is shown on every spend, and the heir's raw key is shown when the heir spends. Watch-only xpubs and descriptors must stay private (BIP-32 non-hardened derivation; caveat kindly flagged by LearnBitcoin on [Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/a/133230/126964)).

## Running the test suite

```bash
cd vault
npm ci
npm test
```

The live regtest checks need your own `bitcoind` and `bitcoin-cli`:

```bash
npm run test:regtest
```

See [README.md](../README.md) and [docs/inheritance-model.md](inheritance-model.md) for context.
