# Project Status

> **Status:** Signet and testnet only. Unaudited prototype. Not for real funds. `vault.js` refuses mainnet.

This table is the single source of truth for what works today and what does not. Update it in the same PR whenever capabilities change, and keep `README.md` and the landing site aligned with it.

| Feature | Status | Evidence | Outside review |
| --- | --- | --- | --- |
| Shamir `M-of-N` secret sharing (`vault.js create` / `recover`) | Works on fake data | `vault/test/cli.test.cjs` (CI green, 107 tests) | No |
| Share encryption (`Argon2id` + `AES-256-GCM` + AAD, KDF bounds) | Works on fake data | `vault/test/cli.test.cjs` | No |
| Offline workflow on Tails | Works on fake data | [docs/opsec.md](opsec.md), [docs/heir-runbook.md](heir-runbook.md) | No |
| Plain-English Heir Runbook | Works on fake data | [docs/heir-runbook.md](heir-runbook.md) | No |
| Miniscript timelocked heir path (`older()`) | Signet only | [docs/miniscript-heir-path.md](miniscript-heir-path.md), [docs/miniscript-signet-test.md](miniscript-signet-test.md) | No |
| Offline PSBT inspect & sign (`vault.js sign`) | Signet / testnet only | `vault/test/psbt.test.cjs`, [docs/multisig-signet-test.md](multisig-signet-test.md) | No |
| 2-of-3 `wsh(sortedmulti)` multisig spend | Signet only | [docs/multisig-signet-test.md](multisig-signet-test.md) (Signet block 332,767, txid `2a8d00340b70815a993204dc392d799274336252525fb7fb190edb4fa049aa37`) | No |
| Offline hardware-wallet address verification (Trezor One Bitcoin-only v1.14.3 + Sparrow v2.5.7 on Tails) | Signet only | [docs/inheritance-model.md](inheritance-model.md) (single-sig + 2-of-3 `wsh(sortedmulti)` verified on device screen) | No |
| Private, LAN-only Mempool explorer | Local / private only | Blocks & transactions work; full address history needs an indexer (not set up yet). Never exposed to the internet. | No |
| Archival Bitcoin Core node proofs | Read-only proofs | [docs/Node-proofs.md](Node-proofs.md) | No |
| Long-horizon absolute timelock (`after()`) | Not yet | Documented in [docs/inheritance-model.md](inheritance-model.md); not yet tested | No |
| Multisig combined with miniscript heir path | Not yet | Multisig and heir path tested separately only | No |
| Multisig across separate physical hardware devices | Not yet | Planned | No |
| Change-output ownership check in `vault.js sign` | Not yet | Known limitation in [SECURITY.md](../SECURITY.md) and [REVIEW.md](../REVIEW.md) | No |
| Mainnet support | Refused | `vault.js` explicitly refuses mainnet until independent review | No |

## Running the test suite

```bash
cd vault
npm ci
npm test
cat << 'EOF' > docs/STATUS.md
# Project Status

> **Status:** Signet and testnet only. Unaudited prototype. Not for real funds. `vault.js` refuses mainnet.

This table is the single source of truth for what works today and what does not. Update it in the same PR whenever capabilities change, and keep `README.md` and the landing site aligned with it.

| Feature | Status | Evidence | Outside review |
| --- | --- | --- | --- |
| Shamir `M-of-N` secret sharing (`vault.js create` / `recover`) | Works on fake data | `vault/test/cli.test.cjs` (CI green, 107 tests) | No |
| Share encryption (`Argon2id` + `AES-256-GCM` + AAD, KDF bounds) | Works on fake data | `vault/test/cli.test.cjs` | No |
| Offline workflow on Tails | Works on fake data | [docs/opsec.md](opsec.md), [docs/heir-runbook.md](heir-runbook.md) | No |
| Plain-English Heir Runbook | Works on fake data | [docs/heir-runbook.md](heir-runbook.md) | No |
| Miniscript timelocked heir path (`older()`) | Signet only | [docs/miniscript-heir-path.md](miniscript-heir-path.md), [docs/miniscript-signet-test.md](miniscript-signet-test.md) | No |
| Offline PSBT inspect & sign (`vault.js sign`) | Signet / testnet only | `vault/test/psbt.test.cjs`, [docs/multisig-signet-test.md](multisig-signet-test.md) | No |
| 2-of-3 `wsh(sortedmulti)` multisig spend | Signet only | [docs/multisig-signet-test.md](multisig-signet-test.md) (Signet block 332,767, txid `2a8d00340b70815a993204dc392d799274336252525fb7fb190edb4fa049aa37`) | No |
| Offline hardware-wallet address verification (Trezor One Bitcoin-only v1.14.3 + Sparrow v2.5.7 on Tails) | Signet only | [docs/inheritance-model.md](inheritance-model.md) (single-sig + 2-of-3 `wsh(sortedmulti)` verified on device screen) | No |
| Private, LAN-only Mempool explorer | Local / private only | Blocks & transactions work; full address history needs an indexer (not set up yet). Never exposed to the internet. | No |
| Archival Bitcoin Core node proofs | Read-only proofs | [docs/Node-proofs.md](Node-proofs.md) | No |
| Long-horizon absolute timelock (`after()`) | Not yet | Documented in [docs/inheritance-model.md](inheritance-model.md); not yet tested | No |
| Multisig combined with miniscript heir path | Not yet | Multisig and heir path tested separately only | No |
| Multisig across separate physical hardware devices | Not yet | Planned | No |
| Change-output ownership check in `vault.js sign` | Not yet | Known limitation in [SECURITY.md](../SECURITY.md) and [REVIEW.md](../REVIEW.md) | No |
| Mainnet support | Refused | `vault.js` explicitly refuses mainnet until independent review | No |

## Running the test suite

```bash
cd vault
npm ci
npm test
```

See [README.md](../README.md) and [docs/inheritance-model.md](inheritance-model.md) for context.
