# BTCGuardiansHQ

**Make sure your bitcoin reaches the people you love.**

Bitcoin has no "forgot password" button. If the one person who holds the keys is ever unavailable, your family may have no way in. A little planning now means they can recover your bitcoin calmly, step by step.

> **Unaudited prototype. Not for real funds.**
>
> `vault.js` has not been independently reviewed and is not production-ready. Do not trust real bitcoin to it. Test with fake data only. `vault.js` refuses mainnet until it has had an outside review.

Free, open-source tools to help your family inherit your bitcoin. No custodian, no KYC, no token. Nothing to trust, because you can check everything yourself.

[![tests](https://github.com/Ashworth78/btcguardianshq/actions/workflows/test.yml/badge.svg)](https://github.com/Ashworth78/btcguardianshq/actions/workflows/test.yml)

Website: [btcguardianshq.info](https://btcguardianshq.info) · Latest pre-release: [v0.3.0](https://github.com/Ashworth78/btcguardianshq/releases/tag/v0.3.0)

We don't ask for trust. We ask you to verify.

## What it is

- **An inheritance prototype (`vault/vault.js`).** A command-line tool for air-gapped use (for example Tails, with networking off). It splits a BIP39 seed into encrypted Shamir shares. The usual scheme is 3-of-5: any three shares plus the passphrase rebuild the seed; one or two shares alone reveal nothing. New vaults use Argon2id and AES-256-GCM. Older scrypt vaults still open with `--legacy`.
- **A self-hosted verification stack.** Your own archival [Bitcoin Core](https://bitcoincore.org/) node, and a private, LAN-only Mempool explorer. The explorer is not public and is not linked here. Node proofs are in [docs/Node-proofs.md](docs/Node-proofs.md).

The core tool is the offline shares. A miniscript heir path has also been proven on Signet only (see below). It is not ready for mainnet. This is not a hosted wallet, not a custodian, and has no token.

## Quick start

Use throwaway data only on a normal computer. Run real vault operations only in a clean Tails session with networking disabled. Never commit share files; the repo already ignores `share-*.json`.

Requires Node.js >= 20.

```bash
cd vault
npm ci
npm test
node vault.js --help
```

Create a test vault (default scheme is 3-of-5, default length is 24 words):

```bash
node vault.js create --out /tmp/test
```

The passphrase is prompted and hidden, never taken from the command line, and must be at least 12 characters.

Rebuild the seed with any 3 of the 5 shares:

```bash
node vault.js reconstruct /tmp/test/share-1.json /tmp/test/share-3.json /tmp/test/share-5.json
```

To print the mnemonic (only do this offline):

```bash
node vault.js reconstruct --show /tmp/test/share-1.json /tmp/test/share-3.json /tmp/test/share-5.json
```

Other commands (`node vault.js --help`):

```bash
# Other thresholds, or a 12-word test seed
node vault.js create --scheme 2/3|3/4|3/5|4/5 --words 12|24 --out DIR

# Built-in create-and-reconstruct check (fake data, throwaway folder)
node vault.js test

# Inspect a PSBT (read-only), Signet or testnet only (default: signet)
node vault.js sign --psbt FILE --network signet

# Sign that PSBT from shares, after you type yes. Writes FILE.signed.psbt
node vault.js sign --psbt FILE --network signet share-1.json share-3.json share-5.json

# The key is found from the PSBT's own key path info (fingerprint + path).
# Only if the PSBT has none, vault.js scans 1000 receive + 1000 change addresses.
# Search wider (or narrower) with --gap-limit N (1 to 100000)
node vault.js sign --psbt FILE --gap-limit 5000 share-1.json share-3.json share-5.json

# Show the receive address, or a descriptor, from shares
node vault.js address share-1.json share-3.json share-5.json
node vault.js descriptor --network signet share-1.json share-3.json share-5.json

# Old v1 (scrypt) shares
node vault.js reconstruct --legacy --show FILE_OR_STRING ...

# Key exposure check (read-only, offline): is the public key already visible on the chain?
node vault.js exposure --input outputs.json
node vault.js exposure --descriptor "wpkh([fp/84h/1h/0h]tpub.../<0;1>/*)" --count 20
node vault.js exposure share-1.json share-3.json share-5.json

# Heir vault with the heir key held as a hash, and a fresh index on every refresh (public keys only)
node vault.js heir-vault --network regtest --owner-key "[fp/48h/1h/0h/2h]tpub..." --heir-key "[fp/48h/1h/0h/2h]tpub..." --older 144 --refresh-index 0
```

`--network` accepts `signet` or `testnet` only (`heir-vault` also accepts `regtest`, which is the default for testing). Mainnet is refused.

A watch-only helper, `vault/countdown.js`, prints how many blocks are left on an `older(N)` heir path from a `listunspent` JSON file (public data only: no keys, no shares, no RPC):

```bash
node countdown.js <N blocks> <listunspent.json>
```

### Key exposure check (`exposure`)

A read-only, offline check that shows where a public key is already visible on the chain, so you can see how much a future quantum computer could reach. It reduces quantum exposure by showing where to look. It does not change what Bitcoin can do today, and it moves nothing. Signet and testnet only.

Levels follow the draft [BIP-362](https://github.com/bitcoin/bips/pull/2294) (v0.8.1, "Output Public Key Exposure Classification" by duncan0k; a draft, not merged, not a standard), which is the prior art for this command:

- `EXPOSED_AT_REST`: P2PK, bare multisig and Taproot outputs, and hash types (P2PKH, P2WPKH, P2SH, P2WSH) already spent from.
- `EXPOSED_ON_SPEND`: hash types where you say every confirmed transaction was checked and nothing shows the key.
- `NOT_EXPOSED`: needs a post-quantum output type. None exists yet, so this tool never reports it.
- `UNDETERMINED`: missing history or an unknown type. Missing data never gives a safer level.

Input is a JSON list (or `{"outputs": [...]}`) of `{"address": ...}` or `{"script": "hex"}`, with optional `spent_before`, `history_complete`, `times_funded`, `amount_sats` and `label`. Details, limits and a worked example: [docs/key-exposure.md](docs/key-exposure.md).

For non-technical heirs, see [docs/heir-runbook.md](docs/heir-runbook.md). Store each share in a separate physical place.

## Works now / Not yet

**Works now**

- 3-of-5 Shamir shares of a BIP39 seed (2/3, 3/4 and 4/5 are also supported)
- Argon2id + AES-256-GCM encryption
- Fully offline use on Tails
- [Heir runbook](docs/heir-runbook.md) in plain English
- Timelocked heir recovery on Signet: a vault.js seed as the Liana heir key, spent alone after the timelock ([test results](docs/miniscript-signet-test.md))
- Miniscript heir path in vault.js on Signet: the owner can spend at once, or the heir after `older(6)`. 6 blocks is test-only. ([write-up](docs/miniscript-heir-path.md))
- Repeat of the same miniscript policy on Signet, 17 Dec 2026, built and signed with plain Bitcoin Core v32.1 descriptor wallets and software keys: owner spend confirmed, heir spend refused early, heir spend confirmed after 6 blocks ([write-up](docs/miniscript-signet-software-2026-12-17.md))
- Own archival Bitcoin Core node ([proofs](docs/Node-proofs.md))
- PSBT inspect and signing from shares, on Signet and testnet only (`vault.js sign`)
- Read-only key exposure check, levels from draft BIP-362 (`vault.js exposure`, Signet and testnet only)
- Heir key held as a hash (`pkh()`) with a fresh heir key index on every refresh (`vault.js heir-vault`, regtest, Signet and testnet only; [write-up](docs/heir-key-hash.md)). Prototype, not audited.
- A 2-of-3 multisig spend on Signet, signed offline by two test signers ([write-up](docs/multisig-signet-test.md)). Test keys only; not combined with the heir path.
- Automated test suite (301/301 passing; 157/157 on `main` since [PR #34](https://github.com/Ashworth78/btcguardianshq/pull/34)) running in CI on Node 20, 22 and 24 plus CodeQL, with 0 `npm audit` vulnerabilities, KDF parameter bounds checks, and offline PSBT guard tests (the [v0.3.0](https://github.com/Ashworth78/btcguardianshq/releases/tag/v0.3.0) pre-release had 99/99)
- Live regtest checks of the hashed heir key and fresh refresh index: 25/25 passing against Bitcoin Core `v32.1.0` on a private regtest node with no peers, fake keys only (`npm run test:regtest` in `vault/`; [write-up](docs/heir-key-hash.md))
- Verify Pack #001 (3 Dec 2026, Signet-only): 2-of-3 P2WSH spend funded (`93f7b449b2ffb850c2b482c372354569e3df90f0d21bf562f2ca15c3781b653b`), unsigned PSBT built on a self-hosted Signet Bitcoin Core node, signed fully offline on Tails with Trezor One (Bitcoin-only firmware `v1.14.3`) + Sparrow `v2.5.7`, and broadcast (`e20f53dd3452bf89a5e5cf7ac984752e8179aacb385dec05dbfa8a2fbbbb87ca`, 292 sats fee, 2 sat/vB) — clean Trezor clear-signing pass plus 3 reproducible Sparrow UX findings
- Private, LAN-only Mempool explorer (blocks and transactions work; full address history needs an indexer such as Fulcrum, which is not set up yet). It is never exposed to the internet.

**Not yet**

- Multisig combined with the heir path, and multisig across separate hardware devices
- Miniscript inheritance on mainnet (`vault.js` refuses mainnet until an outside review)
- Hardware-wallet signing of the miniscript path
- Long `after()` locks (for example a 20-year delay)
- Independent review completed

## Signet miniscript heir path

Completed 26 Nov 2026, on Signet test coins with no value. This is a functional test, not an audit. Credit: decaying-timelock miniscript wallets were pioneered by [Liana](https://wizardsardine.com/liana/) (Wizardsardine). BTCGuardiansHQ follows the same idea in a small, offline-first tool.

Policy:

```text
or(pk(OWNER),and(pk(HEIR),older(6)))
```

Descriptor (Bitcoin Core, watch-only):

```text
wsh(or_d(pk(OWNER/0/*),and_v(v:pkh(HEIR/0/*),older(6))))
```

6 blocks is for testing only. A real setup would use a much longer delay.

Core builds the PSBT in a watch-only wallet. `vault.js` signs it offline on Tails from shares ([PR #15](https://github.com/Ashworth78/btcguardianshq/pull/15) added `findWshKey` in `vault/psbt-sign.js` for P2WSH miniscript inputs). Core finalises and broadcasts. The heir input must set sequence 6.

Results (25–26 Nov 2026) are in [docs/miniscript-heir-path.md](docs/miniscript-heir-path.md) ([PR #16](https://github.com/Ashworth78/btcguardianshq/pull/16)):

- **Test A**, owner spends at any time: passed. `6bd1e2cd837dffc7000a8d3f4d56ec44e738ec97b128c15d37366d95279a1f85`
- **Test B**, heir before 6 blocks: refused by `testmempoolaccept` (`non-BIP68-final`), as expected.
- **Test C**, heir after 6 blocks: passed. `9c8fb9e36dc0f8543f70ae0a59696404119d66e64d0cf8eeb112bcecd7dfa544`

Earlier Signet tests, using a vault.js seed as the Liana heir key, are in [docs/miniscript-signet-test.md](docs/miniscript-signet-test.md).

A repeat of the same policy on 17 Dec 2026, built and signed with plain Bitcoin Core v32.1 descriptor wallets and fake software keys, is in [docs/miniscript-signet-software-2026-12-17.md](docs/miniscript-signet-software-2026-12-17.md): owner spend `bc0b6e4d04da19c7d0683bc8dc0e8fcd04c0f7c3266b591aba752de398be328d` (block 335,604) and heir spend `fbf0cac5447d6589a781a7cedc46d19f083c0121ffd5ca84264ca56e4851eff1` (block 335,610). Software keys only; Signet only.

Limits: Signet (or testnet) only, fake or test keys only, no outside review yet, and hardware-wallet signing of this path has not been tested.

## What's next

In this order. No dates promised.

1. **Hardware-wallet signing of the miniscript path.** Test it on Signet with a real device and fake coins.
2. **Long `after()` locks on Signet.** The relative `older()` timelock tops out at about 15 months. A 20-year delay needs an absolute `after()` lock, and that is untested.
3. **Outside review.** Independent eyes on `vault.js`. This is where you come in.
4. **Mainnet, only after review.** Not before. If review says no, it stays a prototype.

## Why Signet, not testnet

Signet blocks are signed by known signers, so they arrive steadily, about every 10 minutes, like mainnet. Testnet block timing can swing from minutes to hours, which makes timelock tests unreliable. Signet coins are worthless, so mistakes cost nothing.

Signet does not prove everything works on mainnet. That needs more work, and an outside review, first.

## Security and review

Independent volunteer review is wanted. This is not a paid audit, and there is no bounty.

- Scope and threat model: [REVIEW.md](REVIEW.md)
- Start here: [issue #3](https://github.com/Ashworth78/btcguardianshq/issues/3)
- Report anything that could lose funds privately: [SECURITY.md](SECURITY.md)

Please test with fake data only. Do not paste seeds, shares, passphrases, or RPC secrets into issues or pull requests.

### Public SHRINCS review contributions

Separately from this unaudited prototype, I contribute to the open post-quantum Bitcoin security review at [shrincsnet/shrincs.review](https://github.com/shrincsnet/shrincs.review). All three pull requests below are merged:

- [PR #80248](https://github.com/shrincsnet/shrincs.review/pull/80248) (`FND-099265`, merged 18 Dec 2026): discrepancy finding showing a prior null-result record used j = 0 curves, not a = -3.
- [PR #80854](https://github.com/shrincsnet/shrincs.review/pull/80854) (`GRV-067510`, merged 18 Dec 2026): null-result verification that P2MR has no output-level key, so there is no hidden key-path hazard of that kind.
- [PR #87456](https://github.com/shrincsnet/shrincs.review/pull/87456) (`GRV-072762`, merged 19 Dec 2026): null-result check that the packed66 shared-secret parity shift is defined in C89, and that byte 0 bits 7..1 are zero before the parity bit is ORed in.

This review work is separate from `vault.js`. BTCGuardiansHQ adds no post-quantum signatures and makes no post-quantum claims, and these contributions are not an audit of BTCGuardiansHQ.

## Docs

| Doc | What it is |
| --- | --- |
| [docs/heir-runbook.md](docs/heir-runbook.md) | Step-by-step recovery for non-technical heirs |
| [docs/miniscript-heir-path.md](docs/miniscript-heir-path.md) | Plan 2 Signet write-up (vault.js miniscript path) |
| [docs/miniscript-signet-software-2026-12-17.md](docs/miniscript-signet-software-2026-12-17.md) | 17 Dec 2026 Signet repeat of the miniscript policy with Bitcoin Core v32.1 software keys |
| [docs/miniscript-signet-test.md](docs/miniscript-signet-test.md) | Earlier Signet tests with a vault.js seed in Liana |
| [docs/Node-proofs.md](docs/Node-proofs.md) | Read-only proofs from the archival Bitcoin Core node |
| [docs/opsec.md](docs/opsec.md) | Operational security rules |
| [docs/vault-recovery.md](docs/vault-recovery.md) · [docs/funding-your-vault.md](docs/funding-your-vault.md) · [docs/architecture.md](docs/architecture.md) | Recovery overview, how coins relate to the seed, and a high-level layout |
| [docs/multisig-signet-test.md](docs/multisig-signet-test.md) | 2-of-3 multisig Signet test |
| [docs/inheritance-model.md](docs/inheritance-model.md) | How the inheritance model works, timelock limits, and prior art |
| [docs/key-exposure.md](docs/key-exposure.md) | The `exposure` command: where a public key is already visible (levels from draft BIP-362) |
| [docs/heir-key-hash.md](docs/heir-key-hash.md) | The `heir-vault` command: heir key held as a hash, fresh heir index on every refresh, and what that does and does not protect |
| [docs/STATUS.md](docs/STATUS.md) | Feature-by-feature status table (single source of truth) |
| [REVIEW.md](REVIEW.md) · [SECURITY.md](SECURITY.md) | Review scope, threat model, and how to report a vulnerability |

## Testing

```bash
cd vault
npm ci
npm test
```

See [docs/STATUS.md](docs/STATUS.md) for the full feature-by-feature status table.

## Credits

BTCGuardiansHQ stands on the work of others. Thank you.

- [Liana](https://wizardsardine.com/liana/) by Wizardsardine, who pioneered decaying-timelock miniscript wallets. Early Signet tests used a vault.js seed as the Liana heir key. The later vault.js miniscript path follows the same idea.
- [Sparrow Wallet](https://sparrowwallet.com/), used to read and check heir keys and fingerprints.
- [Trezor](https://trezor.io/) (SatoshiLabs), used with official Bitcoin-only firmware (`v1.14.3`) for offline Signet clear-signing and 2-of-3 address verification on Tails.
- [Bitcoin Core](https://bitcoincore.org/), which runs the archival node and builds or finalises PSBTs. Its miniscript compiler (`v32.1.0`) was used on private regtest to check the `heir-vault` descriptors independently.
- Draft [BIP-362](https://github.com/bitcoin/bips/pull/2294), "Output Public Key Exposure Classification" by duncan0k (a draft, not merged, not a standard), whose levels the `exposure` command follows.
- LearnBitcoin on [Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/a/133230/126964), for a careful regtest comparison of `pk()` and `pkh()` heir branches and for the BIP-32 xpub-privacy caveat: a published child key is harmless to its siblings only while the parent xpub or descriptor stays private, so keep watch-only xpubs and descriptors private and offline.
- [Tails](https://tails.net/), the offline system where vault.js runs.
- [mempool.space](https://mempool.space/), whose open-source explorer sits behind the private LAN explorer, and how node block hashes are checked.
- [Contributors](https://github.com/Ashworth78/btcguardianshq/graphs/contributors).

These projects are credited for the tools we use. They do not endorse BTCGuardiansHQ.

## Independent Offline Signet Testing (Verify Packs)

Alongside building `vault.js`, I offer independent, reproducible Signet-only verification passes on offline Tails for hardware wallets, coordinators, and custody flows (functional testing and UX findings, not a formal security audit).

- **Sample report (Verify Pack #001, Signet only):** [Offline Tails 2-of-3 Signet PSBT Verification](https://btcguardianshq.info/verify-pack-001.html) ([Markdown mirror](docs/verify-pack-001.md))
- **Order a Verify Pack:** **£75 Christmas Launch Special** (50% off until 23:59 GMT Sat 26 Dec 2026; **£150** standard from 27 Dec 2026) — [Stripe Payment Link](https://buy.stripe.com/eVqdR23nbavqbi60NL4ZG01). Email [btcguardianshq@proton.me](mailto:btcguardianshq@proton.me?subject=Verify%20Pack%20request) first (sole first contact) to confirm the tool or flow is in scope before paying. Signet/regtest functional testing only, offline on Tails with throwaway keys. BTCGuardiansHQ is an unaudited prototype; a Verify Pack is not a formal security audit, certification, or endorsement. The report is published openly regardless of findings, with no editorial say and no perks.
- **Contact & OpSec rule:** Private email [btcguardianshq@proton.me](mailto:btcguardianshq@proton.me?subject=Verify%20Pack%20request) is my sole first point of contact before any phone conversations ever take place, under my personal OpSec ruleset.
- **Use of funds & 5% pledge:** Revenue goes toward running costs, needed hardware/software upgrades, and backup systems on my build machines, with **5% of all Verify Pack revenue pledged** to cypherpunk / open-source Bitcoin and privacy charities and to [UCLH Charity](https://uclhcharity.org.uk/) (University College London Hospitals, London).

## Sponsor

Keeps the work free. No perks, just thanks.

[GitHub Sponsors](https://github.com/sponsors/Ashworth78), [Stripe](https://donate.stripe.com/9B6fZa7DreLG4TI3ZX4ZG00), or send bitcoin to:

`1sXyCoMdHmPi2axsmXqLeNSkRi7RXkfPQ`

## Licence

[MIT](LICENSE)
