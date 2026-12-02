# Inheritance Model: How It Works, and What It Can't Do

> **Status:** Signet and testnet only. Unaudited prototype. Not for real funds. `vault.js` refuses mainnet.

This document explains the building blocks behind BTCGuardiansHQ, what a Bitcoin timelock can and cannot know, how things fail in practice, and how this prototype sits alongside existing Bitcoin tools.

---

## 1. Three tools, three jobs

Bitcoin inheritance setups often mix three different tools. Each solves a different problem, and combining them adds complexity:

1. **Shamir's Secret Sharing (`M-of-N` shares):** Splits **one** secret into `N` encrypted pieces so any `M` pieces can rebuild it, while fewer than `M` reveal nothing. A single machine still reconstructs the secret when `M` shares are combined.
2. **Multisig (`wsh(sortedmulti)`):** Requires `M` **separate keys** (ideally on separate hardware devices) to sign a transaction. No single device ever holds all the keys at once.
3. **Miniscript timelocks:** Adds an on-chain spending rule, such as *"the owner can spend anytime, OR the heir can spend after a delay."*

**Current state in BTCGuardiansHQ:** Shamir shares, the miniscript heir path, and a 2-of-3 multisig spend have each been tested **separately** on Signet with fake keys. They have **not** yet been combined into a single descriptor or tested across separate physical devices.

---

## 2. A timelock does not know about death

Bitcoin has no way to know whether a person is alive, incapacitated, or deceased. A timelock only counts blocks (or timestamps).

- With a **relative timelock (`older(N)`)**, the heir's spending path unlocks `N` blocks after a coin (UTXO) was last confirmed on-chain.
- The owner keeps the heir path closed by **refreshing**—spending the coins back to a fresh address under the same policy before `N` blocks pass.
- This decaying-timelock pattern was pioneered by [Liana](https://wizardsardine.com/liana/) (Wizardsardine).

---

## 3. Limits of `older()` vs `after()`

- **Relative timelocks (`older()`):** Block-based `older()` locks cap at `65,535` blocks—roughly **15 months** (~455 days). That means the owner must refresh at least once every year or so.
- **Absolute timelocks (`after()`):** A multi-year delay (for example, 10–20 years) would require an absolute timelock (`after()`). `after()` has **not** been tested in BTCGuardiansHQ yet, and unlike `older()` it cannot be reset in place—extending the date requires moving funds to a brand-new descriptor with a new target height or timestamp.

---

## 4. What can go wrong

No software eliminates operational risk. Real failure modes include:

- **Owner forgets to refresh:** Once `N` blocks pass, the heir path opens early even if the owner is still alive.
- **Owner loses keys:** The owner cannot spend or refresh; funds remain locked until the heir timelock expires (if the heir path is intact). If both paths are lost, funds are unrecoverable.
- **Heir loses too many shares:** Having fewer than `M` shares makes reconstruction impossible.
- **Heir loses the passphrase:** Encrypted Shamir shares cannot be decrypted without the passphrase.
- **Missing output descriptor:** For multisig or miniscript wallets, **seeds alone are not enough** to recover funds. Restoration requires the threshold of seeds **and** the complete output descriptor (all xpubs and the exact script policy).

---

## 5. Decades later: what an heir actually needs

A recovery plan that only works today is not an inheritance plan. Years later, an heir needs:

1. At least `M` share files (or the required threshold of seeds / hardware devices for multisig).
2. The passphrase(s) for encrypted shares or wallets.
3. The **full output descriptor** (`wsh(...)` / `tr(...)`, all xpubs, and derivation paths).
4. Software that can read standard Bitcoin descriptors and PSBTs—either a saved offline copy of `vault.js` and its dependencies, or a standard wallet such as [Bitcoin Core](https://bitcoincore.org/), [Sparrow Wallet](https://sparrowwallet.com/), or [Liana](https://wizardsardine.com/liana/).
5. Plain-English step-by-step instructions—see the [Heir Runbook](heir-runbook.md).

---

## 6. Prior art and design lessons from Signet testing

BTCGuardiansHQ is built to complement—not replace—hard-working prior art:

- **[Liana](https://wizardsardine.com/liana/) (Wizardsardine)** pioneered practical decaying-timelock miniscript inheritance wallets.
- **[Sparrow Wallet](https://sparrowwallet.com/)** sets a high bar for offline PSBT workflows, multisig descriptor management, and hardware-wallet verification.
- **[Bitcoin Core](https://bitcoincore.org/)** and **[Tails](https://tails.net/)** provide the node and amnesic offline environment this prototype targets.

*(None of these projects endorse BTCGuardiansHQ.)*

BTCGuardiansHQ's focus is narrow: offline, Tails-based inheritance rehearsals and plain-English heir documentation. Two UX lessons from hands-on Signet testing of Liana v16.0 (over Tor) and Sparrow v2.5.7 + Trezor One (Bitcoin-only v1.14.3, offline 2-of-3 `wsh(sortedmulti)`) that inform this project:

- **Chunked address display:** Both Liana and Sparrow visually break long Bech32/Bech32m addresses into alternating 4-character groups, making character-for-character verification on a hardware wallet screen much easier and less error-prone.
- **Loud descriptor backup reminders:** Sparrow's `Backup Multisig Wallet?` dialog explicitly warns that recovery requires the threshold of seeds **plus all xpubs (the output descriptor)** and offers an immediate PDF export. Any inheritance tool should treat descriptor backup as mandatory, never an afterthought.

---

## Related docs

- [Heir Runbook](heir-runbook.md)
- [Miniscript Heir Path (Signet)](miniscript-heir-path.md)
- [2-of-3 Multisig Signet Test](multisig-signet-test.md)
- [README](../README.md)
