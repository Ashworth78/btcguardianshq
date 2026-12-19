# Heir Runbook

> **PROTOTYPE. NOT AUDITED.** This guide is for the people Marc has chosen to inherit his bitcoin. Read it all the way through once, calmly, before you touch anything. Practise it with the test kit first if one was left for you.

## Before you start

You do **not** need to rush. Bitcoin does not expire. Most losses happen when people hurry, ask strangers for help, or type secret words into a website.

**Nobody legitimate will ever ask you for the words, the shares, or the passphrase.** Not a bank, not an exchange, not "support", not someone who says they knew Marc. If anyone asks, stop.

## What you need

- **3 of the 5 share files** (`share-1.json` to `share-5.json`). Any 3 work. They are kept in separate places; see the sealed location list.
- **The vault passphrase.** It is stored separately from the shares.
- **A Tails USB stick** and a computer you can boot it on.
- **The vault tool** (`vault.js` and its `package.json` / `package-lock.json`, with dependencies already installed) on that stick or a second USB.
- **A hardware wallet** (new, bought direct from the maker) to receive the recovered words.
- **The full wallet descriptor.** The complete output descriptor for the wallet, with every public key (xpub) and the exact spending policy, for example `wsh(or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N))))` for a miniscript heir wallet. It holds no private keys and cannot spend on its own, but a miniscript or multisig wallet cannot be found or spent without it. It does reveal every address in the wallet, so keep it private, with this runbook. See [Inheritance Model](inheritance-model.md).
- Pen and paper.

Two shares on their own reveal nothing. Three shares without the passphrase reveal nothing. You need both.

## Step by step

1. **Gather** 3 shares and the passphrase. Do not photograph or email them.
2. **Boot Tails** and leave networking **off** (do not connect to Wi-Fi or plug in a cable).
3. **Copy** the 3 share files into the vault folder on the stick.
4. **Open a terminal** in the vault folder and run, using the share numbers you have:

   ```
   node vault.js reconstruct --show share-1.json share-3.json share-5.json
   ```

5. **Type the passphrase** when asked. Nothing appears on screen as you type; that is normal.
6. The tool should say **"Recovered a valid 24-word BIP39 mnemonic"** and print 24 words.
7. **Write the 24 words on paper**, in order, and check each one twice.
8. **Clear the screen and shut down Tails.** Nothing is saved once it is off.
9. **Finish with the ending that matches the wallet.** There are two endings. If you are not sure which one applies, look at the wallet descriptor from the "What you need" list. A descriptor that starts with `wsh(` or `tr(` and contains `older(` is a miniscript heir wallet (Ending B). If you are still unsure, ask the trusted technical contact below.

   **Ending A: normal single-key wallet (primary path)**

   **Restore the 24 words into the hardware wallet** using its "restore from recovery phrase" option. The balance should appear there.

   **Ending B: miniscript heir wallet (timelocked recovery path)**

   For this wallet, the 24 words alone are not enough. The coins are held by a script that is described only in the **full wallet descriptor**, so have that descriptor ready as well. Restoring the words into a hardware wallet as a normal single-key wallet will not show this balance.

   This follows the recovery approach of [Liana](https://wizardsardine.com/liana/) (Wizardsardine), which pioneered decaying-timelock miniscript wallets. BTCGuardiansHQ builds alongside Liana.

   - **With Liana:**
     1. Open Liana and choose **Add an existing Liana wallet**.
     2. Load the wallet from the full descriptor: import the descriptor file, or paste the descriptor string.
     3. If the heir key is a set of recovered words rather than a hardware signing device, use Liana's **Import mnemonic** step. In this project's Signet tests, that step accepted a 12-word heir seed; a 24-word heir seed could not be signed that way, and was signed in Bitcoin Core instead.
     4. When the timelock has passed, open **Recovery**, create a transaction to a wallet you control, sign it with the heir key, and broadcast.
   - **Or with Bitcoin Core** (the descriptor imported):
     1. Import the same full descriptor into a Bitcoin Core descriptor wallet, so Core can find the coins. Bitcoin Core 29.0 and later can import a descriptor with a `<0;1>` step as it is. Earlier versions need it split into two descriptors, one for receiving and one for change.
     2. Create the recovery transaction (a PSBT), for example in Liana, and export it.
     3. Sign the PSBT with the heir key in the Core wallet that holds it, then finalise and broadcast.

   Keep the recovered words off any computer that is online. Signing in Bitcoin Core with the words was tested on Signet only.

   This project tested both endings on Signet, with test keys: a 12-word heir through Liana, and a 24-word heir signed in Bitcoin Core. See [Miniscript inheritance test](miniscript-signet-test.md). Hardware-wallet signing for the miniscript heir path has not been tested yet.

   If the timelock has not passed yet, that is fine. Wait until it has; Liana shows how many blocks are left.

## If something goes wrong

| What you see | What it means | What to do |
| --- | --- | --- |
| "decryption failed" | Wrong passphrase, or a damaged share | Retype the passphrase slowly. Then try a different set of 3 shares. |
| Refuses with fewer than 3 | Not enough shares | Fetch another share. |
| "unsupported format version ... try --legacy" | Very old shares | Run the same command with `--legacy` added after `reconstruct`. |
| Anything else | Unknown | Stop. Shut down. Ask the trusted technical contact below. Do not post the error with secrets in it. |

## After recovery

- Move the funds to a wallet you control and understand, at your own pace.
- Destroy or securely store the paper copy of the words. Never type them into a phone, cloud note, or website.
- Leftover shares are now sensitive in combination. Collect and destroy them, or keep them as securely as before.

## Contacts (fill in privately, not in the public repo)

- Trusted technical contact: ______
- Where the location list is kept: ______
- Solicitor / executor: ______

*This is not legal or estate-planning advice. Check the inheritance laws where you live.*
