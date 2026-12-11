'use strict';
// vault.js "heir-vault" command: READ-ONLY, OFFLINE builder for a Liana-style
// "owner at any time, heir after a delay" P2WSH policy, where the HEIR key is
// held as a HASH160 (miniscript pkh()) instead of a raw public key.
//
//   or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N)))
//
// Script: <OWNER> CHECKSIG IFDUP NOTIF DUP HASH160 <hash160(HEIR)> EQUALVERIFY
//         CHECKSIGVERIFY <N> CHECKSEQUENCEVERIFY ENDIF
//
// What the hash does, and what it does not do:
//   - P2WSH shows the WHOLE witnessScript when the coins are spent. When the
//     owner spends (a refresh), the script holds the heir's 20-byte hash, not
//     the heir's public key. The heir's raw key only appears on chain if the
//     heir path is used.
//   - The owner's raw key IS shown on every spend, owner path or heir path.
//   - The hash is not a post-quantum signature. Bitcoin has none today. This
//     keeps one key out of view for longer; it does not change what Bitcoin
//     can do. A key shared as an xpub/tpub is still known to whoever has it.
//   - Each refresh uses a NEW index, so no heir key (or hash) is used twice.
//     Reusing an index would put the same heir hash, and later the same heir
//     key, on chain again.
// Inspired by Liana (Wizardsardine) decaying-timelock wallets. Key exposure
// levels are in exposure.js (draft BIP-362, not a standard).
//
// Public keys only. No private keys, no network, nothing written.
// Regtest, signet and testnet only. Mainnet is refused.
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);

const MAINNET_MSG = 'Refusing: mainnet is not allowed in this test build.';
const NETWORKS = { regtest: bitcoin.networks.regtest, signet: bitcoin.networks.testnet, testnet: bitcoin.networks.testnet };
const MAX_OLDER = 65535; // block-based older() limit (BIP68, 16 bits)
const MAX_INDEX = 0x7fffffff;
const KEY_NETWORK = bitcoin.networks.testnet; // tpub version bytes, shared by all three networks

function networkFor(netName) {
  if (netName === 'mainnet' || netName === 'bitcoin') throw new Error(MAINNET_MSG);
  const n = NETWORKS[netName];
  if (!n) throw new Error('Unknown network: ' + netName + ' (use regtest, signet or testnet)');
  return n;
}

// [fp/48h/1h/0h/2h]tpub...  or a bare tpub...  Public keys only, no path after the tpub.
function parseAccountKey(text, what) {
  const m = /^(?:\[([0-9a-fA-F]{8})((?:\/\d+[h'H])*)\])?([A-Za-z0-9]+)$/.exec(String(text).trim());
  if (!m) throw new Error(what + ' must look like [fingerprint/48h/1h/0h/2h]tpub... or tpub... (no path after the tpub).');
  const base58 = m[3];
  if (/^(xpub|ypub|zpub|Ypub|Zpub)/.test(base58)) throw new Error(MAINNET_MSG + ' (mainnet-style key: ' + base58.slice(0, 4) + '...)');
  if (/^[xyztuv]prv/.test(base58)) throw new Error('STOP: that is a PRIVATE key. Give public keys only (tpub...).');
  if (!/^tpub/.test(base58)) throw new Error(what + ': only tpub keys are supported (regtest/signet/testnet). Got: ' + base58.slice(0, 4) + '...');
  let node;
  try { node = bip32.fromBase58(base58, KEY_NETWORK); } catch (e) { throw new Error(what + ': bad tpub: ' + e.message); }
  if (!node.isNeutered()) throw new Error('STOP: that is a PRIVATE key. Give public keys only (tpub...).');
  const origin = m[1] ? m[1].toLowerCase() + (m[2] || '').replace(/'/g, 'h').replace(/H/g, 'h') : null;
  return { node, origin };
}

function checkIndex(n, what) {
  if (!Number.isInteger(n) || n < 0 || n > MAX_INDEX) throw new Error(what + ' must be a whole number from 0 to ' + MAX_INDEX + '.');
  return n;
}

function checkOlder(n) {
  if (!Number.isInteger(n) || n < 1 || n > MAX_OLDER) throw new Error('--older must be a whole number of blocks from 1 to ' + MAX_OLDER + '.');
  return n;
}

// Child key on the receive chain (0) at the given index.
function childAt(key, index) {
  return Buffer.from(key.node.derive(0).derive(index).publicKey);
}

// Miniscript or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N))) as script bytes.
function heirWitnessScript(ownerPub, heirPub, older) {
  const op = bitcoin.opcodes;
  return Buffer.from(bitcoin.script.compile([
    ownerPub, op.OP_CHECKSIG, op.OP_IFDUP, op.OP_NOTIF,
    op.OP_DUP, op.OP_HASH160, bitcoin.crypto.hash160(heirPub), op.OP_EQUALVERIFY, op.OP_CHECKSIGVERIFY,
    bitcoin.script.number.encode(older), op.OP_CHECKSEQUENCEVERIFY,
    op.OP_ENDIF,
  ]));
}

const keyExpr = (key, index, pub) => '[' + (key.origin ? key.origin : '00000000') + '/0/' + index + ']' + pub.toString('hex');

function oneVault(owner, heir, older, index, network) {
  const ownerPub = childAt(owner, index);
  const heirPub = childAt(heir, index);
  const ws = heirWitnessScript(ownerPub, heirPub, older);
  const pay = bitcoin.payments.p2wsh({ redeem: { output: ws, network }, network });
  return {
    index,
    address: pay.address,
    scriptPubKey: Buffer.from(pay.output).toString('hex'),
    witnessScript: ws.toString('hex'),
    ownerPubkey: ownerPub.toString('hex'),
    heirPubkey: heirPub.toString('hex'),
    heirKeyHash: Buffer.from(bitcoin.crypto.hash160(heirPub)).toString('hex'),
    descriptor: 'wsh(or_d(pk(' + keyExpr(owner, index, ownerPub) + '),and_v(v:pkh(' + keyExpr(heir, index, heirPub) + '),older(' + older + '))))',
  };
}

// Vault at refreshIndex, plus the fresh one a refresh moves to (refreshIndex + 1).
function buildHeirVault({ ownerKey, heirKey, older, refreshIndex = 0, network = 'regtest' }) {
  const net = networkFor(network);
  const owner = parseAccountKey(ownerKey, '--owner-key');
  const heir = parseAccountKey(heirKey, '--heir-key');
  if (Buffer.from(owner.node.publicKey).equals(Buffer.from(heir.node.publicKey))) {
    throw new Error('The owner key and the heir key must be different keys.');
  }
  const n = checkOlder(older);
  const i = checkIndex(refreshIndex, '--refresh-index');
  if (i + 1 > MAX_INDEX) throw new Error('--refresh-index is too large: no fresh index left after it.');
  const current = oneVault(owner, heir, n, i, net);
  const next = oneVault(owner, heir, n, i + 1, net);
  const ranged = (k) => (k.origin ? '[' + k.origin + ']' : '') + k.node.toBase58() + '/0/*';
  return {
    network,
    policy: 'or_d(pk(OWNER),and_v(v:pkh(HEIR),older(' + n + ')))',
    older: n,
    rangedDescriptor: 'wsh(or_d(pk(' + ranged(owner) + '),and_v(v:pkh(' + ranged(heir) + '),older(' + n + '))))',
    current,
    next,
  };
}

function printHeirVault(v) {
  console.log('READ-ONLY, OFFLINE: nothing is signed, written or sent. Public keys only.');
  console.log('Network:', v.network);
  console.log('Policy: ', v.policy, ' (older() counts blocks)');
  console.log('');
  const show = (title, x) => {
    console.log(title + ' (index ' + x.index + ')');
    console.log('  Address:        ' + x.address);
    console.log('  Heir key hash:  ' + x.heirKeyHash + '  (HASH160 of the heir key; this is all the script shows)');
    console.log('  Descriptor:     ' + x.descriptor);
    console.log('  witnessScript:  ' + x.witnessScript);
  };
  show('CURRENT VAULT', v.current);
  console.log('');
  show('FRESH VAULT FOR THE NEXT REFRESH', v.next);
  console.log('');
  console.log('Watch-only (ranged) descriptor, same index for owner and heir keys:');
  console.log('  ' + v.rangedDescriptor);
  console.log('');
  console.log('How to refresh: spend the current vault to the fresh vault address, then use');
  console.log('--refresh-index ' + v.next.index + ' next time. Never send a refresh back to an index already used.');
  console.log('');
  console.log('What this does:');
  console.log('  The heir key sits in the script as a hash. A refresh through the owner path shows the');
  console.log('  whole script, so it shows the heir HASH, not the heir public key. A new index each');
  console.log('  refresh means no heir key or hash is used twice.');
  console.log('What this does NOT do:');
  console.log('  The owner public key is shown on every spend. If the heir path is used, the heir');
  console.log('  public key is shown then. Anyone given the heir tpub can derive the heir keys. Bitcoin');
  console.log('  has no quantum-resistant signatures today, so this does not add any.');
  console.log('  The descriptors above name the heir key because Bitcoin Core needs it to build the script;');
  console.log('  that is only on this screen, not on the chain.');
  console.log('Prior art: Liana (Wizardsardine) decaying-timelock wallets; exposure levels: draft BIP-362.');
}

function runHeirVault({ ownerKey, heirKey, older, refreshIndex, network, json }) {
  if (!ownerKey || !heirKey || older === null || older === undefined) {
    throw new Error('heir-vault needs --owner-key, --heir-key and --older.');
  }
  const v = buildHeirVault({ ownerKey, heirKey, older, refreshIndex: refreshIndex === null || refreshIndex === undefined ? 0 : refreshIndex, network });
  if (json) console.log(JSON.stringify(v, null, 2));
  else printHeirVault(v);
  return v;
}

module.exports = { buildHeirVault, heirWitnessScript, parseAccountKey, runHeirVault, MAX_OLDER };
