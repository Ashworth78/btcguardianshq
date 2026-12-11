'use strict';
// REGTEST REHEARSAL (not part of npm test): heir-vault with a hashed heir key and a fresh
// heir index on every refresh, checked against a real Bitcoin Core node.
//
// Safety: starts its own bitcoind with -regtest, a throwaway data folder, no listening, no
// peers (-connect=0). It checks chain == regtest and 0 connections before doing anything,
// and it stops the node at the end. FAKE keys only. It never touches any other node or wallet.
//
//   BITCOIND=/path/to/bitcoind BITCOIN_CLI=/path/to/bitcoin-cli node test/heir-regtest.cjs
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
const bip39 = require('bip39');
const { buildHeirVault } = require('../heir');
const { signWithMnemonic } = require('../psbt-sign');

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const NET = bitcoin.networks.regtest;
const BITCOIND = process.env.BITCOIND;
const CLI = process.env.BITCOIN_CLI;
if (!BITCOIND || !CLI) { console.error('Set BITCOIND and BITCOIN_CLI to the regtest binaries.'); process.exit(2); }

const OLDER = 5;
const RPCPORT = String(20000 + Math.floor(Math.random() * 20000));
const datadir = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-vault-heir-regtest-'));
const common = ['-regtest', '-datadir=' + datadir, '-rpcport=' + RPCPORT];
const rpc = (args, wallet) => {
  const r = spawnSync(CLI, [...common, ...(wallet ? ['-rpcwallet=' + wallet] : []), ...args.map(String)], { encoding: 'utf8', maxBuffer: 1 << 26 });
  if (r.status !== 0) { const e = new Error(args.join(' ') + ': ' + (r.stderr || r.stdout).trim()); e.rpc = true; throw e; }
  const out = r.stdout.trim();
  try { return JSON.parse(out); } catch { return out; }
};
const hex = (b) => Buffer.from(b).toString('hex');
const log = (s) => console.log(s);
let ok = 0;
const check = (cond, msg) => { assert.ok(cond, 'FAILED: ' + msg); ok++; log('  PASS  ' + msg); };

function witnessBuf(items) {
  const varint = (n) => (n < 0xfd ? Buffer.from([n]) : Buffer.from([0xfd, n & 255, n >> 8]));
  return Buffer.concat([varint(items.length), ...items.map((i) => Buffer.concat([varint(i.length), Buffer.from(i)]))]);
}

const node = spawn(BITCOIND, [...common, '-listen=0', '-connect=0', '-dnsseed=0', '-fallbackfee=0.0002', '-txindex=1', '-server=1', '-printtoconsole=0'], { stdio: 'ignore' });
let stopped = false;
function stop() {
  if (stopped) return;
  stopped = true;
  try { rpc(['stop']); } catch (_) { node.kill(); }
}
process.on('exit', stop);

try {
  spawnSync(CLI, [...common, '-rpcwait', '-rpcwaittimeout=60', 'getblockcount']);
  const info = rpc(['getblockchaininfo']);
  const net = rpc(['getnetworkinfo']);
  log('Node: ' + net.subversion + '  chain=' + info.chain + '  connections=' + rpc(['getconnectioncount']));
  if (info.chain !== 'regtest' || rpc(['getconnectioncount']) !== 0) throw new Error('STOP: not an isolated regtest node.');
  check(true, 'isolated regtest node, zero peers');

  rpc(['createwallet', 'funder']);
  const faddr = rpc(['getnewaddress'], 'funder');
  rpc(['generatetoaddress', 101, faddr], 'funder');

  // Fake owner and heir seeds. Only the tpubs go to buildHeirVault; the seeds sign.
  const ownerMn = bip39.entropyToMnemonic(Buffer.alloc(16, 0x11));
  const heirMn = bip39.entropyToMnemonic(Buffer.alloc(16, 0x22));
  const rootOf = (mn) => bip32.fromSeed(bip39.mnemonicToSeedSync(mn), bitcoin.networks.testnet);
  const ownerRoot = rootOf(ownerMn);
  const heirRoot = rootOf(heirMn);
  const accKey = (root) => '[' + hex(root.fingerprint) + "/48h/1h/0h/2h]" + root.derivePath("m/48'/1'/0'/2'").neutered().toBase58();
  const params = { ownerKey: accKey(ownerRoot), heirKey: accKey(heirRoot), older: OLDER, network: 'regtest' };

  const v0 = buildHeirVault({ ...params, refreshIndex: 0 });
  const v1 = buildHeirVault({ ...params, refreshIndex: 1 });
  const vault0 = v0.current;
  const vault1 = v0.next;
  check(vault1.address === v1.current.address, 'the fresh vault from index 0 is the current vault at index 1');
  check(vault0.address !== vault1.address && vault0.heirPubkey !== vault1.heirPubkey && vault0.heirKeyHash !== vault1.heirKeyHash,
    'index 0 and index 1 differ: address, heir pubkey and heir key hash');

  // 1. Bitcoin Core builds the same address from the same descriptor (independent miniscript compiler).
  for (const v of [vault0, vault1]) {
    const di = rpc(['getdescriptorinfo', v.descriptor]);
    const derived = rpc(['deriveaddresses', di.descriptor]);
    check(derived[0] === v.address, 'Bitcoin Core derives the same address from the descriptor at index ' + v.index + ' (' + v.address.slice(0, 14) + '...)');
  }
  const rdi = rpc(['getdescriptorinfo', v0.rangedDescriptor]);
  const rderived = rpc(['deriveaddresses', rdi.descriptor, '[0,1]']);
  check(rderived[0] === vault0.address && rderived[1] === vault1.address, 'the ranged (watch-only) descriptor gives both vault addresses');
  const ws0 = Buffer.from(vault0.witnessScript, 'hex');
  check(ws0.includes(Buffer.from(vault0.heirKeyHash, 'hex')) && !ws0.includes(Buffer.from(vault0.heirPubkey, 'hex')),
    'witnessScript holds the 20-byte heir key hash, NOT the 33-byte heir pubkey');
  check(ws0.includes(Buffer.from(vault0.ownerPubkey, 'hex')), 'witnessScript holds the raw owner pubkey (shown on every spend)');
  const asm = rpc(['decodescript', vault0.witnessScript]).asm;
  log('  witnessScript asm: ' + asm);

  // 2. Fund vault 0.
  const fundTxid = rpc(['sendtoaddress', vault0.address, '1.0'], 'funder');
  rpc(['generatetoaddress', 1, faddr], 'funder');
  const fundTx = rpc(['getrawtransaction', fundTxid, 'true']);
  const vout0 = fundTx.vout.find((o) => o.scriptPubKey.address === vault0.address);
  const val0 = Math.round(vout0.value * 1e8);
  log('  funded vault 0: ' + fundTxid + ':' + vout0.n + ' ' + val0 + ' sats');

  // 3. Owner REFRESH: spend vault 0 to the fresh vault 1. Signed by vault.js signWithMnemonic.
  const fee = 1000;
  const refresh = new bitcoin.Psbt({ network: NET });
  refresh.addInput({
    hash: fundTxid, index: vout0.n,
    witnessUtxo: { script: Buffer.from(vault0.scriptPubKey, 'hex'), value: BigInt(val0) },
    witnessScript: ws0,
    bip32Derivation: [{ masterFingerprint: Buffer.from(ownerRoot.fingerprint), path: "m/48'/1'/0'/2'/0/0", pubkey: Buffer.from(vault0.ownerPubkey, 'hex') }],
  });
  refresh.addOutput({ script: Buffer.from(vault1.scriptPubKey, 'hex'), value: BigInt(val0 - fee) });
  const pfile = path.join(datadir, 'refresh.psbt');
  fs.writeFileSync(pfile, refresh.toBase64() + '\n');
  const sfile = path.join(datadir, 'refresh.signed.psbt');
  const realLog = console.log; console.log = () => {};
  try { signWithMnemonic(pfile, 'signet', ownerMn, sfile); } finally { console.log = realLog; }
  const signed = bitcoin.Psbt.fromBase64(fs.readFileSync(sfile, 'utf8').trim(), { network: NET });
  check(signed.data.inputs[0].partialSig.length === 1, 'vault.js signed the refresh with the owner key (existing P2WSH signer, pkh() heir script)');
  const sig = Buffer.from(signed.data.inputs[0].partialSig[0].signature);
  signed.finalizeInput(0, () => ({ finalScriptWitness: witnessBuf([sig, ws0]) }));
  const refreshHex = signed.extractTransaction().toHex();
  const acc = rpc(['testmempoolaccept', JSON.stringify([refreshHex])]);
  check(acc[0].allowed === true, 'Bitcoin Core accepts the owner refresh (owner path, no waiting)');
  const refreshTxid = rpc(['sendrawtransaction', refreshHex]);
  rpc(['generatetoaddress', 1, faddr], 'funder');
  check(rpc(['getrawtransaction', refreshTxid, 'true']).confirmations === 1, 'refresh confirmed: ' + refreshTxid);

  // THE PROOF: the raw heir pubkey is nowhere in the refresh transaction.
  const raw = rpc(['getrawtransaction', refreshTxid]);
  check(!raw.includes(vault0.heirPubkey), 'raw heir pubkey (index 0) is NOT in the refresh tx hex');
  check(!raw.includes(vault1.heirPubkey), 'raw heir pubkey (index 1, the fresh one) is NOT in the refresh tx hex');
  check(raw.includes(vault0.heirKeyHash), 'the heir key HASH160 (index 0) IS in the refresh tx hex');
  check(raw.includes(vault0.ownerPubkey), 'the raw owner pubkey IS in the refresh tx hex (shown on every spend)');
  check(!raw.includes(vault1.heirKeyHash), 'the fresh heir key hash (index 1) is not in the refresh tx (it is only in the new output hash)');
  const dec = rpc(['decoderawtransaction', raw]);
  check(dec.vout[0].scriptPubKey.address === vault1.address, 'refresh pays the fresh vault address (index 1)');

  // 4. Heir tries too early, then after the delay. Heir uses the FRESH index 1 key.
  const refVout = 0;
  const val1 = val0 - fee;
  const heirKey1 = heirRoot.derivePath("m/48'/1'/0'/2'/0/1");
  const heirKey0 = heirRoot.derivePath("m/48'/1'/0'/2'/0/0");
  check(hex(heirKey1.publicKey) === vault1.heirPubkey, 'heir seed derives the fresh heir pubkey (index 1) from the tpub it shared');
  const ws1 = Buffer.from(vault1.witnessScript, 'hex');
  function heirSpend(key, payTo) {
    const t = new bitcoin.Transaction();
    t.version = 2;
    t.addInput(Buffer.from(refreshTxid, 'hex').reverse(), refVout, OLDER);
    t.addOutput(Buffer.from(bitcoin.address.toOutputScript(payTo, NET)), BigInt(val1 - fee));
    const h = t.hashForWitnessV0(0, ws1, BigInt(val1), bitcoin.Transaction.SIGHASH_ALL);
    const s = Buffer.from(bitcoin.script.signature.encode(Buffer.from(ecc.sign(h, key.privateKey)), bitcoin.Transaction.SIGHASH_ALL));
    t.setWitness(0, [s, Buffer.from(key.publicKey), Buffer.alloc(0), ws1]);
    return t.toHex();
  }
  const heirDest = rpc(['getnewaddress'], 'funder');
  const early = rpc(['testmempoolaccept', JSON.stringify([heirSpend(heirKey1, heirDest)])]);
  check(early[0].allowed === false && /non-BIP68-final/.test(early[0]['reject-reason']), 'heir spend right away is refused: ' + early[0]['reject-reason']);
  rpc(['generatetoaddress', OLDER - 2, faddr], 'funder'); // confirmations now OLDER-1
  const almost = rpc(['testmempoolaccept', JSON.stringify([heirSpend(heirKey1, heirDest)])]);
  check(almost[0].allowed === false, 'heir spend one block early is still refused');
  rpc(['generatetoaddress', 1, faddr], 'funder'); // confirmations now OLDER
  const wrong = rpc(['testmempoolaccept', JSON.stringify([heirSpend(heirKey0, heirDest)])]);
  check(wrong[0].allowed === false, 'after the delay, the PREVIOUS heir key (index 0) cannot spend the fresh vault: ' + wrong[0]['reject-reason']);
  const good = rpc(['testmempoolaccept', JSON.stringify([heirSpend(heirKey1, heirDest)])]);
  check(good[0].allowed === true, 'after the delay, the heir spends the fresh vault with the index-1 key' + (good[0].allowed ? '' : ' [' + good[0]['reject-reason'] + ']'));
  const heirHex = heirSpend(heirKey1, heirDest);
  const heirTxid = rpc(['sendrawtransaction', heirHex]);
  rpc(['generatetoaddress', 1, faddr], 'funder');
  check(rpc(['getrawtransaction', heirTxid, 'true']).confirmations === 1, 'heir spend confirmed: ' + heirTxid);
  check(heirHex.includes(vault1.heirPubkey), 'the heir path DOES show the heir pubkey (index 1) at that point, as expected');
  check(!heirHex.includes(vault0.heirPubkey), 'and the earlier index-0 heir pubkey never appears on chain');

  log('\nALL ' + ok + ' CHECKS PASSED (regtest, zero peers, fake keys)');
  log(JSON.stringify({ fundTxid, refreshTxid, heirTxid, vault0: vault0.address, vault1: vault1.address }));
} catch (e) {
  console.error('REHEARSAL FAILED: ' + (e && e.message ? e.message : e));
  process.exitCode = 1;
} finally {
  stop();
  setTimeout(() => { try { fs.rmSync(datadir, { recursive: true, force: true }); } catch (_) {} }, 3000);
}
