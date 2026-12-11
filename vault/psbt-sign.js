'use strict';
// vault.js "sign" command, READ-ONLY step: decode a PSBT and show what it
// would spend. No keys, no seed words, no signing, nothing written.
const fs = require('fs');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
bitcoin.initEccLib(ecc);

function signReadOnly(psbtFile, netName = 'signet') {
  if (netName === 'mainnet' || netName === 'bitcoin') {
    throw new Error('Refusing: mainnet is not allowed in this test build.');
  }
  if (netName !== 'signet' && netName !== 'testnet') {
    throw new Error('Unknown network: ' + netName + ' (use signet or testnet)');
  }
  const network = bitcoin.networks.testnet; // signet shares tb1 addresses
  if (!fs.existsSync(psbtFile)) throw new Error('PSBT file not found: ' + psbtFile);
  const text = fs.readFileSync(psbtFile, 'utf8').trim();
  if (!text.startsWith('cHNidP8')) throw new Error('Not a base64 PSBT (should start cHNidP8).');
  const psbt = bitcoin.Psbt.fromBase64(text, { network });
  const isMainPath = (d) => /^m\/\d+'\/0'/.test(d.path);
  const all = [...psbt.data.inputs, ...psbt.data.outputs];
  if (all.some((x) => [...(x.bip32Derivation || []), ...(x.tapBip32Derivation || [])].some(isMainPath))) {
    throw new Error('Refusing: PSBT has mainnet key paths (coin type 0).');
  }
  let inTotal = 0n;
  console.log('READ-ONLY: nothing will be signed.');
  console.log('Network:', netName);
  console.log('Inputs:', psbt.inputCount);
  psbt.data.inputs.forEach((inp, i) => {
    const txin = psbt.txInputs[i];
    const txid = Buffer.from(txin.hash).reverse().toString('hex');
    let utxo = inp.witnessUtxo;
    if (!utxo && inp.nonWitnessUtxo) {
      const prev = bitcoin.Transaction.fromBuffer(inp.nonWitnessUtxo);
      if (prev.getId() !== txid) throw new Error(`Input ${i}: nonWitnessUtxo does not match txid.`);
      utxo = prev.outs[txin.index];
    }
    if (!utxo) throw new Error(`Input ${i} has no UTXO data; cannot check amount.`);
    const v = BigInt(utxo.value);
    inTotal += v;
    let addr = '(unknown script)';
    try { addr = bitcoin.address.fromOutputScript(utxo.script, network); } catch {}
    const sigs = (inp.partialSig || []).length;
    console.log(`  #${i} ${txid}:${txin.index}  ${v} sats  ${addr}  partial sigs: ${sigs}`);
  });
  let outTotal = 0n;
  console.log('Outputs:', psbt.txOutputs.length);
  psbt.txOutputs.forEach((o, i) => {
    const v = BigInt(o.value);
    outTotal += v;
    console.log(`  #${i} ${o.address || '(non-address script)'}  ${v} sats`);
  });

  const fee = inTotal - outTotal;
  if (fee < 0n) throw new Error('Outputs exceed inputs: invalid PSBT.');
  console.log('Total in: ', inTotal.toString(), 'sats');
  console.log('Total out:', outTotal.toString(), 'sats');
  console.log('Fee:      ', fee.toString(), 'sats');
  if (fee > 50000n) console.log('WARNING: fee is over 50,000 sats. Check carefully.');
  return { inTotal, outTotal, fee, psbt };
}

// Default size of the fallback scan: this many receive and this many change
// addresses on m/84'/1'/0'. Change it with --gap-limit (sign command).
const DEFAULT_GAP_LIMIT = 1000;
const MAX_GAP_LIMIT = 100000;

function checkGapLimit(n) {
  if (!Number.isInteger(n) || n < 1 || n > MAX_GAP_LIMIT) {
    throw new Error('Gap limit must be a whole number from 1 to ' + MAX_GAP_LIMIT + '.');
  }
  return n;
}

function isP2wpkh(script) {
  return script.length === 22 && script[0] === 0x00 && script[1] === 0x14;
}

// Find which of our keys owns a P2WPKH input on m/84'/1'/0' (signet/testnet BIP84).
// Returns { key, via, note }. key is null when nothing was found, and note says why.
//  1. If the PSBT input has bip32Derivation, use it: take the entry whose
//     fingerprint matches this seed, derive that exact path, and require that
//     the derived public key equals the entry's public key AND that its P2WPKH
//     script equals the input's script. Any inconsistency throws. If no entry
//     matches this seed's fingerprint, the input is not ours: no scan is done.
//  2. Only when the input has no derivation info at all, scan receive and change
//     addresses up to gapLimit each. Matching is by script, so it is exact.
// tapBip32Derivation belongs to taproot inputs, which this tool does not sign;
// on a P2WPKH input it is treated as unusable derivation info (no guessing).
function findKey(root, inp, script, network, opts = {}) {
  const gap = checkGapLimit(opts.gapLimit === undefined ? DEFAULT_GAP_LIMIT : opts.gapLimit);
  const spk = Buffer.from(script);
  if (!isP2wpkh(spk)) return { key: null, via: null, note: 'not a P2WPKH input' };
  const account = root.derivePath("m/84'/1'/0'");
  const scriptOf = (child) =>
    Buffer.from(bitcoin.payments.p2wpkh({ pubkey: Buffer.from(child.publicKey), network }).output);

  const derivs = (inp && inp.bip32Derivation) || [];
  const tapDerivs = (inp && inp.tapBip32Derivation) || [];
  if (derivs.length > 0) {
    const fp = Buffer.from(root.fingerprint);
    const mine = derivs.filter((d) => Buffer.from(d.masterFingerprint).equals(fp));
    if (mine.length === 0) {
      return {
        key: null, via: null,
        note: 'the PSBT says this input belongs to a different key (fingerprint '
          + Buffer.from(derivs[0].masterFingerprint).toString('hex')
          + ', this seed is ' + fp.toString('hex') + '); refusing to guess',
      };
    }
    for (const d of mine) {
      const m = /^m\/84'\/1'\/0'\/([01])\/(\d{1,10})$/.exec(d.path);
      if (!m || Number(m[2]) > 0x7fffffff) {
        throw new Error("Refusing key path outside m/84'/1'/0'/[0|1]/N for a P2WPKH input: " + d.path);
      }
      const child = account.derive(Number(m[1])).derive(Number(m[2]));
      if (!Buffer.from(child.publicKey).equals(Buffer.from(d.pubkey))) {
        throw new Error('BIP32 derivation pubkey mismatch at ' + d.path + ': refusing to sign.');
      }
      if (!scriptOf(child).equals(spk)) {
        throw new Error('Key at ' + d.path + " does not match this input's script: refusing to sign.");
      }
      return { key: child, via: 'bip32Derivation', note: d.path };
    }
  }
  if (tapDerivs.length > 0) {
    return { key: null, via: null, note: 'only taproot derivation data on a P2WPKH input; not supported' };
  }

  // No derivation info at all: bounded scan.
  for (const chain of [0, 1]) {
    const chainNode = account.derive(chain);
    for (let n = 0; n < gap; n++) {
      const child = chainNode.derive(n);
      if (scriptOf(child).equals(spk)) {
        return { key: child, via: 'scan', note: "m/84'/1'/0'/" + chain + '/' + n };
      }
    }
  }
  return {
    key: null, via: 'scan',
    note: 'no key found: no derivation info in the PSBT, and none of the first ' + gap
      + " receive and " + gap + " change addresses on m/84'/1'/0' match. "
      + 'If the key is further along, use --gap-limit N.',
  };
}
// Fallback for P2WSH miniscript inputs: match via witnessScript and bip32Derivation.
function findWshKey(root, inp, script, network) {
  if (!inp.witnessScript || !inp.bip32Derivation || inp.bip32Derivation.length === 0) return null;
  const pay = bitcoin.payments.p2wsh({ redeem: { output: Buffer.from(inp.witnessScript), network }, network });
  if (!Buffer.from(pay.output).equals(Buffer.from(script))) return null;
  const fp = Buffer.from(root.fingerprint);
  const chunks = bitcoin.script.decompile(Buffer.from(inp.witnessScript));
  for (const d of inp.bip32Derivation) {
    if (!Buffer.from(d.masterFingerprint).equals(fp)) continue;
    if (!/^m\/(84'\/1'\/0'|48'\/1'\/0'\/2')\/[01]\/\d+$/.test(d.path)) throw new Error(`Refusing key path outside m/84'/1'/0'/ or m/48'/1'/0'/2'/: ${d.path}`);    
    const child = root.derivePath(d.path);
    const pub = Buffer.from(child.publicKey);
    if (!pub.equals(Buffer.from(d.pubkey))) throw new Error(`BIP32 derivation pubkey mismatch at ${d.path}`);
    const h160 = bitcoin.crypto.hash160(pub);
    if (chunks && chunks.some((c) => c instanceof Uint8Array && (Buffer.from(c).equals(pub) || Buffer.from(c).equals(h160)))) return child;
  }
  return null;
}

function signWithMnemonic(psbtFile, netName, mnemonic, outFile, opts = {}) {
  const gapLimit = checkGapLimit(opts.gapLimit === undefined ? DEFAULT_GAP_LIMIT : opts.gapLimit);
  const bip39 = require('bip39');
  const { BIP32Factory } = require('bip32');
  const network = bitcoin.networks.testnet;
  if (fs.existsSync(outFile)) throw new Error('Output file already exists: ' + outFile);
  const { psbt } = signReadOnly(psbtFile, netName);
  const root = BIP32Factory(ecc).fromSeed(bip39.mnemonicToSeedSync(mnemonic), network);
  let signed = 0;
  const notes = [];
  psbt.data.inputs.forEach((inp, i) => {
    const txin = psbt.txInputs[i];
    const utxo = inp.witnessUtxo ||
      (inp.nonWitnessUtxo && bitcoin.Transaction.fromBuffer(inp.nonWitnessUtxo).outs[txin.index]);
    const found = findKey(root, inp, utxo.script, network, { gapLimit });
    let key = found.key;
    let how = found.via ? found.via + ' ' + found.note : '';
    if (!key) {
      key = findWshKey(root, inp, utxo.script, network);
      if (key) how = 'bip32Derivation (P2WSH)';
    }
    if (!key) {
      console.log('  #' + i + ' not ours, skipped');
      if (found.note && found.note !== 'not a P2WPKH input') {
        console.log('      ' + found.note);
        notes.push('#' + i + ': ' + found.note);
      }
      return;
    }
    psbt.signInput(i, key);
    if (!psbt.validateSignaturesOfInput(i, (pub, hash, sig) => ecc.verify(hash, pub, sig))) {
      throw new Error('Input ' + i + ': signature check failed.');
    }
    console.log('  #' + i + ' signed (' + how + ')');
    signed++;
  });
  if (signed === 0) {
    throw new Error('No inputs belong to these shares. Nothing signed.' +
      (notes.length ? '\n  ' + notes.join('\n  ') : ''));
  }
  fs.writeFileSync(outFile, psbt.toBase64() + '\n');
  console.log(`Signed ${signed} input(s). Wrote ${outFile}`);
}

function showAddress(mnemonic) {
  const bip39 = require('bip39');
  const { BIP32Factory } = require('bip32');
  const network = bitcoin.networks.testnet;
  const root = BIP32Factory(ecc).fromSeed(bip39.mnemonicToSeedSync(mnemonic), network);
  const child = root.derivePath("m/84'/1'/0'/0/0");
  const pay = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(child.publicKey), network });
  console.log("Receive address (m/84'/1'/0'/0/0, signet/testnet):");
  console.log(pay.address);
}
function showDescriptor(mnemonic, netName = 'signet') {
  if (netName === 'mainnet' || netName === 'bitcoin') {
    throw new Error('Refusing: mainnet is not allowed in this test build.');
  }
  if (netName !== 'signet' && netName !== 'testnet') {
    throw new Error('Unknown network: ' + netName + ' (use signet or testnet)');
  }
  const bip39 = require('bip39');
  const { BIP32Factory } = require('bip32');
  const network = bitcoin.networks.testnet;
  const seed = bip39.mnemonicToSeedSync(mnemonic);
  const root = BIP32Factory(ecc).fromSeed(seed, network);
  seed.fill(0);
  const fp = Buffer.from(root.fingerprint).toString('hex');
  const acct = root.derivePath("m/84'/1'/0'");
  const tpub = acct.neutered().toBase58();
  seed.fill(0);
  const first = acct.derive(0).derive(0);
  const pay = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(first.publicKey), network });
  console.log(`Watch-only descriptor (${netName}, public only - NO private keys):`);
  console.log(`wpkh([${fp}/84h/1h/0h]${tpub}/<0;1>/*)`);
  console.log('');
  console.log('Bitcoin Core before 28.0 - import these two separately:');
  console.log('Receive (internal: false):');
  console.log(`wpkh([${fp}/84h/1h/0h]${tpub}/0/*)`);
  console.log('Change (internal: true):');
  console.log(`wpkh([${fp}/84h/1h/0h]${tpub}/1/*)`);
  console.log("First receive address (m/84'/1'/0'/0/0):");
  console.log(pay.address);
}

function showXpub(mnemonic, netName = 'signet') {
  if (netName === 'mainnet' || netName === 'bitcoin') {
    throw new Error('Refusing: mainnet is not allowed in this test build.');
  }
  if (netName !== 'signet' && netName !== 'testnet') {
    throw new Error('Unknown network: ' + netName + ' (use signet or testnet)');
  }
  const bip39 = require('bip39');
  const { BIP32Factory } = require('bip32');
  const network = bitcoin.networks.testnet;
  const seed = bip39.mnemonicToSeedSync(mnemonic);
  const root = BIP32Factory(ecc).fromSeed(seed, network);
  const fp = Buffer.from(root.fingerprint).toString('hex');
  const acct = root.derivePath("m/48'/1'/0'/2'");
  const tpub = acct.neutered().toBase58();
  seed.fill(0);
  console.log(`Multisig key (BIP48 m/48'/1'/0'/2', ${netName}, public only - NO private keys):`);
  console.log(`[${fp}/48h/1h/0h/2h]${tpub}`);
}

module.exports = { DEFAULT_GAP_LIMIT, MAX_GAP_LIMIT, findKey, signReadOnly, signWithMnemonic, showAddress, showDescriptor, showXpub };
