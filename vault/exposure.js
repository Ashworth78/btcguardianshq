'use strict';
// vault.js "exposure" command: READ-ONLY, OFFLINE key exposure check.
//
// Levels follow the draft BIP-362 "Output Public Key Exposure Classification"
// (v0.8.1, by duncan0k; a draft, not merged, not a standard):
//   EXPOSED_AT_REST   P2PK, bare multisig and Taproot outputs hold a key;
//                     hash types (P2PKH, P2WPKH, P2SH, P2WSH) already spent from
//   EXPOSED_ON_SPEND  hash types never spent from, with history checked as complete
//   NOT_EXPOSED       needs a post-quantum output type; none exists, never reported
//   UNDETERMINED      missing data or unknown type (fail closed: never "safer")
//
// No private keys, no network, nothing written. Signet/testnet only. Fake
// data only in the tests. This reduces quantum exposure by showing where to
// look. It does not change what Bitcoin can do today.
const fs = require('fs');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);

const NETWORK = bitcoin.networks.testnet; // signet shares tb1 addresses
const MAX_INPUT_BYTES = 5 * 1024 * 1024;
const MAX_OUTPUTS = 100000;
const DEFAULT_COUNT = 20;
const MAX_COUNT = 1000;
const TYPES = ['wpkh', 'pkh', 'sh-wpkh', 'tr', 'pk'];
const ENTRY_FIELDS = ['address', 'script', 'spent_before', 'history_complete', 'times_funded', 'amount_sats', 'label', 'witness_script'];

const MAINNET_MSG = 'Refusing: mainnet is not allowed in this test build.';

function checkNetwork(netName) {
  if (netName === 'mainnet' || netName === 'bitcoin') throw new Error(MAINNET_MSG);
  if (netName !== 'signet' && netName !== 'testnet') {
    throw new Error('Unknown network: ' + netName + ' (use signet or testnet)');
  }
}

// secp256k1 field prime, for checking that a pushed key is a real point.
const FIELD_P = 2n ** 256n - 2n ** 32n - 977n;
function modPow(b, e, m) {
  let r = 1n; b %= m;
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}
function liftX(x) {
  if (x < 0n || x >= FIELD_P) return null;
  const y2 = (modPow(x, 3n, FIELD_P) + 7n) % FIELD_P;
  const y = modPow(y2, (FIELD_P + 1n) / 4n, FIELD_P);
  return (y * y) % FIELD_P === y2 ? y : null;
}
// True if buf is a valid SEC key (33 or 65 bytes, incl. hybrid) or a valid
// 32-byte x-only key, as BIP-362 counts them.
function isKey(buf) {
  const b = Buffer.from(buf);
  if (b.length === 32) return liftX(BigInt('0x' + b.toString('hex'))) !== null;
  if (b.length !== 33 && b.length !== 65) return false;
  const x = BigInt('0x' + b.subarray(1, 33).toString('hex'));
  if (liftX(x) === null) return false;
  if (b.length === 33) return b[0] === 2 || b[0] === 3;
  if (![4, 6, 7].includes(b[0])) return false;
  const y = BigInt('0x' + b.subarray(33).toString('hex'));
  if (y >= FIELD_P || (y * y - modPow(x, 3n, FIELD_P) - 7n) % FIELD_P !== 0n) return false;
  return !((b[0] === 6 || b[0] === 7) && b[0] !== 6 + Number(y % 2n));
}

// Script instructions as [opcode, pushedBytes|null]; stops at an incomplete push.
function instructions(script) {
  const s = Buffer.from(script);
  const out = [];
  let pos = 0;
  while (pos < s.length) {
    const op = s[pos++];
    if (op <= 78) {
      let size = op;
      if (op >= 76) {
        const width = { 76: 1, 77: 2, 78: 4 }[op];
        if (pos + width > s.length) return { ops: out, complete: false };
        size = s.readUIntLE(pos, width);
        pos += width;
      }
      if (pos + size > s.length) return { ops: out, complete: false };
      out.push([op, s.subarray(pos, pos + size)]);
      pos += size;
    } else out.push([op, null]);
  }
  return { ops: out, complete: true };
}

function smallInt(op) {
  if (op === 0) return 0;
  if (op >= 81 && op <= 96) return op - 80;
  return null;
}

// Recognise the output type. Anything not clearly recognised is 'unknown'.
// Returns { type, commitsToHash, keys }.
function classifyScript(script) {
  const s = Buffer.from(script);
  const n = s.length;
  if (n > 0 && s[0] === 0x6a) return { type: 'OP_RETURN', kind: 'unknown' };
  if (n >= 4 && n <= 42) {
    const ver = smallInt(s[0]);
    if (ver !== null && s[1] === n - 2) {
      const len = n - 2;
      if (ver === 0 && len === 20) return { type: 'P2WPKH', kind: 'hash' };
      if (ver === 0 && len === 32) return { type: 'P2WSH', kind: 'hash' };
      if (ver === 0) return { type: 'witness v0, odd length', kind: 'unknown' };
      if (ver === 1 && len === 32) return { type: 'P2TR', kind: 'key', keys: [s.subarray(2)] };
      if (ver === 2 && len === 32) return { type: 'P2MR', kind: 'p2mr' };
      return { type: 'witness v' + ver, kind: 'unknown' };
    }
  }
  if (n === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac) {
    return { type: 'P2PKH', kind: 'hash' };
  }
  if (n === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87) return { type: 'P2SH', kind: 'hash' };
  const { ops, complete } = instructions(s);
  if (!complete) return { type: 'other', kind: 'unknown' };
  if (ops.length === 2 && ops[1][0] === 0xac && ops[0][1] && (ops[0][1].length === 33 || ops[0][1].length === 65)) {
    return { type: 'P2PK', kind: 'key', keys: [ops[0][1]] };
  }
  if (ops.length >= 3 && ops[ops.length - 1][0] === 0xae) {
    const m = smallInt(ops[0][0]);
    const k = smallInt(ops[ops.length - 2][0]);
    const keys = ops.slice(1, -2).map((o) => o[1]);
    if (m !== null && k !== null && m <= k && k === keys.length &&
        keys.every((x) => x && (x.length === 33 || x.length === 65))) {
      return { type: 'bare multisig', kind: 'key', keys };
    }
  }
  return { type: 'other', kind: 'unknown' };
}

function looksMainnet(addr) {
  return /^(bc1|BC1)/.test(addr) || /^[13][1-9A-HJ-NP-Za-km-z]{20,40}$/.test(addr);
}

function addressToScript(addr) {
  if (typeof addr !== 'string' || addr.length === 0) throw new Error('Empty address.');
  if (looksMainnet(addr)) throw new Error(MAINNET_MSG + ' (mainnet-style address: ' + addr.slice(0, 8) + '...)');
  try {
    return Buffer.from(bitcoin.address.toOutputScript(addr, NETWORK));
  } catch (e) {
    throw new Error('Not a valid signet/testnet address: ' + addr.slice(0, 12) + '...');
  }
}

function scriptToAddress(script) {
  try { return bitcoin.address.fromOutputScript(script, NETWORK); } catch { return null; }
}

// ---------- input list ----------
function readOutputsFile(file) {
  if (!fs.existsSync(file)) throw new Error('Input file not found: ' + file);
  const st = fs.statSync(file);
  if (!st.isFile()) throw new Error('Not a file: ' + file);
  if (st.size > MAX_INPUT_BYTES) throw new Error('Input file is too big (limit 5 MiB).');
  let j;
  try { j = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    throw new Error('Input is not valid JSON: ' + e.message);
  }
  const list = Array.isArray(j) ? j : j && Array.isArray(j.outputs) ? j.outputs : null;
  if (!list) throw new Error('Input must be a JSON list, or {"outputs": [...]}.');
  let fileComplete;
  if (!Array.isArray(j)) {
    for (const k of Object.keys(j)) {
      if (k !== 'outputs' && k !== 'history_complete') throw new Error('Unknown top-level field "' + k + '".');
    }
    if (j.history_complete !== undefined && typeof j.history_complete !== 'boolean') {
      throw new Error('"history_complete" must be true or false.');
    }
    fileComplete = j.history_complete;
  }
  if (list.length === 0) throw new Error('Input list is empty.');
  if (list.length > MAX_OUTPUTS) throw new Error('Too many outputs (limit ' + MAX_OUTPUTS + ').');
  const entries = list.map((e, i) => {
    const where = 'Input #' + i + ': ';
    if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error(where + 'must be an object.');
    for (const k of Object.keys(e)) {
      if (!ENTRY_FIELDS.includes(k)) throw new Error(where + 'unknown field "' + k + '".');
    }
    if ((e.address === undefined) === (e.script === undefined)) {
      throw new Error(where + 'give exactly one of "address" or "script".');
    }
    let script;
    if (e.address !== undefined) script = addressToScript(e.address);
    else {
      if (typeof e.script !== 'string' || !/^([0-9a-fA-F]{2})+$/.test(e.script) || e.script.length > 20000) {
        throw new Error(where + '"script" must be hex.');
      }
      script = Buffer.from(e.script, 'hex');
    }
    if (e.spent_before !== undefined && typeof e.spent_before !== 'boolean') {
      throw new Error(where + '"spent_before" must be true or false.');
    }
    if (e.history_complete !== undefined && typeof e.history_complete !== 'boolean') {
      throw new Error(where + '"history_complete" must be true or false.');
    }
    if (e.times_funded !== undefined && (!Number.isInteger(e.times_funded) || e.times_funded < 1)) {
      throw new Error(where + '"times_funded" must be a whole number, 1 or more.');
    }
    if (e.amount_sats !== undefined && (!Number.isSafeInteger(e.amount_sats) || e.amount_sats < 0)) {
      throw new Error(where + '"amount_sats" must be a whole number of sats.');
    }
    if (e.label !== undefined && (typeof e.label !== 'string' || e.label.length > 60)) {
      throw new Error(where + '"label" must be text, 60 characters or fewer.');
    }
    let witnessScript;
    if (e.witness_script !== undefined) {
      if (typeof e.witness_script !== 'string' || !/^([0-9a-fA-F]{2})+$/.test(e.witness_script) || e.witness_script.length > 20000) {
        throw new Error(where + '"witness_script" must be hex.');
      }
      witnessScript = Buffer.from(e.witness_script, 'hex');
      const spk = Buffer.concat([Buffer.from([0x00, 0x20]), Buffer.from(bitcoin.crypto.sha256(witnessScript))]);
      if (!spk.equals(script)) throw new Error(where + '"witness_script" does not match this P2WSH output (its SHA-256 is not the output hash).');
    }
    return {
      script, spentBefore: e.spent_before, historyComplete: e.history_complete,
      timesFunded: e.times_funded, amount: e.amount_sats, label: e.label, witnessScript,
    };
  });
  return { entries, historyComplete: fileComplete };
}

// ---------- descriptor (public keys only) ----------
function parseKey(expr) {
  const m = /^(?:\[([0-9a-fA-F]{8})((?:\/\d+[h'H])*)\])?([A-Za-z0-9]+)((?:\/\d+)*)(\/\*|\/<(\d+);(\d+)>\/\*)?$/.exec(expr);
  if (!m) {
    throw new Error('Cannot read the key in the descriptor. Expected [fingerprint/path]tpub.../<0;1>/* or tpub.../0/* (no hardened steps after the tpub).');
  }
  const base58 = m[3];
  if (/^(xpub|ypub|zpub|Ypub|Zpub)/.test(base58)) throw new Error(MAINNET_MSG + ' (mainnet-style key: ' + base58.slice(0, 4) + '...)');
  if (/^[xyztuv]prv/.test(base58)) throw new Error('STOP: that is a PRIVATE key. Give public keys only (tpub...).');
  if (!/^tpub/.test(base58)) throw new Error('Only tpub keys are supported (signet/testnet). Got: ' + base58.slice(0, 4) + '...');
  let node;
  try { node = bip32.fromBase58(base58, NETWORK); } catch (e) {
    throw new Error('Bad tpub: ' + e.message);
  }
  if (!node.isNeutered()) throw new Error('STOP: that is a PRIVATE key. Give public keys only (tpub...).');
  const fixed = m[4].split('/').filter(Boolean).map(Number);
  const origin = m[1] ? 'm' + (m[2] || '').replace(/'/g, 'h').replace(/H/g, 'h') : '...';
  let chains;
  if (m[6] !== undefined) {
    chains = [Number(m[6]), Number(m[7])];
    if (chains[0] === chains[1]) throw new Error('The two chains in <a;b> must differ.');
  } else if (m[5] === '/*') chains = [null]; // the chain is already in the fixed path
  else if (fixed.length === 0) chains = [0, 1]; // bare account tpub
  else throw new Error('The key needs /* or /<0;1>/* at the end.');
  if (fixed.some((x) => x >= 0x80000000) || chains.some((c) => c !== null && c >= 0x80000000)) {
    throw new Error('Hardened steps cannot be derived from a tpub.');
  }
  return { node, fixed, origin, chains };
}

function parseDescriptor(text, type) {
  const s = String(text).trim().replace(/#[a-z0-9]{8}$/, ''); // checksum, if any, is not verified
  let t = type === undefined || type === null ? 'wpkh' : type;
  let inner = s;
  const m = /^(wpkh|pkh|tr|pk)\((.*)\)$/.exec(s);
  const sh = /^sh\(wpkh\((.*)\)\)$/.exec(s);
  if (sh) { t = 'sh-wpkh'; inner = sh[1]; } else if (m) { t = m[1]; inner = m[2]; } else if (/^[a-z]+\(/.test(s)) {
    throw new Error('Unsupported descriptor. Supported: wpkh(), pkh(), sh(wpkh()), tr(KEY), pk(). For anything else use --input with scriptPubKeys.');
  }
  if (!TYPES.includes(t)) throw new Error('--type must be one of ' + TYPES.join(', '));
  if (type !== undefined && type !== null && (sh || m)) throw new Error('--type only works with a bare tpub, not with wpkh(...), tr(...) and the like.');
  return { type: t, key: parseKey(inner) };
}

function deriveOne(desc, chain, index) {
  const k = desc.key;
  let node = k.node;
  for (const step of k.fixed) node = node.derive(step);
  if (chain !== null) node = node.derive(chain);
  node = node.derive(index);
  const pub = Buffer.from(node.publicKey);
  let pay;
  if (desc.type === 'wpkh') pay = bitcoin.payments.p2wpkh({ pubkey: pub, network: NETWORK });
  else if (desc.type === 'pkh') pay = bitcoin.payments.p2pkh({ pubkey: pub, network: NETWORK });
  else if (desc.type === 'sh-wpkh') {
    pay = bitcoin.payments.p2sh({ redeem: bitcoin.payments.p2wpkh({ pubkey: pub, network: NETWORK }), network: NETWORK });
  } else if (desc.type === 'tr') pay = bitcoin.payments.p2tr({ internalPubkey: pub.subarray(1), network: NETWORK });
  else pay = bitcoin.payments.p2pk({ pubkey: pub, network: NETWORK });
  const steps = [...k.fixed, ...(chain === null ? [] : [chain]), index];
  return { script: Buffer.from(pay.output), path: k.origin + '/' + steps.join('/') };
}

function deriveAll(desc, count) {
  const out = [];
  for (const chain of desc.key.chains) {
    for (let i = 0; i < count; i++) out.push(deriveOne(desc, chain, i));
  }
  return out;
}

// Public-only descriptor for the standard BIP84 account of a mnemonic.
// Used when vault share files are given. The mnemonic is not printed.
function descriptorFromMnemonic(mnemonic) {
  const bip39 = require('bip39');
  const seed = bip39.mnemonicToSeedSync(mnemonic);
  const root = bip32.fromSeed(seed, NETWORK);
  seed.fill(0);
  const fp = Buffer.from(root.fingerprint).toString('hex');
  const tpub = root.derivePath("m/84'/1'/0'").neutered().toBase58();
  return 'wpkh([' + fp + "/84h/1h/0h]" + tpub + '/<0;1>/*)';
}

// ---------- the check ----------
// Levels follow draft BIP-362 "Output Public Key Exposure Classification"
// (v0.8.1; a draft, not merged, not a standard). Fail closed: missing data
// never gives a safer level.
const LEVELS = ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND', 'NOT_EXPOSED', 'UNDETERMINED'];
const ACTIONS = {
  EXPOSED_AT_REST: 'MIGRATE',
  EXPOSED_ON_SPEND: 'SWEEP_WHEN_SPENDING',
  NOT_EXPOSED: 'NONE',
  UNDETERMINED: 'MIGRATE',
};
const ADVICE = {
  EXPOSED_AT_REST: 'Move the funds to an output that is not exposed at rest, when a destination you trust is ready. Do not send more to this scriptPubKey.',
  EXPOSED_ON_SPEND: 'Stop giving this address out. When spending, spend every output with this scriptPubKey in one transaction and send no change back to it.',
  NOT_EXPOSED: 'No action.',
  UNDETERMINED: 'Treat like EXPOSED_AT_REST until more history is checked.',
};

// What a P2WSH witnessScript shows once it is spent: raw public keys, and keys held
// only as a hash (DUP HASH160 <20 bytes> EQUALVERIFY CHECKSIG[VERIFY], i.e. miniscript pkh()).
function scriptKeyExposure(witnessScript) {
  const { ops } = instructions(witnessScript);
  let rawKeys = 0;
  let keyHashes = 0;
  ops.forEach(([op, data], i) => {
    if (!data) return;
    if ((data.length === 33 || data.length === 65) && isKey(data)) rawKeys++;
    if (data.length === 20 && i >= 2 && ops[i - 2][0] === 0x76 && ops[i - 1][0] === 0xa9 &&
        i + 2 < ops.length && ops[i + 1][0] === 0x88 && (ops[i + 2][0] === 0xac || ops[i + 2][0] === 0xad)) keyHashes++;
  });
  return { rawKeys, keyHashes };
}

function judge(script, spentBefore, historyComplete, timesFunded) {
  const c = classifyScript(script);
  const note = [];
  let level;
  let why;
  if (c.kind === 'key') {
    if (c.keys.some(isKey)) {
      level = 'EXPOSED_AT_REST';
      why = c.type === 'P2TR' ? 'Taproot: the output key is on the chain at rest'
        : c.type === 'P2PK' ? 'the public key is in the output'
          : 'public keys are in the output';
    } else {
      level = 'UNDETERMINED';
      why = c.type + ' output with no valid public key in it';
    }
  } else if (c.kind === 'hash') {
    if (spentBefore === true) {
      level = 'EXPOSED_AT_REST';
      why = 'this scriptPubKey was already spent from: its key or script was shown then';
    } else if (historyComplete === true) {
      level = 'EXPOSED_ON_SPEND';
      why = 'hash only; nothing found that shows its key, and you say every confirmed transaction was checked';
    } else {
      level = 'UNDETERMINED';
      why = spentBefore === false
        ? 'never spent from, but the history is not marked complete (the key may be public elsewhere)'
        : 'no spend history given';
    }
  } else if (c.kind === 'p2mr') {
    // We cannot read revealed leaves. Like the BIP-362 reference, P2MR is
    // never EXPOSED_AT_REST from a spend count alone.
    note.push('witness v2 = P2MR (BIP-360). Before BIP-360 activates, anyone can spend it.');
    if (historyComplete === true) {
      level = 'EXPOSED_ON_SPEND';
      why = 'P2MR has no key path; you say every confirmed transaction was checked';
    } else {
      level = 'UNDETERMINED';
      why = 'P2MR with no complete history';
    }
  } else {
    level = 'UNDETERMINED';
    why = 'script type not recognised (' + c.type + ')';
  }
  if (timesFunded > 1 && c.kind === 'hash') {
    note.push('address reused (' + timesFunded + ' payments in). Reuse alone shows no key, but one spend would show it for every coin here.');
  }
  return { type: c.type, level, why, note };
}

function checkExposure(entries, defaults = {}) {
  const rows = entries.map((e) => ({
    ...e,
    ...judge(e.script, e.spentBefore, e.historyComplete !== undefined ? e.historyComplete : defaults.historyComplete, e.timesFunded),
    keys: e.witnessScript ? scriptKeyExposure(e.witnessScript) : undefined,
  }));
  const counts = {};
  for (const l of LEVELS) counts[l] = 0;
  let atRestSats = 0n;
  let anyAmount = false;
  for (const r of rows) {
    counts[r.level]++;
    if (r.amount !== undefined) { anyAmount = true; if (r.level === 'EXPOSED_AT_REST') atRestSats += BigInt(r.amount); }
  }
  return { rows, counts, atRestSats: anyAmount ? atRestSats : null };
}

function printReport(res, { network, source }) {
  const { rows, counts } = res;
  console.log('READ-ONLY, OFFLINE: nothing is signed, written or sent.');
  console.log('Levels follow draft BIP-362 v0.8.1 (a draft by duncan0k, not merged, not a standard).');
  console.log('Network:', network);
  console.log('Source:', source);
  console.log('Outputs checked:', rows.length);
  console.log('');
  rows.forEach((r, i) => {
    const addr = scriptToAddress(r.script) || '(script ' + Buffer.from(r.script).toString('hex').slice(0, 24) + '...)';
    console.log('  #' + i + ' ' + r.level + ' (' + ACTIONS[r.level] + ')');
    console.log('       ' + r.type + '  ' + addr + (r.path ? '  ' + r.path : '') +
      (r.label ? '  "' + r.label + '"' : '') + (r.amount !== undefined ? '  ' + r.amount + ' sats' : ''));
    console.log('       ' + r.why);
    for (const n of r.note) console.log('       NOTE: ' + n);
    if (r.keys) {
      console.log('       witnessScript: ' + r.keys.rawKeys + ' raw public key(s) shown on any spend; ' +
        r.keys.keyHashes + ' key(s) held as a hash (shown as the hash, not the key, unless the path that needs that key is used)');
    }
  });
  console.log('');
  console.log('Summary');
  for (const l of LEVELS) console.log('  ' + (l + ':').padEnd(19) + counts[l]);
  if (res.atRestSats !== null) console.log('  Value at EXPOSED_AT_REST outputs: ' + res.atRestSats + ' sats');
  console.log('');
  console.log('What this means:');
  console.log('  Bitcoin has no quantum-resistant signatures today, so no tool can add them yet.');
  console.log('  This check shows where a public key is already visible on the chain. Keeping');
  console.log('  coins at never-used hash-type addresses reduces quantum exposure, because the');
  console.log('  key is only shown when the coins are spent. Taproot shows its output key from');
  console.log('  the start. NOT_EXPOSED needs a post-quantum output type, which does not exist yet.');
  console.log('  Unknown or missing history gives UNDETERMINED, never a safer level.');
  console.log('  Levels use confirmed chain data only. A key shared as an xpub, or seen in an');
  console.log('  unconfirmed transaction or on a fork, is not counted.');
  const seen = LEVELS.filter((l) => counts[l] > 0 && l !== 'NOT_EXPOSED');
  if (seen.length) {
    console.log('');
    console.log('Minimum advice (BIP-362 Appendix A):');
    for (const l of seen) console.log('  ' + l + ': ' + ADVICE[l]);
    console.log('  Try any move on Signet first. This tool does not move anything.');
  }
  if (counts.UNDETERMINED) {
    console.log('  To firm up UNDETERMINED hash outputs, add "spent_before": true or false and, only');
    console.log('  after checking every confirmed transaction on a full node, "history_complete": true.');
  }
}

function runExposure({ inputFile, descriptor, type, count, network, mnemonic, historyComplete }) {
  checkNetwork(network);
  if (count !== null && count !== undefined && (!Number.isInteger(count) || count < 1 || count > MAX_COUNT)) {
    throw new Error('--count must be a whole number from 1 to ' + MAX_COUNT);
  }
  const n = count || DEFAULT_COUNT;
  if (!inputFile && !descriptor && !mnemonic) {
    throw new Error('exposure needs --input FILE, --descriptor TEXT, or share files.');
  }
  if (type && !descriptor) throw new Error('--type only works with --descriptor.');
  if (descriptor && mnemonic) throw new Error('Give either --descriptor or share files, not both.');
  let desc = null;
  let source;
  if (descriptor) { desc = parseDescriptor(descriptor, type); source = 'descriptor (' + desc.type + ')'; }
  if (mnemonic) { desc = parseDescriptor(descriptorFromMnemonic(mnemonic)); source = 'vault shares (wpkh, public keys only)'; }

  let entries;
  let complete = historyComplete === true;
  if (inputFile) {
    const read = readOutputsFile(inputFile);
    entries = read.entries;
    if (read.historyComplete === true) complete = true;
    source = (desc ? source + ' + ' : '') + 'input file';
    if (desc) {
      const own = new Map(deriveAll(desc, n).map((d) => [d.script.toString('hex'), d.path]));
      let matched = 0;
      entries.forEach((e) => {
        const p = own.get(Buffer.from(e.script).toString('hex'));
        if (p) { e.path = p; matched++; }
      });
      source += ' (' + matched + ' of ' + entries.length + ' match the first ' + n + ' addresses per chain)';
    }
  } else {
    entries = deriveAll(desc, n).map((d) => ({ script: d.script, path: d.path }));
  }
  const res = checkExposure(entries, { historyComplete: complete });
  printReport(res, { network, source });
  return res;
}

module.exports = { classifyScript, scriptKeyExposure, checkExposure, parseDescriptor, deriveAll, descriptorFromMnemonic, readOutputsFile, runExposure, DEFAULT_COUNT, MAX_COUNT };
