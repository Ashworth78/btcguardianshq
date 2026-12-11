'use strict';

// FAKE DATA ONLY. This suite does not contact a node, use real keys, or
// establish that this unaudited prototype is suitable for real funds.
// PSBTs are built in memory with throwaway seeds and written only to
// temporary scratch directories that are deleted after each test.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const NETWORK = bitcoin.networks.testnet; // signet shares tb1 addresses
const CLI = path.resolve(__dirname, '..', 'vault.js');
const FAKE_TXID = Buffer.alloc(32, 0xaa);
const FAKE_TXID_HEX = 'aa'.repeat(32);

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-vault-fake-psbt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, { cwd, input = '' } = {}) {
  // Deliberately do not inherit NODE_OPTIONS, credentials or VAULT_TEST_PASSPHRASE.
  const env = { PATH: process.env.PATH || '' };
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd, env, encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024,
    input, windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, `CLI killed by ${result.signal}`);
  result.output = result.stdout + result.stderr;
  return result;
}

function keyAt(seedByte, pathStr) {
  const root = bip32.fromSeed(Buffer.alloc(32, seedByte), NETWORK);
  const child = root.derivePath(pathStr);
  const pay = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(child.publicKey), network: NETWORK });
  return { root, child, pay, address: pay.address, script: pay.output };
}

// Throwaway in-memory keys only. Seed byte 1 is the "source" wallet; 2 and 3 are distinct recipients.
const SRC = keyAt(1, "m/84'/1'/0'/0/0");
const CHANGE = keyAt(1, "m/84'/1'/0'/1/0");
const DEST_A = keyAt(2, "m/84'/1'/0'/0/0");
const DEST_B = keyAt(3, "m/84'/1'/0'/0/0");

function writePsbt(dir, name, { inputSats, outputs, derivationPath }) {
  const psbt = new bitcoin.Psbt({ network: NETWORK });
  const input = {
    hash: FAKE_TXID,
    index: 0,
    witnessUtxo: { script: SRC.script, value: BigInt(inputSats) },
  };
  if (derivationPath) {
    input.bip32Derivation = [{
      masterFingerprint: Buffer.from(SRC.root.fingerprint),
      path: derivationPath,
      pubkey: Buffer.from(SRC.child.publicKey),
    }];
  }
  psbt.addInput(input);
  for (const o of outputs) {
    psbt.addOutput({ address: o.address, value: BigInt(o.value) });
  }
  const file = path.join(dir, name);
  fs.writeFileSync(file, psbt.toBase64() + '\n');
  return file;
}

function noSignedFile(dir, psbtFile) {
  const expected = psbtFile.replace(/\.psbt$/, '') + '.signed.psbt';
  assert.equal(fs.existsSync(expected), false, `must not write ${path.basename(expected)}`);
  const extras = fs.readdirSync(dir).filter((n) => n.includes('signed'));
  assert.deepEqual(extras, [], `unexpected signed artifacts: ${extras.join(', ')}`);
}

function assertInspection(stdout, { network = 'signet', inputSats, outputs, fee, totals = true }) {
  assert.match(stdout, /READ-ONLY: nothing will be signed\./);
  assert.match(stdout, new RegExp(`Network: ${network}`));
  assert.match(stdout, /Inputs: 1/);
  assert.match(
    stdout,
    new RegExp(`#0 ${FAKE_TXID_HEX}:0  ${inputSats} sats  ${SRC.address}  partial sigs: 0`)
  );
  assert.match(stdout, new RegExp(`Outputs: ${outputs.length}`));
  outputs.forEach((o, i) => {
    assert.match(stdout, new RegExp(`#${i} ${o.address}  ${o.value} sats`));
  });
  if (totals) {
    const outTotal = outputs.reduce((sum, o) => sum + o.value, 0);
    assert.match(stdout, new RegExp(`Total in:\\s+${inputSats} sats`));
    assert.match(stdout, new RegExp(`Total out:\\s*${outTotal} sats`));
    assert.match(stdout, new RegExp(`Fee:\\s+${fee} sats`));
  }
}

function dummyShares(dir) {
  return [1, 2, 3].map((i) => {
    const file = path.join(dir, `dummy-share-${i}.json`);
    fs.writeFileSync(file, JSON.stringify({ dummy: true, index: i }) + '\n');
    return file;
  });
}

test('offline PSBT sign tests', { concurrency: false }, async t => {
  await t.test('sign read-only mode prints inputs, outputs, fee and total, writes no signed file', t => {
    const dir = scratch(t);
    const outputs = [
      { address: DEST_A.address, value: 60000 },
      { address: CHANGE.address, value: 39000 },
    ];
    const file = writePsbt(dir, 'readonly.psbt', { inputSats: 100000, outputs });
    const before = fs.readdirSync(dir).sort();
    const original = fs.readFileSync(file);
    const result = cli(['sign', '--psbt', file, '--network', 'signet'], { cwd: dir });
    assert.equal(result.status, 0, result.output);
    assert.equal(result.stderr, '');
    assertInspection(result.stdout, { inputSats: 100000, outputs, fee: 1000 });
    noSignedFile(dir, file);
    assert.deepEqual(fs.readdirSync(dir).sort(), before, 'read-only mode must not write any files');
    assert.deepEqual(fs.readFileSync(file), original, 'must not modify the input PSBT');
  });

  await t.test('sign prints a high-fee WARNING when fee is over 50,000 sats', t => {
    const dir = scratch(t);
    const highOutputs = [{ address: DEST_A.address, value: 40000 }];
    const highFile = writePsbt(dir, 'high-fee.psbt', { inputSats: 100000, outputs: highOutputs });
    const high = cli(['sign', '--psbt', highFile, '--network', 'signet'], { cwd: dir });
    assert.equal(high.status, 0, high.output);
    assertInspection(high.stdout, { inputSats: 100000, outputs: highOutputs, fee: 60000 });
    assert.match(high.stdout, /WARNING: fee is over 50,000 sats\. Check carefully\./);
    noSignedFile(dir, highFile);

    // Boundary: the warning is fee > 50000, so 50000 sats must not warn, 50001 must.
    const atLimit = cli(['sign', '--psbt', writePsbt(dir, 'fee-50000.psbt', {
      inputSats: 100000, outputs: [{ address: DEST_A.address, value: 50000 }],
    }), '--network', 'signet'], { cwd: dir });
    assert.equal(atLimit.status, 0, atLimit.output);
    assert.match(atLimit.stdout, /Fee:\s+50000 sats/);
    assert.doesNotMatch(atLimit.stdout, /WARNING: fee is over 50,000 sats/);

    const over = cli(['sign', '--psbt', writePsbt(dir, 'fee-50001.psbt', {
      inputSats: 100000, outputs: [{ address: DEST_A.address, value: 49999 }],
    }), '--network', 'signet'], { cwd: dir });
    assert.equal(over.status, 0, over.output);
    assert.match(over.stdout, /Fee:\s+50001 sats/);
    assert.match(over.stdout, /WARNING: fee is over 50,000 sats\. Check carefully\./);
  });

  await t.test('sign rejects a PSBT whose outputs exceed inputs', t => {
    const dir = scratch(t);
    const outputs = [{ address: DEST_A.address, value: 100001 }];
    const file = writePsbt(dir, 'neg-fee.psbt', { inputSats: 100000, outputs });
    const result = cli(['sign', '--psbt', file, '--network', 'signet'], { cwd: dir });
    assert.notEqual(result.status, 0, 'invalid PSBT must fail');
    assert.match(result.stderr, /ERROR: Outputs exceed inputs: invalid PSBT\./, result.output);
    // Inspection of inputs/outputs is printed before the fee check fails.
    assertInspection(result.stdout, { inputSats: 100000, outputs, fee: 0, totals: false });
    assert.doesNotMatch(result.stdout, /Total in:|Fee:/);
    noSignedFile(dir, file);
  });

  await t.test('sign refuses a PSBT with a mainnet derivation key path', t => {
    const dir = scratch(t);
    const outputs = [{ address: DEST_A.address, value: 99000 }];

    const mainFile = writePsbt(dir, 'mainnet-path.psbt', {
      inputSats: 100000, outputs, derivationPath: "m/84'/0'/0'/0/0",
    });
    const refused = cli(['sign', '--psbt', mainFile, '--network', 'signet'], { cwd: dir });
    assert.notEqual(refused.status, 0, 'mainnet key path must be refused');
    assert.match(refused.stderr, /ERROR: Refusing: PSBT has mainnet key paths \(coin type 0\)\./, refused.output);
    assert.equal(refused.stdout, '', 'must refuse before printing inspection');
    noSignedFile(dir, mainFile);

    // Control: the same PSBT with a signet/testnet coin-type path is accepted.
    const testFile = writePsbt(dir, 'testnet-path.psbt', {
      inputSats: 100000, outputs, derivationPath: "m/84'/1'/0'/0/0",
    });
    const allowed = cli(['sign', '--psbt', testFile, '--network', 'signet'], { cwd: dir });
    assert.equal(allowed.status, 0, allowed.output);
    assertInspection(allowed.stdout, { inputSats: 100000, outputs, fee: 1000 });
    noSignedFile(dir, testFile);
  });

  await t.test('sign refuses --network mainnet before reading or signing', t => {
    const dir = scratch(t);
    const missing = path.join(dir, 'does-not-exist.psbt');
    const mainnet = cli(['sign', '--psbt', missing, '--network', 'mainnet'], { cwd: dir });
    assert.notEqual(mainnet.status, 0, 'mainnet must be refused');
    assert.match(mainnet.stderr, /ERROR: Refusing: mainnet is not allowed in this test build\./, mainnet.output);
    assert.doesNotMatch(mainnet.output, /PSBT file not found/);
    assert.equal(mainnet.stdout, '');
    assert.equal(fs.existsSync(missing), false);

    const bitcoinNet = cli(['sign', '--psbt', missing, '--network', 'bitcoin'], { cwd: dir });
    assert.notEqual(bitcoinNet.status, 0);
    assert.match(bitcoinNet.stderr, /ERROR: Refusing: mainnet is not allowed in this test build\./, bitcoinNet.output);
    assert.doesNotMatch(bitcoinNet.output, /PSBT file not found/);

    // Even when a valid signet PSBT is present, mainnet is refused before it is read.
    const file = writePsbt(dir, 'present.psbt', {
      inputSats: 100000, outputs: [{ address: DEST_A.address, value: 99000 }],
    });
    const original = fs.readFileSync(file);
    const withFile = cli(['sign', '--psbt', file, '--network', 'mainnet'], { cwd: dir });
    assert.notEqual(withFile.status, 0);
    assert.match(withFile.stderr, /ERROR: Refusing: mainnet is not allowed in this test build\./, withFile.output);
    assert.doesNotMatch(withFile.stdout, /READ-ONLY|Inputs:|Fee:/);
    assert.deepEqual(fs.readFileSync(file), original);
    noSignedFile(dir, file);
  });

  await t.test('sign without typing yes refuses to sign and writes no signed file', t => {
    const dir = scratch(t);
    const file = writePsbt(dir, 'confirm.psbt', {
      inputSats: 100000, outputs: [{ address: DEST_A.address, value: 99000 }],
    });
    const shares = dummyShares(dir);
    const args = ['sign', '--psbt', file, '--network', 'signet', ...shares];

    const no = cli(args, { cwd: dir, input: 'no\n' });
    assert.notEqual(no.status, 0, 'typing no must refuse to sign');
    assert.match(no.stderr, /Sign this\? Type yes:/);
    assert.match(no.stderr, /ERROR: Not signed\./, no.output);
    noSignedFile(dir, file);

    const blank = cli(args, { cwd: dir, input: '\n' });
    assert.notEqual(blank.status, 0, 'an empty line must refuse to sign');
    assert.match(blank.stderr, /ERROR: Not signed\./, blank.output);
    noSignedFile(dir, file);

    const upper = cli(args, { cwd: dir, input: 'YES\n' });
    assert.notEqual(upper.status, 0, 'YES (wrong case) must refuse to sign');
    assert.match(upper.stderr, /ERROR: Not signed\./, upper.output);
    noSignedFile(dir, file);

    // EOF with no line (empty stdin) never reaches the confirmation check in
    // current Node/readline, so the process may exit 0. It must still not sign.
    const eof = cli(args, { cwd: dir, input: '' });
    assert.doesNotMatch(eof.output, /Signed \d+ input|Wrote /);
    noSignedFile(dir, file);
  });

  await t.test('sign inspection output changes when recipient or amount is substituted (VG-005)', t => {
    const dir = scratch(t);
    const originalOuts = [
      { address: DEST_A.address, value: 60000 },
      { address: CHANGE.address, value: 39000 },
    ];
    const swappedRecipient = [
      { address: DEST_B.address, value: 60000 },
      { address: CHANGE.address, value: 39000 },
    ];
    const swappedAmount = [
      { address: DEST_A.address, value: 50000 },
      { address: CHANGE.address, value: 49000 },
    ];

    const originalFile = writePsbt(dir, 'original.psbt', { inputSats: 100000, outputs: originalOuts });
    const recipientFile = writePsbt(dir, 'swap-recipient.psbt', { inputSats: 100000, outputs: swappedRecipient });
    const amountFile = writePsbt(dir, 'swap-amount.psbt', { inputSats: 100000, outputs: swappedAmount });

    const original = cli(['sign', '--psbt', originalFile, '--network', 'signet'], { cwd: dir });
    const recipient = cli(['sign', '--psbt', recipientFile, '--network', 'signet'], { cwd: dir });
    const amount = cli(['sign', '--psbt', amountFile, '--network', 'signet'], { cwd: dir });

    assert.equal(original.status, 0, original.output);
    assert.equal(recipient.status, 0, recipient.output);
    assert.equal(amount.status, 0, amount.output);

    assertInspection(original.stdout, { inputSats: 100000, outputs: originalOuts, fee: 1000 });
    assertInspection(recipient.stdout, { inputSats: 100000, outputs: swappedRecipient, fee: 1000 });
    assertInspection(amount.stdout, { inputSats: 100000, outputs: swappedAmount, fee: 1000 });

    assert.notEqual(original.stdout, recipient.stdout, 'a swapped recipient must change the inspection text');
    assert.notEqual(original.stdout, amount.stdout, 'a swapped amount must change the inspection text');
    assert.match(original.stdout, new RegExp(`${DEST_A.address}  60000 sats`));
    assert.doesNotMatch(original.stdout, new RegExp(DEST_B.address));
    assert.match(recipient.stdout, new RegExp(`${DEST_B.address}  60000 sats`));
    assert.doesNotMatch(recipient.stdout, new RegExp(DEST_A.address));
    assert.match(amount.stdout, new RegExp(`${DEST_A.address}  50000 sats`));
    assert.doesNotMatch(amount.stdout, /60000 sats/);
    assert.match(amount.stdout, /49000 sats/);

    noSignedFile(dir, originalFile);
    noSignedFile(dir, recipientFile);
    noSignedFile(dir, amountFile);
  });
});


// ---------------------------------------------------------------------------
// Key lookup for signing (findKey). Throwaway mnemonics only, in memory.
// Signet/testnet paths m/84'/1'/0'. No network access of any kind.
// ---------------------------------------------------------------------------
const bip39 = require('bip39');
const psbtSign = require('../psbt-sign');

const MNEMONIC_A = bip39.entropyToMnemonic(Buffer.alloc(16, 0x11)); // our throwaway seed
const MNEMONIC_B = bip39.entropyToMnemonic(Buffer.alloc(16, 0x22)); // some other seed
const ROOT_A = bip32.fromSeed(bip39.mnemonicToSeedSync(MNEMONIC_A), NETWORK);
const ROOT_B = bip32.fromSeed(bip39.mnemonicToSeedSync(MNEMONIC_B), NETWORK);

function keyOf(root, chain, n) {
  const child = root.derivePath("m/84'/1'/0'/" + chain + '/' + n);
  const pay = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(child.publicKey), network: NETWORK });
  return { child, script: pay.output, path: "m/84'/1'/0'/" + chain + '/' + n };
}

// One P2WPKH input (script from "owner"), optional derivation entries, one output.
function psbtFile(dir, name, { script, deriv, tapDeriv }) {
  const psbt = new bitcoin.Psbt({ network: NETWORK });
  const input = { hash: FAKE_TXID, index: 0, witnessUtxo: { script, value: 100000n } };
  if (deriv) input.bip32Derivation = deriv;
  if (tapDeriv) input.tapBip32Derivation = tapDeriv;
  psbt.addInput(input);
  psbt.addOutput({ address: DEST_A.address, value: 99000n });
  const file = path.join(dir, name);
  fs.writeFileSync(file, psbt.toBase64() + '\n');
  return file;
}

function derivOf(root, k) {
  return [{
    masterFingerprint: Buffer.from(root.fingerprint),
    path: k.path,
    pubkey: Buffer.from(k.child.publicKey),
  }];
}

// Run signWithMnemonic with console output captured. Returns { error, log, outFile }.
function trySign(dir, file, mnemonic, opts) {
  const outFile = file.replace(/\.psbt$/, '') + '.signed.psbt';
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(' '));
  let error = null;
  try { psbtSign.signWithMnemonic(file, 'signet', mnemonic, outFile, opts); } catch (e) { error = e; } finally { console.log = orig; }
  return { error, log: lines.join('\n'), outFile };
}

function assertSignedBy(outFile, key) {
  const signed = bitcoin.Psbt.fromBase64(fs.readFileSync(outFile, 'utf8').trim(), { network: NETWORK });
  const sigs = signed.data.inputs[0].partialSig || [];
  assert.equal(sigs.length, 1, 'exactly one signature expected');
  assert.ok(Buffer.from(sigs[0].pubkey).equals(Buffer.from(key.child.publicKey)), 'signed with the expected key');
  assert.ok(signed.validateSignaturesOfInput(0, (pub, hash, sig) => ecc.verify(hash, pub, sig)));
}

test('findKey: signing key lookup', { concurrency: false }, async t => {
  await t.test('default gap limit is 1000 and is exported', () => {
    assert.equal(psbtSign.DEFAULT_GAP_LIMIT, 1000);
  });

  await t.test('bip32Derivation finds a receive key beyond index 20 (index 500)', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 0, 500);
    const file = psbtFile(dir, 'deriv-500.psbt', { script: k.script, deriv: derivOf(ROOT_A, k) });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.equal(r.error, null, r.error && r.error.message);
    assert.match(r.log, /#0 signed \(bip32Derivation m\/84'\/1'\/0'\/0\/500\)/);
    assertSignedBy(r.outFile, k);
  });

  await t.test('bip32Derivation finds a change key far beyond the default scan (index 5000)', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 1, 5000);
    const file = psbtFile(dir, 'deriv-change-5000.psbt', { script: k.script, deriv: derivOf(ROOT_A, k) });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.equal(r.error, null, r.error && r.error.message);
    assert.match(r.log, /bip32Derivation m\/84'\/1'\/0'\/1\/5000/);
    assertSignedBy(r.outFile, k);
  });

  await t.test('fallback scan (no derivation info) still finds index 0 and beyond 20', t => {
    const dir = scratch(t);
    for (const [chain, n] of [[0, 0], [0, 150], [1, 777]]) {
      const k = keyOf(ROOT_A, chain, n);
      const file = psbtFile(dir, 'scan-' + chain + '-' + n + '.psbt', { script: k.script });
      const r = trySign(dir, file, MNEMONIC_A);
      assert.equal(r.error, null, r.error && r.error.message);
      assert.match(r.log, new RegExp('#0 signed \\(scan m/84\'/1\'/0\'/' + chain + '/' + n + '\\)'));
      assertSignedBy(r.outFile, k);
    }
  });

  await t.test('fallback scan limit is exact: default finds 999, not 1000; --gap-limit widens it', t => {
    const dir = scratch(t);
    const k999 = keyOf(ROOT_A, 0, 999);
    const ok = trySign(dir, psbtFile(dir, 'edge-999.psbt', { script: k999.script }), MNEMONIC_A);
    assert.equal(ok.error, null, ok.error && ok.error.message);

    const k1000 = keyOf(ROOT_A, 0, 1000);
    const f1000 = psbtFile(dir, 'edge-1000.psbt', { script: k1000.script });
    const no = trySign(dir, f1000, MNEMONIC_A);
    assert.ok(no.error, 'index 1000 is beyond the default limit');
    assert.equal(fs.existsSync(no.outFile), false);
    const wide = trySign(dir, f1000, MNEMONIC_A, { gapLimit: 1001 });
    assert.equal(wide.error, null, wide.error && wide.error.message);
    assertSignedBy(wide.outFile, k1000);

    const k10 = keyOf(ROOT_A, 0, 10);
    const f10 = psbtFile(dir, 'small-10.psbt', { script: k10.script });
    const small = trySign(dir, f10, MNEMONIC_A, { gapLimit: 5 });
    assert.ok(small.error, 'index 10 is beyond a gap limit of 5');
    assert.equal(fs.existsSync(small.outFile), false);
  });

  await t.test('a fingerprint mismatch is refused, even when the script belongs to this seed', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 0, 5);
    // Derivation info claims seed B owns this input. The script is really seed A's.
    const wrong = [{
      masterFingerprint: Buffer.from(ROOT_B.fingerprint),
      path: k.path,
      pubkey: Buffer.from(k.child.publicKey),
    }];
    const file = psbtFile(dir, 'fp-mismatch.psbt', { script: k.script, deriv: wrong });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.ok(r.error, 'must not sign');
    assert.match(r.error.message, /No inputs belong to these shares\. Nothing signed\./);
    assert.match(r.error.message, /different key \(fingerprint [0-9a-f]{8}, this seed is [0-9a-f]{8}\)/);
    assert.equal(fs.existsSync(r.outFile), false, 'no signed file');
  });

  await t.test('a wrong pubkey or script behind a matching fingerprint is refused', t => {
    const dir = scratch(t);
    const k5 = keyOf(ROOT_A, 0, 5);
    const k6 = keyOf(ROOT_A, 0, 6);
    // Path says 5, pubkey is key 6's.
    const badPub = [{ masterFingerprint: Buffer.from(ROOT_A.fingerprint), path: k5.path, pubkey: Buffer.from(k6.child.publicKey) }];
    const f1 = psbtFile(dir, 'bad-pubkey.psbt', { script: k5.script, deriv: badPub });
    const r1 = trySign(dir, f1, MNEMONIC_A);
    assert.ok(r1.error);
    assert.match(r1.error.message, /pubkey mismatch at m\/84'\/1'\/0'\/0\/5/);
    assert.equal(fs.existsSync(r1.outFile), false);

    // Path and pubkey agree (key 5), but the input's script is key 6's: not signed.
    const f2 = psbtFile(dir, 'bad-script.psbt', { script: k6.script, deriv: derivOf(ROOT_A, k5) });
    const r2 = trySign(dir, f2, MNEMONIC_A);
    assert.ok(r2.error);
    assert.match(r2.error.message, /does not match this input's script: refusing to sign/);
    assert.equal(fs.existsSync(r2.outFile), false);
  });

  await t.test('a derivation path outside m/84h/1h/0h is refused', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 0, 5);
    const odd = [{
      masterFingerprint: Buffer.from(ROOT_A.fingerprint),
      path: "m/44'/1'/0'/0/5",
      pubkey: Buffer.from(k.child.publicKey),
    }];
    const file = psbtFile(dir, 'odd-path.psbt', { script: k.script, deriv: odd });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.ok(r.error);
    assert.match(r.error.message, /Refusing key path outside m\/84'\/1'\/0'/);
    assert.equal(fs.existsSync(r.outFile), false);
  });

  await t.test('no match gives a clear error that names the limit and the flag', t => {
    const dir = scratch(t);
    const other = keyOf(ROOT_B, 0, 3); // belongs to a different seed, no derivation info
    const file = psbtFile(dir, 'no-match.psbt', { script: other.script });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.ok(r.error, 'must not sign');
    assert.match(r.error.message, /No inputs belong to these shares\. Nothing signed\./);
    assert.match(r.error.message, /#0: no key found/);
    assert.match(r.error.message, /first 1000 receive and 1000 change addresses/);
    assert.match(r.error.message, /--gap-limit N/);
    assert.equal(fs.existsSync(r.outFile), false);
    const small = trySign(dir, file, MNEMONIC_A, { gapLimit: 7 });
    assert.match(small.error.message, /first 7 receive and 7 change addresses/);
  });

  await t.test('only taproot derivation data on a P2WPKH input is not guessed at', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 0, 2);
    const tap = [{
      masterFingerprint: Buffer.from(ROOT_A.fingerprint),
      path: k.path,
      pubkey: Buffer.from(k.child.publicKey).subarray(1),
      leafHashes: [],
    }];
    const file = psbtFile(dir, 'tap-only.psbt', { script: k.script, tapDeriv: tap });
    const r = trySign(dir, file, MNEMONIC_A);
    assert.ok(r.error);
    assert.match(r.error.message, /taproot derivation data/);
    assert.equal(fs.existsSync(r.outFile), false);
  });

  await t.test('bad gap limit values are rejected by the library and the CLI', t => {
    const dir = scratch(t);
    const k = keyOf(ROOT_A, 0, 0);
    const file = psbtFile(dir, 'gap.psbt', { script: k.script });
    for (const bad of [0, -1, 1.5, 100001, NaN]) {
      const r = trySign(dir, file, MNEMONIC_A, { gapLimit: bad });
      assert.ok(r.error, 'gapLimit ' + bad + ' must be rejected');
      assert.match(r.error.message, /Gap limit must be a whole number from 1 to 100000/);
      assert.equal(fs.existsSync(r.outFile), false);
    }
    for (const bad of ['0', 'abc', '-5', '100001', '1.5']) {
      const c = cli(['sign', '--psbt', file, '--gap-limit', bad], { cwd: dir });
      assert.notEqual(c.status, 0, '--gap-limit ' + bad);
      assert.match(c.stderr, /ERROR: --gap-limit/);
    }
    const missing = cli(['sign', '--psbt', file, '--gap-limit'], { cwd: dir });
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /ERROR: --gap-limit needs a whole number/);
    const wrongCmd = cli(['address', '--gap-limit', '5', 'a.json'], { cwd: dir });
    assert.notEqual(wrongCmd.status, 0);
    assert.match(wrongCmd.stderr, /ERROR: --gap-limit only works with sign/);
    // Valid value is accepted in read-only mode (no shares), nothing signed.
    const ok = cli(['sign', '--psbt', file, '--gap-limit', '50'], { cwd: dir });
    assert.equal(ok.status, 0, ok.output);
    assert.match(ok.stdout, /READ-ONLY: nothing will be signed\./);
    noSignedFile(dir, file);
    assert.match(cli(['--help']).stdout, /--gap-limit N/);
  });

  await t.test('a PSBT with one of our inputs and one foreign input signs ours only', t => {
    const dir = scratch(t);
    const mine = keyOf(ROOT_A, 0, 300);
    const foreign = keyOf(ROOT_B, 0, 1);
    const psbt = new bitcoin.Psbt({ network: NETWORK });
    psbt.addInput({ hash: FAKE_TXID, index: 0, witnessUtxo: { script: mine.script, value: 60000n }, bip32Derivation: derivOf(ROOT_A, mine) });
    psbt.addInput({ hash: FAKE_TXID, index: 1, witnessUtxo: { script: foreign.script, value: 60000n }, bip32Derivation: derivOf(ROOT_B, foreign) });
    psbt.addOutput({ address: DEST_A.address, value: 119000n });
    const file = path.join(dir, 'mixed.psbt');
    fs.writeFileSync(file, psbt.toBase64() + '\n');
    const r = trySign(dir, file, MNEMONIC_A);
    assert.equal(r.error, null, r.error && r.error.message);
    assert.match(r.log, /#0 signed/);
    assert.match(r.log, /#1 not ours, skipped/);
    const signed = bitcoin.Psbt.fromBase64(fs.readFileSync(r.outFile, 'utf8').trim(), { network: NETWORK });
    assert.equal((signed.data.inputs[0].partialSig || []).length, 1);
    assert.equal((signed.data.inputs[1].partialSig || []).length, 0);
  });

  await t.test('psbt-sign.js stays offline: no network or process modules are loaded', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'psbt-sign.js'), 'utf8');
    for (const mod of ['http', 'https', 'net', 'tls', 'dgram', 'dns', 'child_process', 'worker_threads', 'node:http', 'node:https', 'node:net', 'node:child_process']) {
      assert.doesNotMatch(src, new RegExp("require\\(['\"]" + mod + "['\"]\\)"), mod);
    }
    assert.doesNotMatch(src, /\bfetch\(|XMLHttpRequest|WebSocket/);
  });
});
