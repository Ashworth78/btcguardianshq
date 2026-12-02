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
