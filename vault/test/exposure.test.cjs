'use strict';

// FAKE DATA ONLY. Signet vectors made from throwaway seeds. This suite does
// not contact a node or use real keys. The script-level vectors S01 to S14 are
// copied from the test_vectors.json of the draft BIP-362 v0.8.1 reference (CC0);
// eleven of them are in the BIP text. That draft is not merged and is not a standard.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
const bip39 = require('bip39');

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const NETWORK = bitcoin.networks.testnet; // signet shares tb1 addresses
const CLI = path.resolve(__dirname, '..', 'vault.js');
const hex = (b) => Buffer.from(b).toString('hex');

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-vault-fake-exposure-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, { cwd, env = {} } = {}) {
  // Deliberately do not inherit NODE_OPTIONS or credentials.
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd, env: { PATH: process.env.PATH || '', ...env }, encoding: 'utf8',
    timeout: 20000, maxBuffer: 1024 * 1024, input: '', windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'CLI killed by ' + result.signal);
  result.output = result.stdout + result.stderr;
  return result;
}

function writeJson(dir, name, value) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, JSON.stringify(value));
  return file;
}

// Throwaway in-memory keys only.
const ROOT = bip32.fromSeed(Buffer.alloc(32, 7), NETWORK);
const pubAt = (p) => Buffer.from(ROOT.derivePath(p).publicKey);
const WPKH = (i) => bitcoin.payments.p2wpkh({ pubkey: pubAt("m/84'/1'/0'/0/" + i), network: NETWORK });
const PKH = bitcoin.payments.p2pkh({ pubkey: pubAt("m/44'/1'/0'/0/0"), network: NETWORK });
const P2PK = bitcoin.payments.p2pk({ pubkey: pubAt("m/44'/1'/0'/0/1"), network: NETWORK });
const P2TR = bitcoin.payments.p2tr({ internalPubkey: pubAt("m/86'/1'/0'/0/0").subarray(1), network: NETWORK });
const P2SH = bitcoin.payments.p2sh({ redeem: bitcoin.payments.p2wpkh({ pubkey: pubAt("m/49'/1'/0'/0/0"), network: NETWORK }), network: NETWORK });
const P2WSH = bitcoin.payments.p2wsh({
  redeem: bitcoin.payments.p2ms({ m: 2, pubkeys: [pubAt("m/48'/1'/0'/2'/0/0"), pubAt("m/48'/1'/0'/2'/0/1")], network: NETWORK }),
  network: NETWORK,
});
const BARE_MS = bitcoin.payments.p2ms({ m: 1, pubkeys: [pubAt("m/45'/1'/0'/0/0"), pubAt("m/45'/1'/0'/0/1")], network: NETWORK });
const ACCT_TPUB = ROOT.derivePath("m/84'/1'/0'").neutered().toBase58();
const FP = hex(ROOT.fingerprint);
const DESC = 'wpkh([' + FP + '/84h/1h/0h]' + ACCT_TPUB + '/<0;1>/*)';

// level of one output, read back from the CLI text
function levelsOf(result) {
  return [...result.stdout.matchAll(/^ {2}#(\d+) (EXPOSED_AT_REST|EXPOSED_ON_SPEND|NOT_EXPOSED|UNDETERMINED) \((\w+)\)$/gm)]
    .map((m) => ({ i: Number(m[1]), level: m[2], action: m[3] }));
}

function runOne(t, entry, extra = []) {
  const dir = scratch(t);
  const file = writeJson(dir, 'o.json', [entry]);
  const r = cli(['exposure', '--input', file, ...extra], { cwd: dir });
  assert.equal(r.status, 0, r.output);
  const lv = levelsOf(r);
  assert.equal(lv.length, 1, r.output);
  return lv[0].level;
}

// Script-level vectors from draft BIP-362 v0.8.1 (11 vectors; ids are the reference's).
// Each is "no derived disclosure, history checked": spent_before false, history_complete true.
const BIP362_SCRIPTS = [
  ['S01 P2PK uncompressed (genesis)', '4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac', 'EXPOSED_AT_REST'],
  ['S02 P2PK compressed', '2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac', 'EXPOSED_AT_REST'],
  ['S03 P2PKH', '76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac', 'EXPOSED_ON_SPEND'],
  ['S04 bare 1-of-2', '51210222222222222222222222222222222222222222222222222222222222222222222103333333333333333333333333333333333333333333333333333333333333333352ae', 'EXPOSED_AT_REST'],
  ['S05 P2SH', 'a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba87', 'EXPOSED_ON_SPEND'],
  ['S06 P2WPKH', '001489abcdefabbaabbaabbaabbaabbaabbaabbaabba', 'EXPOSED_ON_SPEND'],
  ['S07 P2WSH', '00201111111111111111111111111111111111111111111111111111111111111111', 'EXPOSED_ON_SPEND'],
  ['S08 P2TR (generator x)', '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'EXPOSED_AT_REST'],
  ['S09 witness v1, not a valid x', '5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'UNDETERMINED'],
  ['S10 P2MR', '52201111111111111111111111111111111111111111111111111111111111111111', 'EXPOSED_ON_SPEND'],
  ['S12 witness v1, 2-byte program', '51024e73', 'UNDETERMINED'],
  ['S13 witness v2, 16-byte program', '5210751e76e8199196d454941c45d1b3a323', 'UNDETERMINED'],
  ['S14 witness v16, 40-byte program', '60285fbf4c95ba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1c', 'UNDETERMINED'],
];

test('exposure: key exposure check (levels follow draft BIP-362)', { concurrency: false }, async (t) => {
  await t.test('BIP-362 script vectors give the same levels', (t) => {
    const dir = scratch(t);
    const file = writeJson(dir, 'v.json', BIP362_SCRIPTS.map(([label, script]) => ({
      label, script, spent_before: false, history_complete: true,
    })));
    const r = cli(['exposure', '--input', file], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    const lv = levelsOf(r);
    assert.equal(lv.length, BIP362_SCRIPTS.length);
    BIP362_SCRIPTS.forEach(([label, , want], i) => assert.equal(lv[i].level, want, label));
    assert.match(r.stdout, /BIP-362 v0\.8\.1 \(a draft by duncan0k, not merged, not a standard\)/);
  });

  await t.test('signet vectors: each output type, spent and never-spent', (t) => {
    const dir = scratch(t);
    const cases = [
      // [label, entry, expected level]
      ['P2PK', { script: hex(P2PK.output) }, 'EXPOSED_AT_REST'],
      ['P2TR key path', { address: P2TR.address, spent_before: false }, 'EXPOSED_AT_REST'],
      ['P2TR, no history at all', { address: P2TR.address }, 'EXPOSED_AT_REST'],
      ['bare multisig', { script: hex(BARE_MS.output) }, 'EXPOSED_AT_REST'],
      ['P2WPKH spent from', { address: WPKH(0).address, spent_before: true }, 'EXPOSED_AT_REST'],
      ['P2PKH spent from', { address: PKH.address, spent_before: true }, 'EXPOSED_AT_REST'],
      ['P2SH spent from', { address: P2SH.address, spent_before: true }, 'EXPOSED_AT_REST'],
      ['P2WSH spent from', { address: P2WSH.address, spent_before: true }, 'EXPOSED_AT_REST'],
      ['P2WPKH never spent, history complete', { address: WPKH(1).address, spent_before: false, history_complete: true }, 'EXPOSED_ON_SPEND'],
      ['P2PKH never spent, history complete', { address: PKH.address, spent_before: false, history_complete: true }, 'EXPOSED_ON_SPEND'],
      ['P2SH never spent, history complete', { address: P2SH.address, spent_before: false, history_complete: true }, 'EXPOSED_ON_SPEND'],
      ['P2WSH never spent, history complete', { address: P2WSH.address, spent_before: false, history_complete: true }, 'EXPOSED_ON_SPEND'],
      ['P2WPKH reused, never spent, complete', { address: WPKH(2).address, spent_before: false, history_complete: true, times_funded: 3 }, 'EXPOSED_ON_SPEND'],
    ];
    const file = writeJson(dir, 'v.json', cases.map(([label, e]) => ({ label, ...e })));
    const r = cli(['exposure', '--input', file], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    const lv = levelsOf(r);
    cases.forEach(([label, , want], i) => assert.equal(lv[i].level, want, label));
    assert.match(r.stdout, /address reused \(3 payments in\)/);
    const actions = { EXPOSED_AT_REST: 'MIGRATE', EXPOSED_ON_SPEND: 'SWEEP_WHEN_SPENDING', UNDETERMINED: 'MIGRATE' };
    for (const x of lv) assert.equal(x.action, actions[x.level]);
  });

  await t.test('fail closed: missing data never gives a safer level', (t) => {
    const a = WPKH(3).address;
    assert.equal(runOne(t, { address: a }), 'UNDETERMINED');
    assert.equal(runOne(t, { address: a, spent_before: false }), 'UNDETERMINED');
    assert.equal(runOne(t, { address: a, spent_before: false, history_complete: false }), 'UNDETERMINED');
    assert.equal(runOne(t, { address: a, history_complete: true }), 'EXPOSED_ON_SPEND');
    assert.equal(runOne(t, { address: a, spent_before: true }), 'EXPOSED_AT_REST');
    // spent beats a "complete" claim
    assert.equal(runOne(t, { address: a, spent_before: true, history_complete: true }), 'EXPOSED_AT_REST');
    // P2MR: no history means UNDETERMINED, never a safer level
    assert.equal(runOne(t, { script: '52' + '20' + '11'.repeat(32) }), 'UNDETERMINED');
    assert.equal(runOne(t, { script: '52' + '20' + '11'.repeat(32), spent_before: false }), 'UNDETERMINED');
    // unknown / unparsable scripts
    assert.equal(runOne(t, { script: '6a0568656c6c6f' }), 'UNDETERMINED'); // OP_RETURN
    assert.equal(runOne(t, { script: '51' }), 'UNDETERMINED');
    assert.equal(runOne(t, { script: '21' + '02'.repeat(10) }), 'UNDETERMINED'); // truncated push
    assert.equal(runOne(t, { script: '21' + '02' + '00'.repeat(32) + 'ac' }), 'UNDETERMINED'); // P2PK, x = 0 is not a point
    assert.equal(runOne(t, { script: hex(P2PK.output) }, ['--history-complete']), 'EXPOSED_AT_REST');
    // and NOT_EXPOSED is never reported (no output type qualifies today)
    const dir = scratch(t);
    const file = writeJson(dir, 'all.json', [
      ...BIP362_SCRIPTS.map(([, script]) => ({ script, history_complete: true })),
      { address: WPKH(0).address, spent_before: true },
    ]);
    const r = cli(['exposure', '--input', file], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.equal(levelsOf(r).filter((x) => x.level === 'NOT_EXPOSED').length, 0);
    assert.match(r.stdout, /NOT_EXPOSED:\s+0/);
  });

  await t.test('history_complete: per entry, file-wide, or --history-complete', (t) => {
    const dir = scratch(t);
    const a = WPKH(4).address;
    const per = writeJson(dir, 'per.json', [{ address: a, history_complete: true }, { address: WPKH(5).address }]);
    let lv = levelsOf(cli(['exposure', '--input', per], { cwd: dir }));
    assert.deepEqual(lv.map((x) => x.level), ['EXPOSED_ON_SPEND', 'UNDETERMINED']);
    const wide = writeJson(dir, 'wide.json', { history_complete: true, outputs: [{ address: a }, { address: PKH.address, history_complete: false }] });
    lv = levelsOf(cli(['exposure', '--input', wide], { cwd: dir }));
    assert.deepEqual(lv.map((x) => x.level), ['EXPOSED_ON_SPEND', 'UNDETERMINED']);
    const plain = writeJson(dir, 'plain.json', [{ address: a }]);
    lv = levelsOf(cli(['exposure', '--input', plain, '--history-complete'], { cwd: dir }));
    assert.deepEqual(lv.map((x) => x.level), ['EXPOSED_ON_SPEND']);
  });

  await t.test('summary, advice and BIP-362 credit in the output', (t) => {
    const dir = scratch(t);
    const file = writeJson(dir, 'v.json', [
      { label: 'old', script: hex(P2PK.output), amount_sats: 1000 },
      { label: 'tr', address: P2TR.address, amount_sats: 2000 },
      { label: 'hash', address: WPKH(6).address, spent_before: false, history_complete: true, amount_sats: 4000 },
      { label: 'unknown', address: WPKH(7).address },
    ]);
    const r = cli(['exposure', '--input', file], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /EXPOSED_AT_REST:\s+2/);
    assert.match(r.stdout, /EXPOSED_ON_SPEND:\s+1/);
    assert.match(r.stdout, /UNDETERMINED:\s+1/);
    assert.match(r.stdout, /Value at EXPOSED_AT_REST outputs: 3000 sats/);
    assert.match(r.stdout, /reduces quantum exposure/);
    assert.match(r.stdout, /Minimum advice \(BIP-362 Appendix A\)/);
    assert.match(r.stdout, /READ-ONLY, OFFLINE/);
    assert.match(r.stdout, /Network: signet/);
    assert.doesNotMatch(r.output, /quantum[- ](proof|safe|secure|resistant wallet)/i);
    assert.doesNotMatch(r.output, /die with you|you will lose|panic|doomed/i);
  });

  await t.test('descriptor: derived addresses match independent derivation, with paths', (t) => {
    const dir = scratch(t);
    const r = cli(['exposure', '--descriptor', DESC, '--count', '3'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    const chain1 = (i) => bitcoin.payments.p2wpkh({ pubkey: pubAt("m/84'/1'/0'/1/" + i), network: NETWORK }).address;
    for (let i = 0; i < 3; i++) {
      assert.ok(r.stdout.includes(WPKH(i).address + '  m/84h/1h/0h/0/' + i), 'receive ' + i);
      assert.ok(r.stdout.includes(chain1(i) + '  m/84h/1h/0h/1/' + i), 'change ' + i);
    }
    assert.equal(levelsOf(r).length, 6);
    assert.ok(levelsOf(r).every((x) => x.level === 'UNDETERMINED'), 'no history given');
    // a descriptor checksum is accepted; /0/* form works too
    const r2 = cli(['exposure', '--descriptor', DESC + '#abcdefgh', '--count', '1'], { cwd: dir });
    assert.equal(r2.status, 0, r2.output);
    const r3 = cli(['exposure', '--descriptor', 'wpkh([' + FP + '/84h/1h/0h]' + ACCT_TPUB + '/0/*)', '--count', '2'], { cwd: dir });
    assert.equal(r3.status, 0, r3.output);
    assert.equal(levelsOf(r3).length, 2);
  });

  await t.test('descriptor types: tr, sh(wpkh), pkh, pk and bare tpub with --type', (t) => {
    const dir = scratch(t);
    const k0 = ROOT.derivePath("m/84'/1'/0'").derive(0).derive(0);
    const pub = Buffer.from(k0.publicKey);
    const want = {
      tr: bitcoin.payments.p2tr({ internalPubkey: pub.subarray(1), network: NETWORK }).address,
      'sh(wpkh': bitcoin.payments.p2sh({ redeem: bitcoin.payments.p2wpkh({ pubkey: pub, network: NETWORK }), network: NETWORK }).address,
      pkh: bitcoin.payments.p2pkh({ pubkey: pub, network: NETWORK }).address,
    };
    let r = cli(['exposure', '--descriptor', 'tr(' + ACCT_TPUB + '/0/*)', '--count', '1'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.ok(r.stdout.includes(want.tr));
    assert.equal(levelsOf(r)[0].level, 'EXPOSED_AT_REST');
    r = cli(['exposure', '--descriptor', 'sh(wpkh(' + ACCT_TPUB + '/0/*))', '--count', '1'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.ok(r.stdout.includes(want['sh(wpkh']));
    r = cli(['exposure', '--descriptor', 'pkh(' + ACCT_TPUB + '/0/*)', '--count', '1'], { cwd: dir });
    assert.ok(r.stdout.includes(want.pkh));
    r = cli(['exposure', '--descriptor', 'pk(' + ACCT_TPUB + '/0/*)', '--count', '1'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.equal(levelsOf(r)[0].level, 'EXPOSED_AT_REST');
    r = cli(['exposure', '--descriptor', ACCT_TPUB, '--type', 'tr', '--count', '1'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.ok(r.stdout.includes(want.tr));
    assert.equal(levelsOf(r).length, 2); // receive + change
    r = cli(['exposure', '--descriptor', ACCT_TPUB, '--count', '1'], { cwd: dir }); // default wpkh
    assert.ok(r.stdout.includes(WPKH(0).address));
  });

  await t.test('descriptor + input: matches are labelled, others noted', (t) => {
    const dir = scratch(t);
    const file = writeJson(dir, 'i.json', [
      { address: WPKH(0).address, spent_before: true },
      { address: PKH.address, spent_before: true },
    ]);
    const r = cli(['exposure', '--descriptor', DESC, '--input', file, '--count', '5'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /1 of 2 match the first 5 addresses per chain/);
    assert.ok(r.stdout.includes(WPKH(0).address + '  m/84h/1h/0h/0/0'));
    assert.deepEqual(levelsOf(r).map((x) => x.level), ['EXPOSED_AT_REST', 'EXPOSED_AT_REST']);
  });

  await t.test('refuses mainnet: network flag, xpub/zpub, bc1 and legacy addresses', (t) => {
    const dir = scratch(t);
    const ok = writeJson(dir, 'ok.json', [{ address: WPKH(0).address }]);
    let r = cli(['exposure', '--input', ok, '--network', 'mainnet'], { cwd: dir });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /Refusing: mainnet is not allowed in this test build\./);
    r = cli(['exposure', '--input', ok, '--network', 'bitcoin'], { cwd: dir });
    assert.match(r.stderr, /Refusing: mainnet/);
    const XPUB = 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8';
    for (const key of [XPUB, 'zpub6' + 'x'.repeat(100), 'ypub6' + 'x'.repeat(100)]) {
      r = cli(['exposure', '--descriptor', 'wpkh(' + key + '/0/*)'], { cwd: dir });
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /Refusing: mainnet is not allowed/);
      assert.equal(r.stdout, '');
    }
    const mainnetAddrs = [
      'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
      'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    ];
    for (const a of mainnetAddrs) {
      // a mainnet address anywhere in the list stops the whole run, before any report
      const f = writeJson(dir, 'm.json', [{ address: WPKH(0).address }, { address: a }]);
      r = cli(['exposure', '--input', f], { cwd: dir });
      assert.notEqual(r.status, 0, a);
      assert.match(r.stderr, /Refusing: mainnet is not allowed/, a);
      assert.equal(r.stdout, '', a);
    }
  });

  await t.test('refuses private keys and bad descriptors', (t) => {
    const dir = scratch(t);
    const tprv = ROOT.derivePath("m/84'/1'/0'").toBase58();
    let r = cli(['exposure', '--descriptor', 'wpkh(' + tprv + '/0/*)'], { cwd: dir });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /STOP: that is a PRIVATE key/);
    assert.ok(!r.output.includes(tprv), 'must not echo the private key');
    const bad = [
      ['wsh(multi(2,a,b))', /Unsupported descriptor/],
      ['wpkh(' + ACCT_TPUB + '/0h/*)', /Cannot read the key/],
      ['wpkh(' + ACCT_TPUB + '/0/5)', /needs \/\* or/],
      ['wpkh(' + ACCT_TPUB + '/<0;0>/*)', /must differ/],
      ['wpkh(tpubnotreal/0/*)', /Bad tpub/],
      ['wpkh(upub5Eabc/0/*)', /Only tpub keys/],
    ];
    for (const [d, re] of bad) {
      r = cli(['exposure', '--descriptor', d], { cwd: dir });
      assert.notEqual(r.status, 0, d);
      assert.match(r.stderr, re, d);
    }
  });

  await t.test('input and option errors are refused with a clear message', (t) => {
    const dir = scratch(t);
    const a = WPKH(0).address;
    const cases = [
      [[{ address: a, spent: true }], /unknown field "spent"/],
      [[{ address: a, script: '0014' + '00'.repeat(20) }], /exactly one of/],
      [[{}], /exactly one of/],
      [[{ script: 'zz' }], /"script" must be hex/],
      [[{ address: a, spent_before: 'yes' }], /"spent_before" must be true or false/],
      [[{ address: a, history_complete: 1 }], /"history_complete" must be true or false/],
      [[{ address: a, times_funded: 0 }], /"times_funded"/],
      [[{ address: a, amount_sats: -1 }], /"amount_sats"/],
      [[{ address: 'tb1qnotanaddress' }], /Not a valid signet\/testnet address/],
      [[], /empty/],
      [{ outputs: [], extra: 1 }, /Unknown top-level field/],
      [{ nope: 1 }, /must be a JSON list/],
      ['text', /must be a JSON list|not valid JSON/],
    ];
    for (const [value, re] of cases) {
      const f = writeJson(dir, 'bad.json', value);
      const r = cli(['exposure', '--input', f], { cwd: dir });
      assert.notEqual(r.status, 0, JSON.stringify(value));
      assert.match(r.stderr, re, JSON.stringify(value));
      assert.equal(r.stdout, '');
    }
    fs.writeFileSync(path.join(dir, 'junk.json'), '{not json');
    let r = cli(['exposure', '--input', path.join(dir, 'junk.json')], { cwd: dir });
    assert.match(r.stderr, /not valid JSON/);
    r = cli(['exposure', '--input', path.join(dir, 'missing.json')], { cwd: dir });
    assert.match(r.stderr, /Input file not found/);
    r = cli(['exposure'], { cwd: dir });
    assert.match(r.stderr, /needs --input FILE, --descriptor TEXT, or share files/);
    r = cli(['exposure', '--type', 'tr', '--input', path.join(dir, 'bad.json')], { cwd: dir });
    assert.match(r.stderr, /--type only works with --descriptor/);
    r = cli(['exposure', '--descriptor', DESC, '--count', '0'], { cwd: dir });
    assert.match(r.stderr, /--count must be from 1 to 1000/);
    r = cli(['exposure', '--descriptor', DESC, '--count', '1001'], { cwd: dir });
    assert.match(r.stderr, /--count must be from 1 to 1000/);
    r = cli(['exposure', '--descriptor', ACCT_TPUB, '--type', 'wsh'], { cwd: dir });
    assert.match(r.stderr, /--type must be one of/);
    r = cli(['exposure', '--descriptor', DESC, '--type', 'tr'], { cwd: dir });
    assert.match(r.stderr, /--type only works with a bare tpub/);
    r = cli(['exposure', '--descriptor', DESC, '--network', 'regtest'], { cwd: dir });
    assert.match(r.stderr, /Unknown network/);
    for (const flag of [['--input', 'x'], ['--descriptor', DESC], ['--type', 'tr'], ['--count', '3'], ['--history-complete']]) {
      r = cli(['address', ...flag], { cwd: dir });
      assert.match(r.stderr, /only work with exposure/, flag[0]);
    }
  });

  await t.test('read-only: input file and folder are unchanged, no files written', (t) => {
    const dir = scratch(t);
    const file = writeJson(dir, 'o.json', [{ address: WPKH(0).address, spent_before: true }]);
    const before = fs.readdirSync(dir).sort();
    const content = fs.readFileSync(file);
    const r = cli(['exposure', '--input', file], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    assert.deepEqual(fs.readdirSync(dir).sort(), before);
    assert.ok(fs.readFileSync(file).equals(content));
  });

  await t.test('vault shares: derives public addresses, never prints the seed words', { timeout: 120000 }, (t) => {
    const dir = scratch(t);
    const env = { VAULT_TEST_PASSPHRASE: 'fake-test-passphrase-' + 'x'.repeat(12) };
    let r = cli(['create', '--scheme', '2/3', '--words', '12', '--show', '--out', dir], { cwd: dir, env });
    assert.equal(r.status, 0, r.output);
    const mnemonic = /\nMNEMONIC:\n([^\n]+)/.exec(r.stdout)[1];
    assert.ok(bip39.validateMnemonic(mnemonic));
    const root = bip32.fromSeed(bip39.mnemonicToSeedSync(mnemonic), NETWORK);
    const first = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(root.derivePath("m/84'/1'/0'/0/0").publicKey), network: NETWORK }).address;
    r = cli(['exposure', '--count', '2', path.join(dir, 'share-1.json'), path.join(dir, 'share-3.json')], { cwd: dir, env });
    assert.equal(r.status, 0, r.output);
    assert.ok(r.stdout.includes(first + '  m/84h/1h/0h/0/0'));
    assert.match(r.stdout, /Source: vault shares \(wpkh, public keys only\)/);
    assert.ok(!r.output.includes(mnemonic), 'must not print the mnemonic');
    assert.ok(!r.output.includes(env.VAULT_TEST_PASSPHRASE), 'must not print the passphrase');
    assert.ok(!/MNEMONIC|prv/.test(r.stdout));
    // shares and --descriptor together are refused
    r = cli(['exposure', '--descriptor', DESC, path.join(dir, 'share-1.json'), path.join(dir, 'share-3.json')], { cwd: dir, env });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /either --descriptor or share files/);
  });

  await t.test('exposure.js stays offline: no network or process modules are loaded', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'exposure.js'), 'utf8');
    for (const mod of ['http', 'https', 'net', 'tls', 'dgram', 'dns', 'child_process', 'worker_threads', 'node:http', 'node:https', 'node:net', 'node:child_process']) {
      assert.doesNotMatch(src, new RegExp("require\\(['\"]" + mod + "['\"]\\)"), mod);
    }
    assert.doesNotMatch(src, /\bfetch\(|XMLHttpRequest|WebSocket/);
    assert.doesNotMatch(src, /writeFileSync|appendFileSync|createWriteStream|unlinkSync|rmSync/);
  });

  await t.test('help lists the command and its options', (t) => {
    const r = cli(['--help'], { cwd: scratch(t) });
    assert.match(r.stdout, /node vault\.js exposure/);
    assert.match(r.stdout, /--history-complete/);
  });
});
