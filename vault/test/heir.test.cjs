'use strict';

// FAKE DATA ONLY. Throwaway in-memory keys; regtest and signet vectors. No node, no network, no real keys.
// Covers vault.js heir-vault (hashed heir key, fresh index on every refresh) and the witness_script
// field of exposure. The on-chain proof against a real Bitcoin Core regtest node is test/heir-regtest.cjs.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const bitcoin = require('bitcoinjs-lib');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
const { buildHeirVault, heirWitnessScript } = require('../heir');

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const TESTNET = bitcoin.networks.testnet;
const CLI = path.resolve(__dirname, '..', 'vault.js');
const hex = (b) => Buffer.from(b).toString('hex');

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-vault-fake-heir-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, { cwd } = {}) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd, env: { PATH: process.env.PATH || '' }, encoding: 'utf8',
    timeout: 20000, maxBuffer: 1024 * 1024, input: '', windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'CLI killed by ' + result.signal);
  result.output = result.stdout + result.stderr;
  return result;
}

const OWNER_ROOT = bip32.fromSeed(Buffer.alloc(32, 0x31), TESTNET);
const HEIR_ROOT = bip32.fromSeed(Buffer.alloc(32, 0x32), TESTNET);
const acct = (root) => root.derivePath("m/48'/1'/0'/2'");
const keyArg = (root) => '[' + hex(root.fingerprint) + '/48h/1h/0h/2h]' + acct(root).neutered().toBase58();
const OWNER = keyArg(OWNER_ROOT);
const HEIR = keyArg(HEIR_ROOT);
const base = { ownerKey: OWNER, heirKey: HEIR, older: 144, network: 'regtest' };
const childPub = (root, i) => Buffer.from(acct(root).derive(0).derive(i).publicKey);

test('heir-vault: heir key held as a hash, fresh index on every refresh', { concurrency: false }, async (t) => {
  await t.test('the script is exactly or_d(pk(OWNER),and_v(v:pkh(HEIR),older(N)))', () => {
    const v = buildHeirVault({ ...base, refreshIndex: 0 }).current;
    const ownerPub = childPub(OWNER_ROOT, 0);
    const heirPub = childPub(HEIR_ROOT, 0);
    const asm = bitcoin.script.toASM(Buffer.from(v.witnessScript, 'hex'));
    assert.equal(asm, [
      hex(ownerPub), 'OP_CHECKSIG', 'OP_IFDUP', 'OP_NOTIF', 'OP_DUP', 'OP_HASH160',
      hex(bitcoin.crypto.hash160(heirPub)), 'OP_EQUALVERIFY', 'OP_CHECKSIGVERIFY', '9000', 'OP_NOP3', 'OP_ENDIF', // bitcoinjs prints CHECKSEQUENCEVERIFY (0xb2) as OP_NOP3
    ].join(' '));
    assert.equal(buildHeirVault({ ...base, refreshIndex: 0 }).policy, 'or_d(pk(OWNER),and_v(v:pkh(HEIR),older(144)))');
  });

  await t.test('the witnessScript holds the 20-byte heir key hash, not the 33-byte heir pubkey', () => {
    for (const i of [0, 1, 7]) {
      const v = buildHeirVault({ ...base, refreshIndex: i }).current;
      const ws = Buffer.from(v.witnessScript, 'hex');
      const heirPub = childPub(HEIR_ROOT, i);
      assert.equal(v.heirPubkey, hex(heirPub));
      assert.equal(v.heirKeyHash.length, 40);
      assert.equal(v.heirKeyHash, hex(bitcoin.crypto.hash160(heirPub)));
      assert.ok(ws.includes(Buffer.from(v.heirKeyHash, 'hex')), 'hash is in the script');
      assert.ok(!ws.includes(heirPub), 'raw heir key is not in the script');
      assert.ok(ws.includes(childPub(OWNER_ROOT, i)), 'the owner key is in the script (it is shown on every spend)');
      assert.ok(!v.descriptor.includes('and_v(v:pk('), 'descriptor uses pkh() for the heir');
    }
  });

  await t.test('address and scriptPubKey are the P2WSH of that witnessScript, per network', () => {
    for (const [name, net, prefix] of [
      ['regtest', bitcoin.networks.regtest, 'bcrt1q'], ['signet', TESTNET, 'tb1q'], ['testnet', TESTNET, 'tb1q'],
    ]) {
      const v = buildHeirVault({ ...base, network: name }).current;
      const pay = bitcoin.payments.p2wsh({ redeem: { output: Buffer.from(v.witnessScript, 'hex'), network: net }, network: net });
      assert.equal(v.address, pay.address);
      assert.ok(v.address.startsWith(prefix), v.address);
      assert.equal(v.scriptPubKey, hex(pay.output));
    }
  });

  await t.test('consecutive refreshes give distinct owner keys, heir keys, heir hashes and addresses', () => {
    const seen = { heirPub: new Set(), heirHash: new Set(), owner: new Set(), addr: new Set() };
    for (let i = 0; i < 12; i++) {
      const v = buildHeirVault({ ...base, refreshIndex: i });
      const nxt = buildHeirVault({ ...base, refreshIndex: i + 1 });
      assert.equal(v.current.index, i);
      assert.equal(v.next.index, i + 1);
      assert.deepEqual(v.next, nxt.current, 'the fresh vault of index ' + i + ' is the current vault of index ' + (i + 1));
      assert.notEqual(v.next.heirPubkey, v.current.heirPubkey);
      assert.notEqual(v.next.heirKeyHash, v.current.heirKeyHash);
      assert.notEqual(v.next.address, v.current.address);
      seen.heirPub.add(v.current.heirPubkey); seen.heirHash.add(v.current.heirKeyHash);
      seen.owner.add(v.current.ownerPubkey); seen.addr.add(v.current.address);
    }
    for (const k of Object.keys(seen)) assert.equal(seen[k].size, 12, k + ' repeated');
  });

  await t.test('keys come from the shared tpubs on the receive chain (/0/INDEX); no private key is needed', () => {
    const v = buildHeirVault({ ...base, refreshIndex: 3 }).current;
    assert.equal(v.ownerPubkey, hex(childPub(OWNER_ROOT, 3)));
    assert.equal(v.heirPubkey, hex(childPub(HEIR_ROOT, 3)));
    assert.match(v.descriptor, new RegExp('^wsh\\(or_d\\(pk\\(\\[' + hex(OWNER_ROOT.fingerprint) + '/48h/1h/0h/2h/0/3\\]'));
    const r = buildHeirVault({ ...base, refreshIndex: 3 }).rangedDescriptor;
    assert.ok(r.includes(acct(OWNER_ROOT).neutered().toBase58() + '/0/*'));
    assert.ok(r.includes('v:pkh([' + hex(HEIR_ROOT.fingerprint)));
    assert.doesNotMatch(r, /prv/);
  });

  await t.test('older() uses the small-number opcode up to 16 and a minimal number above', () => {
    const owner = childPub(OWNER_ROOT, 0);
    const heir = childPub(HEIR_ROOT, 0);
    // ... <N> 0xb2 (CHECKSEQUENCEVERIFY) 0x68 (ENDIF)
    assert.ok(hex(heirWitnessScript(owner, heir, 6)).endsWith('56b268'));
    assert.ok(hex(heirWitnessScript(owner, heir, 144)).endsWith('029000b268'));
    assert.ok(hex(heirWitnessScript(owner, heir, 65535)).endsWith('03ffff00b268'));
  });

  await t.test('CLI: prints both vaults, the heir hash, and the honest limits', (t) => {
    const r = cli(['heir-vault', '--owner-key', OWNER, '--heir-key', HEIR, '--older', '144', '--refresh-index', '2'], { cwd: scratch(t) });
    assert.equal(r.status, 0, r.output);
    const exp = buildHeirVault({ ...base, network: 'signet', refreshIndex: 2 });
    assert.ok(r.stdout.includes(exp.current.address) && r.stdout.includes(exp.next.address));
    assert.ok(r.stdout.includes(exp.current.heirKeyHash));
    const scriptLines = r.stdout.split('\n').filter((l) => /witnessScript:|Address:|Heir key hash:/.test(l)).join('\n');
    assert.ok(!scriptLines.includes(exp.current.heirPubkey), 'the raw heir key is not in the script, address or hash lines');
    assert.ok(r.stdout.includes('only on this screen, not on the chain'), 'says the descriptor shows the key off-chain');
    assert.match(r.stdout, /READ-ONLY, OFFLINE/);
    assert.match(r.stdout, /CURRENT VAULT \(index 2\)/);
    assert.match(r.stdout, /FRESH VAULT FOR THE NEXT REFRESH \(index 3\)/);
    assert.match(r.stdout, /--refresh-index 3 next time/);
    assert.match(r.stdout, /What this does NOT do/);
    assert.match(r.stdout, /Liana/);
    assert.match(r.stdout, /BIP-362/);
    assert.doesNotMatch(r.output, /quantum-proof|quantum proof|quantum-safe/i);
  });

  await t.test('CLI: --json matches the library; the default network is signet and the default index is 0', (t) => {
    const dir = scratch(t);
    const r = cli(['heir-vault', '--owner-key', OWNER, '--heir-key', HEIR, '--older', '144', '--json'], { cwd: dir });
    assert.equal(r.status, 0, r.output);
    const j = JSON.parse(r.stdout);
    assert.deepEqual(j, buildHeirVault({ ...base, network: 'signet', refreshIndex: 0 }));
    assert.ok(j.current.address.startsWith('tb1q'));
    const reg = JSON.parse(cli(['heir-vault', '--owner-key', OWNER, '--heir-key', HEIR, '--older', '144', '--json', '--network', 'regtest'], { cwd: dir }).stdout);
    assert.ok(reg.current.address.startsWith('bcrt1q'));
    assert.equal(reg.current.witnessScript, j.current.witnessScript, 'same script on every test network');
  });

  await t.test('refuses mainnet: network flag, mainnet-style keys, private keys', (t) => {
    const dir = scratch(t);
    const args = (extra) => ['heir-vault', '--owner-key', OWNER, '--heir-key', HEIR, '--older', '144', ...extra];
    for (const net of ['mainnet', 'bitcoin']) {
      const r = cli(args(['--network', net]), { cwd: dir });
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /Refusing: mainnet is not allowed in this test build\./);
      assert.equal(r.stdout, '');
    }
    const xpub = acct(bip32.fromSeed(Buffer.alloc(32, 9), bitcoin.networks.bitcoin)).neutered().toBase58();
    assert.match(xpub, /^xpub/);
    for (const flag of ['--owner-key', '--heir-key']) {
      const a = ['heir-vault', '--owner-key', OWNER, '--heir-key', HEIR, '--older', '144'];
      a[a.indexOf(flag) + 1] = xpub;
      const r = cli(a, { cwd: dir });
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /Refusing: mainnet is not allowed/);
    }
    const prv = acct(HEIR_ROOT).toBase58();
    assert.match(prv, /^tprv/);
    const r = cli(['heir-vault', '--owner-key', OWNER, '--heir-key', prv, '--older', '144'], { cwd: dir });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /STOP: that is a PRIVATE key/);
    assert.ok(!r.output.includes(prv), 'a private key is never echoed');
    assert.throws(() => buildHeirVault({ ...base, network: 'mainnet' }), /Refusing: mainnet/);
  });

  await t.test('bad input is refused: same key twice, older() and index out of range, junk keys, missing options', (t) => {
    const dir = scratch(t);
    const run = (a) => cli(['heir-vault', ...a], { cwd: dir });
    const ok = ['--owner-key', OWNER, '--heir-key', HEIR, '--older', '144'];
    assert.match(run(['--owner-key', OWNER, '--heir-key', OWNER, '--older', '144']).stderr, /must be different keys/);
    for (const bad of ['0', '65536', '99999999']) {
      const r = run(['--owner-key', OWNER, '--heir-key', HEIR, '--older', bad]);
      assert.notEqual(r.status, 0, bad);
      assert.match(r.stderr, /--older must be a whole number of blocks from 1 to 65535/);
    }
    assert.match(run(['--owner-key', OWNER, '--heir-key', HEIR, '--older', 'abc']).stderr, /--older needs a whole number/);
    assert.match(run([...ok, '--refresh-index', '-1']).stderr, /--refresh-index needs a whole number/);
    assert.match(run([...ok, '--refresh-index', '2147483647']).stderr, /too large|from 0 to/);
    assert.match(run([...ok, '--refresh-index', '99999999999']).stderr, /from 0 to 2147483647/);
    assert.match(run(['--owner-key', 'tpubnotakey', '--heir-key', HEIR, '--older', '144']).stderr, /bad tpub/);
    assert.match(run(['--owner-key', OWNER + '/0/*', '--heir-key', HEIR, '--older', '144']).stderr, /must look like/);
    assert.match(run(['--owner-key', OWNER, '--older', '144']).stderr, /needs --owner-key, --heir-key and --older/);
    assert.match(run([...ok, '--network', 'nonsense']).stderr, /Unknown network/);
    assert.match(run([...ok, 'extra.json']).stderr, /does not take extra arguments/);
  });

  await t.test('heir-vault options are refused on other commands', (t) => {
    const dir = scratch(t);
    for (const extra of [['--older', '5'], ['--refresh-index', '1'], ['--owner-key', OWNER], ['--json']]) {
      const r = cli(['xpub', ...extra], { cwd: dir });
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /only work with heir-vault/);
    }
  });

  await t.test('heir.js stays offline: no network or process modules, and no private keys handled', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'heir.js'), 'utf8');
    for (const mod of ['http', 'https', 'net', 'tls', 'dgram', 'dns', 'child_process', 'worker_threads', 'fs', 'node:http', 'node:net', 'node:child_process']) {
      assert.doesNotMatch(src, new RegExp("require\\(['\"]" + mod + "['\"]\\)"), mod);
    }
    assert.doesNotMatch(src, /\bfetch\(|XMLHttpRequest|WebSocket|privateKey|\.sign\(/);
  });
});

test('exposure: witness_script field shows raw keys and hashed keys', { concurrency: false }, async (t) => {
  const V = buildHeirVault({ ...base, network: 'signet', refreshIndex: 0 }).current;
  const entry = (extra = {}) => ({ script: V.scriptPubKey, witness_script: V.witnessScript, label: 'heir vault', ...extra });
  const run = (dir, entries) => {
    const f = path.join(dir, 'in.json');
    fs.writeFileSync(f, JSON.stringify(entries));
    return cli(['exposure', '--network', 'signet', '--input', f], { cwd: dir });
  };

  await t.test('a hashed-heir vault reports 1 raw key and 1 key held as a hash', (t) => {
    const r = run(scratch(t), [entry({ spent_before: true })]);
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /EXPOSED_AT_REST/);
    assert.match(r.stdout, /witnessScript: 1 raw public key\(s\) shown on any spend; 1 key\(s\) held as a hash/);
    assert.match(r.stdout, /P2WSH/);
  });

  await t.test('the level does not change because of the hash: never spent and no history is still UNDETERMINED', (t) => {
    const r = run(scratch(t), [entry()]);
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /UNDETERMINED \(MIGRATE\)/);
    assert.match(r.stdout, /1 raw public key\(s\).*1 key\(s\) held as a hash/);
    const r2 = run(scratch(t), [entry({ spent_before: false, history_complete: true })]);
    assert.match(r2.stdout, /EXPOSED_ON_SPEND/);
  });

  await t.test('a plain 2-of-2 witnessScript reports 2 raw keys and no hashed key', (t) => {
    const ms = bitcoin.payments.p2ms({ m: 2, pubkeys: [childPub(OWNER_ROOT, 0), childPub(HEIR_ROOT, 0)].sort(Buffer.compare), network: TESTNET });
    const pay = bitcoin.payments.p2wsh({ redeem: ms, network: TESTNET });
    const r = run(scratch(t), [{ script: hex(pay.output), witness_script: hex(ms.output), spent_before: true }]);
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /witnessScript: 2 raw public key\(s\) shown on any spend; 0 key\(s\) held as a hash/);
  });

  await t.test('a witness_script that does not match the output is refused', (t) => {
    const other = buildHeirVault({ ...base, network: 'signet', refreshIndex: 1 }).current;
    const r = run(scratch(t), [entry({ witness_script: other.witnessScript })]);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /does not match this P2WSH output/);
    const bad = run(scratch(t), [entry({ witness_script: 'zz' })]);
    assert.match(bad.stderr, /"witness_script" must be hex/);
    const nonWsh = run(scratch(t), [{ script: '0014' + '11'.repeat(20), witness_script: V.witnessScript }]);
    assert.match(nonWsh.stderr, /does not match this P2WSH output/);
  });

  await t.test('entries without witness_script print exactly as before (no extra line)', (t) => {
    const r = run(scratch(t), [{ script: V.scriptPubKey, spent_before: true }]);
    assert.equal(r.status, 0, r.output);
    assert.doesNotMatch(r.stdout, /witnessScript:/);
  });

  await t.test('the fresh refresh vault is a different output, so the old spend history does not carry over', (t) => {
    const nxt = buildHeirVault({ ...base, network: 'signet', refreshIndex: 0 }).next;
    const r = run(scratch(t), [entry({ spent_before: true }), { script: nxt.scriptPubKey, witness_script: nxt.witnessScript, spent_before: false, history_complete: true }]);
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /EXPOSED_AT_REST:\s+1/);
    assert.match(r.stdout, /EXPOSED_ON_SPEND:\s+1/);
  });
});
