'use strict';

// FAKE DATA ONLY. Shares are made at runtime by the real vault.js with a dummy
// passphrase and a throwaway mnemonic; PSBTs are built in memory from dummy
// scripts. Everything lives in temporary folders that are deleted afterwards.
// No node, no network, no real keys, no real passphrases.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const bitcoin = require('bitcoinjs-lib');

const CLI = path.resolve(__dirname, '..', 'vault.js');
const PASSWORD = 'fake-' + crypto.randomBytes(16).toString('hex');
const WRONG_PASSWORDS = [
  ['a different passphrase', PASSWORD + 'x'],
  ['one character changed', PASSWORD.slice(0, -1) + (PASSWORD.endsWith('a') ? 'b' : 'a')],
  ['the right passphrase plus a space', PASSWORD + ' '],
  ['the right passphrase in upper case', PASSWORD.toUpperCase()],
  ['a prefix of the right passphrase', PASSWORD.slice(0, -1)],
  ['an empty passphrase', ''],
];

function scratch(t, prefix = 'btc-vault-fake-security-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, { cwd, password = PASSWORD, input = '' } = {}) {
  // Do not inherit NODE_OPTIONS, credentials or the caller's VAULT_TEST_PASSPHRASE.
  const env = { PATH: process.env.PATH || '' };
  if (password !== null) env.VAULT_TEST_PASSPHRASE = password;
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd, env, encoding: 'utf8', timeout: 30000, maxBuffer: 256 * 1024,
    input, windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'vault.js killed by ' + result.signal);
  result.output = result.stdout + result.stderr;
  return result;
}

function shownMnemonic(result) {
  const m = /\nMNEMONIC[^\n]*:\n([^\n]+)/.exec(result.stdout);
  assert.ok(m, 'expected a mnemonic after --show');
  return m[1];
}

const clone = (v) => JSON.parse(JSON.stringify(v));
const flipByte = (b64, i = 0) => { const b = Buffer.from(b64, 'base64'); b[i < 0 ? b.length + i : i] ^= 1; return b.toString('base64'); };
const cutBytes = (b64, n) => Buffer.from(b64, 'base64').subarray(0, n).toString('base64');

// Make a fresh 3-of-5 vault in its own folder. Returns the folder, files, parsed shares and mnemonic.
function makeVault(t) {
  const dir = scratch(t);
  const r = cli(['create', '--out', dir, '--show'], { cwd: dir });
  assert.equal(r.status, 0, r.output);
  const mnemonic = shownMnemonic(r);
  const files = [1, 2, 3, 4, 5].map((i) => path.join(dir, 'share-' + i + '.json'));
  const shares = files.map((f) => JSON.parse(fs.readFileSync(f, 'utf8')));
  return { dir, files, shares, mnemonic };
}

function writeShare(file, value) {
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value, null, 2) + '\n');
}

function snapshot(files) {
  return files.map((f) => fs.readFileSync(f));
}

// A failed recovery must exit 1 with an ERROR line, print no mnemonic and no seed words,
// print no stack trace, and leave every share file byte-for-byte as it was.
function assertCleanFailure(r, before, files, mnemonic, message) {
  assert.equal(r.status, 1, r.output);
  assert.match(r.stderr, /ERROR:/, r.output);
  if (message) assert.match(r.stderr, message, r.output);
  assert.doesNotMatch(r.stdout, /MNEMONIC|Recovered a valid/, r.output);
  assert.ok(!r.output.includes(mnemonic), 'must not print the mnemonic');
  for (const w of new Set(mnemonic.split(' '))) {
    assert.ok(!new RegExp('\\b' + w + '\\b').test(r.stdout), 'must not print seed word ' + w);
  }
  assert.doesNotMatch(r.stderr, /\n\s+at .+:\d+:\d+/, 'must not print a stack trace');
  assert.deepEqual(snapshot(files), before, 'share files must be unchanged');
}

test('vault security: tampered share files', { concurrency: false }, async (t) => {
  const v = makeVault(t);
  const three = v.files.slice(0, 3);

  await t.test('control: the untouched shares recover the exact mnemonic', () => {
    const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir });
    assert.equal(r.status, 0, r.output);
    assert.equal(shownMnemonic(r), v.mnemonic);
  });

  const mutations = [
    ['flipped first ciphertext byte', (s) => { s[0].data = flipByte(s[0].data, 0); }, /decryption failed \(wrong passphrase or damaged share\)/],
    ['flipped last ciphertext byte', (s) => { s[0].data = flipByte(s[0].data, -1); }, /decryption failed/],
    ['flipped ciphertext byte in the third share only', (s) => { s[2].data = flipByte(s[2].data, 3); }, /share-3\.json: decryption failed/],
    ['ciphertext truncated by half', (s) => { s[0].data = cutBytes(s[0].data, Math.floor(Buffer.from(s[0].data, 'base64').length / 2)); }, /decryption failed/],
    ['ciphertext emptied', (s) => { s[0].data = ''; }, /decryption failed/],
    ['ciphertext replaced by non-base64 text', (s) => { s[0].data = '!!!!not base64!!!!'; }, /decryption failed/],
    ['flipped auth tag byte', (s) => { s[0].tag = flipByte(s[0].tag, 5); }, /decryption failed/],
    ['auth tag emptied', (s) => { s[0].tag = ''; }, /bad tag length \(expected 16 bytes\)/],
    ['auth tag one byte too long', (s) => { s[0].tag = Buffer.concat([Buffer.from(s[0].tag, 'base64'), Buffer.from([0])]).toString('base64'); }, /bad tag length \(expected 16 bytes\)/],
    ['auth tags swapped between two shares', (s) => { [s[0].tag, s[1].tag] = [s[1].tag, s[0].tag]; }, /decryption failed/],
    ['ciphertexts swapped between two shares', (s) => { [s[0].data, s[1].data] = [s[1].data, s[0].data]; }, /decryption failed/],
    ['flipped IV byte', (s) => { s[0].iv = flipByte(s[0].iv, 2); }, /decryption failed/],
    ['IV shortened to 8 bytes', (s) => { s[0].iv = cutBytes(s[0].iv, 8); }, /bad iv length \(expected 12 bytes\)/],
    ['IV emptied', (s) => { s[0].iv = ''; }, /bad iv length \(expected 12 bytes\)/],
    ['IV lengthened to 16 bytes', (s) => { s[0].iv = Buffer.concat([Buffer.from(s[0].iv, 'base64'), Buffer.alloc(4)]).toString('base64'); }, /bad iv length \(expected 12 bytes\)/],
    ['IVs swapped between two shares', (s) => { [s[0].iv, s[1].iv] = [s[1].iv, s[0].iv]; }, /decryption failed/],
    ['salt flipped in one share', (s) => { s[1].salt = flipByte(s[1].salt); }, /different vaults/],
    ['salt flipped the same way in every share', (s) => { s.forEach((x) => { x.salt = flipByte(x.salt); }); }, /decryption failed/],
    ['salt shortened to 8 bytes in every share', (s) => { s.forEach((x) => { x.salt = cutBytes(x.salt, 8); }); }, /bad salt length \(expected 16 bytes\)/],
    ['salt lengthened to 32 bytes in every share', (s) => { s.forEach((x) => { x.salt = Buffer.concat([Buffer.from(x.salt, 'base64'), Buffer.alloc(16)]).toString('base64'); }); }, /bad salt length \(expected 16 bytes\)/],
    ['salt shortened below 8 bytes in every share', (s) => { s.forEach((x) => { x.salt = cutBytes(x.salt, 4); }); }, /bad salt length \(expected 16 bytes\)/],
    ['salt emptied in every share', (s) => { s.forEach((x) => { x.salt = ''; }); }, /bad salt length \(expected 16 bytes\)/],
    ['salt lengthened to 17 bytes in every share', (s) => { s.forEach((x) => { x.salt = Buffer.concat([Buffer.from(x.salt, 'base64'), Buffer.from([0])]).toString('base64'); }); }, /bad salt length \(expected 16 bytes\)/],
    ['IV shortened to 11 bytes', (s) => { s[0].iv = cutBytes(s[0].iv, 11); }, /bad iv length \(expected 12 bytes\)/],
    ['IV lengthened to 13 bytes', (s) => { s[0].iv = Buffer.concat([Buffer.from(s[0].iv, 'base64'), Buffer.from([0])]).toString('base64'); }, /bad iv length \(expected 12 bytes\)/],
    ['scheme label changed (authenticated header)', (s) => { s[0].scheme = '2/3'; }, /decryption failed/],
    ['index changed (authenticated header)', (s) => { s[0].index = 5; }, /decryption failed/],
    ['version changed', (s) => { s[0].v = 3; }, /unsupported format version/],
  ];
  for (const [name, mutate, message] of mutations) {
    await t.test('tampered: ' + name + ' is refused cleanly', () => {
      const s = clone(v.shares.slice(0, 3));
      mutate(s);
      s.forEach((x, i) => writeShare(three[i], x));
      try {
        const before = snapshot(three);
        assertCleanFailure(cli(['reconstruct', '--show', ...three], { cwd: v.dir }), before, three, v.mnemonic, message);
      } finally {
        v.shares.forEach((x, i) => writeShare(v.files[i], x));
      }
    });
  }

  const rawCases = [
    ['truncated JSON', (text) => text.slice(0, Math.floor(text.length / 2))],
    ['empty file', () => ''],
    ['only whitespace', () => '  \n'],
    ['JSON with a trailing comma', (text) => text.trimEnd().replace(/\}$/, ',}')],
    ['extra data after the JSON', (text) => text + '{}'],
    ['not JSON at all', () => 'share-1'],
  ];
  for (const [name, change] of rawCases) {
    await t.test('corrupted file: ' + name + ' is refused cleanly', () => {
      writeShare(three[0], change(JSON.stringify(v.shares[0], null, 2) + '\n'));
      try {
        const before = snapshot(three);
        assertCleanFailure(cli(['reconstruct', '--show', ...three], { cwd: v.dir }), before, three, v.mnemonic, /Cannot read share file/);
      } finally {
        writeShare(three[0], v.shares[0]);
      }
    });
  }

  for (const [name, text, message] of [
    ['a JSON array', '[]', /share file is not a JSON object/],
    ['a JSON string', '"share"', /share file is not a JSON object/],
    ['a JSON number', '42', /share file is not a JSON object/],
    ['JSON true', 'true', /share file is not a JSON object/],
    ['JSON null', 'null', /share file is not a JSON object/],
  ]) {
    await t.test('unexpected structure: ' + name + ' is refused without leaking', () => {
      writeShare(three[0], text);
      try {
        const before = snapshot(three);
        assertCleanFailure(cli(['reconstruct', '--show', ...three], { cwd: v.dir }), before, three, v.mnemonic, message);
      } finally {
        writeShare(three[0], v.shares[0]);
      }
    });
  }

  for (const [field, value] of [['tag', 123], ['tag', null], ['tag', {}], ['data', {}], ['data', null], ['iv', [1, 2]], ['iv', null]]) {
    await t.test('unexpected field type: ' + field + ' = ' + JSON.stringify(value) + ' is refused cleanly', () => {
      const s = clone(v.shares[0]);
      s[field] = value;
      writeShare(three[0], s);
      try {
        const before = snapshot(three);
        assertCleanFailure(cli(['reconstruct', '--show', ...three], { cwd: v.dir }), before, three, v.mnemonic,
          field === 'data' ? /decryption failed/ : new RegExp('bad ' + field + ' length'));
      } finally {
        writeShare(three[0], v.shares[0]);
      }
    });
  }

  await t.test('a share file replaced by a folder is refused without leaking', { skip: process.platform === 'win32' }, () => {
    const backup = fs.readFileSync(three[0]);
    fs.rmSync(three[0]);
    fs.mkdirSync(three[0]);
    try {
      const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir });
      assert.equal(r.status, 1, r.output);
      assert.match(r.stderr, /Cannot read share file/);
      assert.ok(!r.output.includes(v.mnemonic));
    } finally {
      fs.rmdirSync(three[0]);
      fs.writeFileSync(three[0], backup);
    }
  });

  await t.test('after all tampering, the restored shares still recover the exact mnemonic', () => {
    const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir });
    assert.equal(r.status, 0, r.output);
    assert.equal(shownMnemonic(r), v.mnemonic);
  });

  // Fixed: vault.js now requires the exact byte lengths written by create()
  // (16-byte auth tag, 12-byte IV, 16-byte salt) before any decryption.
  const grow = (b64, n) => Buffer.concat([Buffer.from(b64, 'base64'), Buffer.alloc(n)]).toString('base64');
  for (const n of [0, 4, 8, 12, 13, 14, 15, 17, 32]) {
    await t.test('auth tag of ' + n + ' bytes is refused cleanly, with no deprecation warning', () => {
      const s = clone(v.shares[0]);
      s.tag = n <= 16 ? cutBytes(s.tag, n) : grow(s.tag, n - 16);
      writeShare(three[0], s);
      try {
        const before = snapshot(three);
        const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir });
        assertCleanFailure(r, before, three, v.mnemonic, /share-1\.json: bad tag length \(expected 16 bytes\)/);
        assert.doesNotMatch(r.stderr, /DeprecationWarning|less than 128 bits/);
      } finally {
        writeShare(three[0], v.shares[0]);
      }
    });
  }

  await t.test('legacy shares with a shortened auth tag or wrong IV length are refused cleanly', () => {
    const crypto = require('node:crypto');
    const bip39 = require('bip39');
    const secrets = require('secrets.js-grempe');
    // Legacy v1 fixture built outside the CLI: scrypt + AES-256-GCM, iv:tag:data in hex.
    const shares = secrets.share(secrets.str2hex(bip39.entropyToMnemonic(Buffer.alloc(32))), 5, 3);
    const key = crypto.scryptSync(PASSWORD, 'btcguardianshq-salt-v1', 32);
    const legacy = shares.slice(0, 3).map((share, i) => {
      const iv = Buffer.alloc(12); iv.writeUInt32BE(i + 21, 8);
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      const data = Buffer.concat([c.update(share, 'utf8'), c.final()]);
      return [iv, c.getAuthTag(), data].map((x) => x.toString('hex'));
    });
    key.fill(0);
    const dir = scratch(t);
    const write = (items) => items.map((parts, i) => {
      const f = path.join(dir, 'legacy-' + i + '.txt');
      fs.writeFileSync(f, parts.join(':') + '\n');
      return f;
    });
    const good = cli(['reconstruct', '--legacy', '--show', ...write(legacy)], { cwd: dir });
    assert.equal(good.status, 0, good.output);
    for (const n of [4, 8, 12, 15]) {
      const items = clone(legacy);
      items[0][1] = items[0][1].slice(0, n * 2);
      const r = cli(['reconstruct', '--legacy', '--show', ...write(items)], { cwd: dir });
      assert.equal(r.status, 1, r.output);
      assert.match(r.stderr, /bad legacy tag length \(expected 16 bytes\)/, r.output);
      assert.doesNotMatch(r.stderr, /DeprecationWarning|less than 128 bits/);
      assert.doesNotMatch(r.stdout, /MNEMONIC|Recovered a valid/);
    }
    for (const hexLen of [8, 11, 13, 16]) {
      const items = clone(legacy);
      items[0][0] = (items[0][0] + '00'.repeat(16)).slice(0, hexLen * 2);
      const r = cli(['reconstruct', '--legacy', '--show', ...write(items)], { cwd: dir });
      assert.equal(r.status, 1, r.output);
      assert.match(r.stderr, /bad legacy IV length \(expected 12 bytes\)/, r.output);
      assert.doesNotMatch(r.stdout, /MNEMONIC|Recovered a valid/);
    }
    const again = cli(['reconstruct', '--legacy', '--show', ...write(legacy)], { cwd: dir });
    assert.equal(again.status, 0, again.output);
  });
});

test('vault security: wrong passphrase', { concurrency: false }, async (t) => {
  const v = makeVault(t);
  const three = v.files.slice(0, 3);

  for (const [name, password] of WRONG_PASSWORDS) {
    await t.test('reconstruct refuses ' + name, () => {
      const before = snapshot(v.files);
      const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir, password });
      assertCleanFailure(r, before, v.files, v.mnemonic, /share-1\.json: decryption failed \(wrong passphrase or damaged share\)/);
      assert.ok(!r.output.includes(password) || password === '', 'must not echo the passphrase');
    });
  }

  await t.test('wrong passphrase on the last share of a 5-share recovery fails the same way', () => {
    const before = snapshot(v.files);
    assertCleanFailure(cli(['reconstruct', '--show', ...v.files], { cwd: v.dir, password: PASSWORD + 'x' }),
      before, v.files, v.mnemonic, /decryption failed/);
  });

  for (const cmd of ['address', 'descriptor', 'xpub']) {
    await t.test(cmd + ' with a wrong passphrase prints no address, descriptor or key', () => {
      const before = snapshot(v.files);
      const r = cli([cmd, ...three], { cwd: v.dir, password: PASSWORD + 'x' });
      assertCleanFailure(r, before, v.files, v.mnemonic, /decryption failed/);
      assert.doesNotMatch(r.stdout, /tb1|wpkh\(|tpub|Receive address|Multisig key/, r.output);
      assert.doesNotMatch(r.output, /[tx]prv/, 'must not print a private key');
    });
  }

  await t.test('the right passphrase still works after the wrong attempts', () => {
    const r = cli(['reconstruct', '--show', ...three], { cwd: v.dir });
    assert.equal(r.status, 0, r.output);
    assert.equal(shownMnemonic(r), v.mnemonic);
  });
});

// ---------- malformed PSBTs ----------
const NET = bitcoin.networks.testnet;
function goodPsbt() {
  const p = new bitcoin.Psbt({ network: NET });
  p.addInput({
    hash: Buffer.alloc(32, 0xaa), index: 0,
    witnessUtxo: { script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 7)]), value: 100000n },
  });
  p.addOutput({ script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 8)]), value: 90000n });
  return p;
}

test('vault security: malformed PSBTs in sign (read-only)', { concurrency: false }, async (t) => {
  const good = Buffer.from(goodPsbt().toBase64(), 'base64');
  const b64 = good.toString('base64');

  function attempt(t, content, extraArgs = []) {
    const dir = scratch(t, 'btc-vault-fake-badpsbt-');
    const file = path.join(dir, 'bad.psbt');
    if (content !== null) fs.writeFileSync(file, content);
    const r = cli(['sign', '--psbt', file, ...extraArgs], { cwd: dir });
    return { dir, file, r };
  }

  function assertRefused(dir, file, r, message) {
    assert.equal(r.status, 1, r.output);
    assert.match(r.stderr, /^ERROR: /m, r.output);
    if (message) assert.match(r.stderr, message, r.output);
    assert.doesNotMatch(r.stdout, /Total in:|Fee:/, 'must not print totals for a bad PSBT');
    assert.doesNotMatch(r.stderr, /\n\s+at .+:\d+:\d+/, 'must not print a stack trace');
    const signed = fs.readdirSync(dir).filter((n) => n.includes('signed'));
    assert.deepEqual(signed, [], 'must not write a signed file');
  }

  await t.test('control: the well-formed PSBT is inspected and nothing is written', (t) => {
    const { dir, r } = attempt(t, b64 + '\n');
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /READ-ONLY: nothing will be signed\./);
    assert.match(r.stdout, /Fee:\s+10000 sats/);
    assert.deepEqual(fs.readdirSync(dir), ['bad.psbt']);
  });

  const bad = [
    ['missing file', null, /PSBT file not found/],
    ['empty file', '', /Not a base64 PSBT/],
    ['whitespace only', '  \n\n', /Not a base64 PSBT/],
    ['plain text', 'this is not a psbt', /Not a base64 PSBT/],
    ['hex instead of base64', good.toString('hex'), /Not a base64 PSBT/],
    ['binary PSBT bytes instead of base64 text', good, /Not a base64 PSBT/],
    ['raw transaction in base64', (() => { const tx = new bitcoin.Transaction(); tx.addInput(Buffer.alloc(32, 1), 0); tx.addOutput(Buffer.alloc(22), 1000n); return tx.toBuffer().toString('base64'); })(), /Not a base64 PSBT/],
    ['bad magic byte (ff changed to fe)', Buffer.concat([good.subarray(0, 4), Buffer.from([0xfe]), good.subarray(5)]).toString('base64'), /Not a base64 PSBT/],
    ['bad magic bytes (psbt changed to xsbt)', Buffer.concat([Buffer.from('xsbt'), good.subarray(4)]).toString('base64'), /Not a base64 PSBT/],
    ['invalid base64 characters after the prefix', b64.slice(0, 10) + '!!!!' + b64.slice(14), /Cannot read slice out of bounds|base64/i],
    ['invalid base64 characters right after cHNidP8', 'cHNidP8!!!not base64@@@', /buffer too small|base64/i],
    ['a line of junk before the PSBT', 'hello\n' + b64, /Not a base64 PSBT/],
    ['magic bytes only', good.subarray(0, 5).toString('base64'), /Unexpected End of PSBT/],
    ['magic bytes plus separator', good.subarray(0, 6).toString('base64'), /buffer too small/],
    ...[1, 2, 5, 10, 40, 100].map((n) => ['truncated by ' + n + ' bytes', good.subarray(0, good.length - n).toString('base64'), /Unexpected End of PSBT|buffer too small|End of PSBT/]),
    ['base64 cut short by 3 characters', b64.slice(0, -3), /Unexpected End of PSBT|buffer too small/],
    ['random bytes with a PSBT magic', Buffer.concat([good.subarray(0, 5), crypto.randomBytes(60)]).toString('base64'), /ERROR/],
  ];
  for (const [name, content, message] of bad) {
    await t.test('malformed PSBT: ' + name + ' is refused cleanly', (t) => {
      const { dir, file, r } = attempt(t, content);
      assertRefused(dir, file, r, message);
      if (content !== null) assert.deepEqual(fs.readFileSync(file), Buffer.isBuffer(content) ? content : Buffer.from(content), 'input file must be unchanged');
    });
  }

  await t.test('malformed PSBT: a PSBT input with no UTXO data is refused', (t) => {
    const p = new bitcoin.Psbt({ network: NET });
    p.addInput({ hash: Buffer.alloc(32, 0xaa), index: 0 });
    p.addOutput({ script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 8)]), value: 90000n });
    const { dir, file, r } = attempt(t, p.toBase64());
    assertRefused(dir, file, r, /Input 0 has no UTXO data; cannot check amount\./);
  });

  await t.test('malformed PSBT: a PSBT with no inputs is refused', (t) => {
    const p = new bitcoin.Psbt({ network: NET });
    p.addOutput({ script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 8)]), value: 90000n });
    const { dir, file, r } = attempt(t, p.toBase64());
    assertRefused(dir, file, r, /ERROR/);
  });

  await t.test('malformed PSBT: nonWitnessUtxo that does not match the input txid is refused', (t) => {
    const prev = new bitcoin.Transaction();
    prev.addInput(Buffer.alloc(32, 3), 0);
    prev.addOutput(Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 7)]), 100000n);
    const p = new bitcoin.Psbt({ network: NET });
    p.addInput({ hash: Buffer.alloc(32, 0xaa), index: 0, nonWitnessUtxo: prev.toBuffer() });
    p.addOutput({ script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 8)]), value: 90000n });
    const { dir, file, r } = attempt(t, p.toBase64());
    assertRefused(dir, file, r, /nonWitnessUtxo does not match txid/);
  });

  await t.test('malformed PSBT: sign with share files refuses a bad PSBT before asking for shares', (t) => {
    const dir = scratch(t, 'btc-vault-fake-badpsbt-');
    const file = path.join(dir, 'bad.psbt');
    fs.writeFileSync(file, good.subarray(0, good.length - 5).toString('base64'));
    const shares = [1, 2, 3].map((i) => { const f = path.join(dir, 'dummy-' + i + '.json'); fs.writeFileSync(f, '{}\n'); return f; });
    const r = cli(['sign', '--psbt', file, ...shares], { cwd: dir, input: 'yes\n' });
    assertRefused(dir, file, r, /Unexpected End of PSBT/);
    assert.doesNotMatch(r.output, /Sign this\?/, 'must fail before the sign prompt');
  });

  // Recorded behaviour: the PSBT parser ignores bytes after the end of the PSBT,
  // and Node's base64 decoder tolerates missing or extra padding. The decoded
  // transaction is the same, so the inspection output does not change.
  await t.test('quirk: bytes after the end of the PSBT are ignored, output unchanged', (t) => {
    const clean = attempt(t, b64).r;
    const extra = attempt(t, Buffer.concat([good, Buffer.from([1, 2, 3])]).toString('base64')).r;
    assert.equal(extra.status, 0, extra.output);
    assert.equal(extra.stdout, clean.stdout);
  });

  await t.test('quirk: missing or extra base64 padding is accepted, output unchanged', (t) => {
    const clean = attempt(t, b64).r;
    for (const text of [b64.replace(/=+$/, ''), b64 + '====']) {
      const r = attempt(t, text).r;
      assert.equal(r.status, 0, r.output);
      assert.equal(r.stdout, clean.stdout);
    }
  });

  await t.test('quirk: a newline inside the base64 is accepted, output unchanged', (t) => {
    const clean = attempt(t, b64).r;
    const r = attempt(t, b64.slice(0, 20) + '\n' + b64.slice(20)).r;
    assert.equal(r.status, 0, r.output);
    assert.equal(r.stdout, clean.stdout);
  });

  await t.test('note: a PSBT with no outputs is shown as a fee of the whole input, with the high-fee warning', (t) => {
    const p = new bitcoin.Psbt({ network: NET });
    p.addInput({
      hash: Buffer.alloc(32, 0xaa), index: 0,
      witnessUtxo: { script: Buffer.concat([Buffer.from([0x00, 0x14]), Buffer.alloc(20, 7)]), value: 100000n },
    });
    const { r } = attempt(t, p.toBase64());
    assert.equal(r.status, 0, r.output);
    assert.match(r.stdout, /Outputs: 0/);
    assert.match(r.stdout, /Fee:\s+100000 sats/);
    assert.match(r.stdout, /WARNING: fee is over 50,000 sats/);
  });
});
