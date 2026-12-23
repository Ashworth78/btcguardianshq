'use strict';

// FAKE DATA ONLY. Public listunspent-style JSON written to temporary folders.
// No node, no RPC, no network, no keys. countdown.js is run as a separate process.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const SCRIPT = path.resolve(__dirname, '..', 'countdown.js');
const NB = '\u00a0'; // countdown.js separates fields with a non-breaking space
const USAGE = 'Usage: node countdown.js <N blocks> <listunspent.json>\n'
  + 'N = the older() value in the heir path (52560 = about 1 year).\n';

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-vault-fake-countdown-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function run(args, { cwd } = {}) {
  // Do not inherit NODE_OPTIONS or any other caller settings.
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd, env: { PATH: process.env.PATH || '' }, encoding: 'utf8',
    timeout: 15000, maxBuffer: 256 * 1024, input: '', windowsHide: true,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'countdown.js killed by ' + result.signal);
  return result;
}

// Write JSON (an object/array is stringified, a string is written as is) and return its path.
function jsonFile(dir, value, name = 'listunspent.json') {
  const file = path.join(dir, name);
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return file;
}

function header(N) {
  return 'Heir countdown: older(' + N + ') = about ' + (N / 144).toFixed(1) + ' days\n\n';
}

function footer(open, total) {
  return '\n' + open + ' of ' + total + ' coins open to the heir path.\n'
    + 'Spending a coin with your main keys resets its timer.\n';
}

function okRun(result) {
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.stderr, '');
}

function failedRun(result, message) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, message);
}

test('countdown.js: heir countdown from listunspent JSON', { concurrency: false }, async (t) => {
  await t.test('--help prints usage and exits 0', (t) => {
    const r = run(['--help'], { cwd: scratch(t) });
    assert.equal(r.status, 0);
    assert.equal(r.stdout, USAGE);
    assert.equal(r.stderr, '');
  });

  for (const args of [[], ['144'], ['144', 'a.json', 'b.json']]) {
    await t.test('wrong number of arguments (' + args.length + ') prints usage and exits 1', (t) => {
      const r = run(args, { cwd: scratch(t) });
      assert.equal(r.status, 1);
      assert.equal(r.stdout, USAGE);
    });
  }

  await t.test('valid N limits: 1 and 65535 are accepted', (t) => {
    const dir = scratch(t);
    const file = jsonFile(dir, []);
    const one = run(['1', file], { cwd: dir });
    okRun(one);
    assert.equal(one.stdout, header(1) + footer(0, 0));
    const max = run(['65535', file], { cwd: dir });
    okRun(max);
    assert.equal(max.stdout, header(65535) + footer(0, 0));
    assert.match(max.stdout, /older\(65535\) = about 455\.1 days/);
  });

  for (const N of ['0', '-1', '65536', 'abc', '', '1.5', '144.0000000001', 'Infinity', 'NaN', 'true']) {
    await t.test('invalid N ' + JSON.stringify(N) + ' is refused before the file is read', (t) => {
      const dir = scratch(t);
      // A missing file would give a different error, so this also shows N is checked first.
      failedRun(run([N, path.join(dir, 'missing.json')], { cwd: dir }), /^N must be a whole number from 1 to 65535\.\n$/);
    });
  }

  await t.test('missing JSON file is refused with a clear error', (t) => {
    const dir = scratch(t);
    failedRun(run(['144', path.join(dir, 'missing.json')], { cwd: dir }), /^Could not read JSON file: .*missing\.json/);
  });

  for (const [name, text] of [
    ['broken JSON', '{not json'],
    ['empty file', ''],
    ['truncated JSON', '[{"txid":"aa","confirmations":1'],
    ['trailing comma', '[{"confirmations":1},]'],
    ['UTF-8 BOM before the array', '\ufeff[]'],
  ]) {
    await t.test('unreadable file (' + name + ') is refused with a clear error', (t) => {
      const dir = scratch(t);
      failedRun(run(['144', jsonFile(dir, text)], { cwd: dir }), /^Could not read JSON file: /);
    });
  }

  for (const [name, value] of [['object', '{}'], ['string', '"abc"'], ['number', '5'], ['null', 'null'], ['true', 'true']]) {
    await t.test('JSON that is not an array (' + name + ') is refused', (t) => {
      const dir = scratch(t);
      failedRun(run(['144', jsonFile(dir, value)], { cwd: dir }), /^Expected the array that listunspent gives\.\n$/);
    });
  }

  await t.test('empty array prints the header and "0 of 0"', (t) => {
    const dir = scratch(t);
    const r = run(['144', jsonFile(dir, [])], { cwd: dir });
    okRun(r);
    assert.equal(r.stdout, header(144) + footer(0, 0));
  });

  await t.test('normal states: counting down, open, unconfirmed', (t) => {
    const dir = scratch(t);
    const coins = [
      { txid: '0123456789abcdef0123', vout: 0, amount: 0.5, confirmations: 10 },
      { txid: 'fedcba9876543210fedc', vout: 1, amount: 1.25, confirmations: 200 },
      { txid: 'abcdef0123456789abcd', vout: 2, amount: 0.01, confirmations: 0 },
    ];
    const r = run(['144', jsonFile(dir, coins)], { cwd: dir });
    okRun(r);
    assert.equal(r.stdout, header(144)
      + '0123456789ab...:0' + NB + ' 0.5 BTC' + NB + ' 134 blocks left (about 0.9 days)\n'
      + 'fedcba987654...:1' + NB + ' 1.25 BTC' + NB + ' OPEN - heir path usable now\n'
      + 'abcdef012345...:2' + NB + ' 0.01 BTC' + NB + ' unconfirmed - timer not started\n'
      + footer(1, 3));
  });

  await t.test('boundaries: N-1 is 1 block left, N and N+1 are open', (t) => {
    const dir = scratch(t);
    const coins = [
      { txid: 'a1', vout: 0, amount: 1, confirmations: 143 },
      { txid: 'b2', vout: 1, amount: 1, confirmations: 144 },
      { txid: 'c3', vout: 2, amount: 1, confirmations: 145 },
      { txid: 'd4', vout: 3, amount: 1, confirmations: 1 },
    ];
    const r = run(['144', jsonFile(dir, coins)], { cwd: dir });
    okRun(r);
    const lines = r.stdout.split('\n');
    assert.equal(lines[2], 'a1...:0' + NB + ' 1 BTC' + NB + ' 1 blocks left (about 0.0 days)');
    assert.equal(lines[3], 'b2...:1' + NB + ' 1 BTC' + NB + ' OPEN - heir path usable now');
    assert.equal(lines[4], 'c3...:2' + NB + ' 1 BTC' + NB + ' OPEN - heir path usable now');
    assert.equal(lines[5], 'd4...:3' + NB + ' 1 BTC' + NB + ' 143 blocks left (about 1.0 days)');
    assert.ok(r.stdout.endsWith(footer(2, 4)));
  });

  await t.test('N = 1: one confirmation opens the heir path', (t) => {
    const dir = scratch(t);
    const r = run(['1', jsonFile(dir, [
      { txid: 'x', vout: 0, confirmations: 0 },
      { txid: 'y', vout: 1, confirmations: 1 },
    ])], { cwd: dir });
    okRun(r);
    assert.equal(r.stdout, header(1)
      + 'x...:0' + NB + ' ? BTC' + NB + ' unconfirmed - timer not started\n'
      + 'y...:1' + NB + ' ? BTC' + NB + ' OPEN - heir path usable now\n'
      + footer(1, 2));
  });

  await t.test('bad confirmations are skipped and never counted as open', (t) => {
    const dir = scratch(t);
    const coins = [
      { txid: 'bad1', vout: 0, confirmations: 'abc' },
      { txid: 'bad2', vout: 1 },
      { txid: 'bad3', vout: 2, confirmations: -1 },
      { txid: 'bad4', vout: 3, confirmations: 1.5 },
      { txid: 'bad8', vout: 7, confirmations: {} },
      {},
    ];
    const r = run(['144', jsonFile(dir, coins)], { cwd: dir });
    okRun(r);
    const lines = r.stdout.split('\n').slice(2, 2 + coins.length);
    assert.deepEqual(lines, [
      'bad1...:0', 'bad2...:1', 'bad3...:2', 'bad4...:3', 'bad8...:7', '?...:undefined',
    ].map((id) => id + NB + ' skipped (bad confirmations value)'));
    assert.ok(r.stdout.endsWith(footer(0, coins.length)));
  });

  await t.test('missing txid, vout or amount get placeholder labels', (t) => {
    const dir = scratch(t);
    const r = run(['144', jsonFile(dir, [
      { vout: 2, confirmations: 150 },
      { txid: 'abcdef', confirmations: 3 },
      { txid: 'zero', vout: 0, amount: 0, confirmations: 144 },
    ])], { cwd: dir });
    okRun(r);
    assert.equal(r.stdout, header(144)
      + '?...:2' + NB + ' ? BTC' + NB + ' OPEN - heir path usable now\n'
      + 'abcdef...:undefined' + NB + ' ? BTC' + NB + ' 141 blocks left (about 1.0 days)\n'
      + 'zero...:0' + NB + ' 0 BTC' + NB + ' OPEN - heir path usable now\n'
      + footer(2, 3));
  });

  await t.test('days are blocks / 144 to one decimal (52560 blocks is about 365.0 days)', (t) => {
    const dir = scratch(t);
    const r = run(['52560', jsonFile(dir, [{ txid: 'z', vout: 0, confirmations: 144 }])], { cwd: dir });
    okRun(r);
    assert.match(r.stdout, /^Heir countdown: older\(52560\) = about 365\.0 days\n/);
    assert.ok(r.stdout.includes('52416 blocks left (about 364.0 days)'));
  });

  await t.test('read-only: the JSON file and folder are unchanged', (t) => {
    const dir = scratch(t);
    const file = jsonFile(dir, [{ txid: 'r', vout: 0, amount: 1, confirmations: 5 }]);
    const before = fs.readFileSync(file);
    okRun(run(['144', file], { cwd: dir }));
    assert.deepEqual(fs.readFileSync(file), before);
    assert.deepEqual(fs.readdirSync(dir), ['listunspent.json']);
  });

  await t.test('same input gives the same output (deterministic)', (t) => {
    const dir = scratch(t);
    const file = jsonFile(dir, [{ txid: 'r', vout: 0, amount: 1, confirmations: 5 }]);
    assert.equal(run(['144', file], { cwd: dir }).stdout, run(['144', file], { cwd: dir }).stdout);
  });

  // Known quirks, recorded so a change is noticed. None of these opens a coin early
  // or reports a wrong count, but they are looser than the documented input.
  await t.test('quirk: N written as 1e2, 0x10, +5 or with spaces is accepted as that number', (t) => {
    const dir = scratch(t);
    const file = jsonFile(dir, []);
    for (const [text, N] of [['1e2', 100], ['0x10', 16], ['+5', 5], [' 5', 5], ['5.0', 5]]) {
      const r = run([text, file], { cwd: dir });
      okRun(r);
      assert.equal(r.stdout, header(N) + footer(0, 0), text);
    }
  });

  await t.test('quirk: confirmations given as a numeric string or true is coerced to a number', (t) => {
    const dir = scratch(t);
    const r = run(['144', jsonFile(dir, [
      { txid: 'str', vout: 0, confirmations: '20' },
      { txid: 'bool', vout: 1, confirmations: true },
      { txid: 'arr', vout: 2, confirmations: [200] },
      { txid: 'nul', vout: 3, confirmations: null },
    ])], { cwd: dir });
    okRun(r);
    assert.ok(r.stdout.includes('str...:0' + NB + ' ? BTC' + NB + ' 124 blocks left'));
    assert.ok(r.stdout.includes('bool...:1' + NB + ' ? BTC' + NB + ' 143 blocks left'));
    // A one-element array is coerced to its number, so [200] is read as 200 confirmations.
    assert.ok(r.stdout.includes('arr...:2' + NB + ' ? BTC' + NB + ' OPEN - heir path usable now'));
    // null is coerced to 0, so it is shown as unconfirmed rather than skipped.
    assert.ok(r.stdout.includes('nul...:3' + NB + ' ? BTC' + NB + ' unconfirmed - timer not started'));
  });

  await t.test('null, array and primitive entries are skipped cleanly, and real coins still count', (t) => {
    const dir = scratch(t);
    const coins = [
      null,
      [],
      [200],
      'text',
      5,
      true,
      { txid: 'ok1', vout: 0, amount: 1, confirmations: 144 },
      { txid: 'ok2', vout: 1, amount: 1, confirmations: 10 },
    ];
    const r = run(['144', jsonFile(dir, coins)], { cwd: dir });
    okRun(r);
    assert.doesNotMatch(r.stderr, /TypeError|\n\s+at /);
    assert.equal(r.stdout, header(144)
      + ('?' + NB + ' skipped (bad coin entry)\n').repeat(6)
      + 'ok1...:0' + NB + ' 1 BTC' + NB + ' OPEN - heir path usable now\n'
      + 'ok2...:1' + NB + ' 1 BTC' + NB + ' 134 blocks left (about 0.9 days)\n'
      + footer(1, coins.length));
  });

  await t.test('countdown.js stays offline: no network or process modules are loaded', () => {
    const src = fs.readFileSync(SCRIPT, 'utf8');
    const mods = [...src.matchAll(/require\(['"]([^'"]+)['"]\)/g)].map((m) => m[1]);
    assert.deepEqual(mods, ['fs']);
  });
});
