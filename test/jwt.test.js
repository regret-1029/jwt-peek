'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const { cleanToken, parseJwt, analyze, humanDelta, JwtError } = require('../src/jwt');

const BIN = path.join(__dirname, '..', 'bin', 'jwt-peek.js');
// 2026-01-01T00:30:00Z — inside the sample token's 1h window.
const NOW = Date.parse('2026-01-01T00:30:00Z');

function makeToken(header, payload, signature = 'c2ln') {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64(header)}.${b64(payload)}.${signature}`;
}
const SAMPLE = makeToken(
  { alg: 'HS256', typ: 'JWT', kid: 'demo-key-1' },
  { sub: 'user-42', role: 'admin', iat: 1767225600, nbf: 1767225600, exp: 1767229200 },
);

function run(args, input) {
  return spawnSync(process.execPath, [BIN, ...args], { input, encoding: 'utf8' });
}

test('decodes header and payload, reports alg/typ/kid', () => {
  const r = analyze(SAMPLE, { nowMs: NOW });
  assert.equal(r.alg, 'HS256');
  assert.equal(r.typ, 'JWT');
  assert.equal(r.kid, 'demo-key-1');
  assert.equal(r.payload.sub, 'user-42');
  assert.equal(r.signatureVerified, false);
});

test('valid token: status, ISO times, lifetime', () => {
  const r = analyze(SAMPLE, { nowMs: NOW });
  assert.equal(r.status, 'valid');
  assert.equal(r.expired, false);
  assert.equal(r.iat.iso, '2026-01-01T00:00:00.000Z');
  assert.equal(r.exp.iso, '2026-01-01T01:00:00.000Z');
  assert.equal(r.lifetimeMs, 3600e3);
  assert.deepEqual(r.warnings, []);
});

test('expired token is flagged (exp == now counts as expired)', () => {
  const at = analyze(SAMPLE, { nowMs: Date.parse('2026-01-01T01:00:00Z') });
  assert.equal(at.status, 'expired');
  assert.equal(at.expired, true);
});

test('nbf in the future means not-yet-valid', () => {
  const tok = makeToken({ alg: 'HS256', typ: 'JWT' }, { nbf: 1767229200, exp: 1767232800 });
  const r = analyze(tok, { nowMs: NOW });
  assert.equal(r.status, 'not-yet-valid');
  assert.equal(r.notYetValid, true);
  assert.equal(r.expired, false);
});

test('no exp claim: no-expiry status plus warning', () => {
  const tok = makeToken({ alg: 'HS256', typ: 'JWT' }, { sub: 'x', iat: 1767225600 });
  const r = analyze(tok, { nowMs: NOW });
  assert.equal(r.status, 'no-expiry');
  assert.ok(r.warnings.some((w) => w.code === 'no-exp'));
});

test('alg none and empty signature are warned about', () => {
  const none = analyze(makeToken({ alg: 'none', typ: 'JWT' }, { exp: 1767229200 }, ''), { nowMs: NOW });
  assert.ok(none.warnings.some((w) => w.code === 'alg-none'));
  assert.equal(none.signaturePresent, false);
  const unsigned = analyze(makeToken({ alg: 'RS256', typ: 'JWT' }, { exp: 1767229200 }, ''), { nowMs: NOW });
  assert.ok(unsigned.warnings.some((w) => w.code === 'empty-signature'));
});

test('millisecond timestamps are detected and read as ms', () => {
  const tok = makeToken({ alg: 'HS256', typ: 'JWT' }, { iat: 1767225600000, exp: 1767229200000 });
  const r = analyze(tok, { nowMs: NOW });
  assert.equal(r.exp.iso, '2026-01-01T01:00:00.000Z');
  assert.equal(r.status, 'valid');
  assert.ok(r.warnings.some((w) => w.code === 'ms-timestamp'));
});

test('exp before iat, long-lived, and future iat warnings', () => {
  const born = analyze(makeToken({ alg: 'HS256', typ: 'JWT' }, { iat: 1767229200, exp: 1767225600 }), { nowMs: NOW });
  assert.ok(born.warnings.some((w) => w.code === 'exp-before-iat'));
  const long = analyze(makeToken({ alg: 'HS256', typ: 'JWT' }, { iat: 1767225600, exp: 1893456000 }), { nowMs: NOW });
  assert.ok(long.warnings.some((w) => w.code === 'long-lived'));
  const future = analyze(makeToken({ alg: 'HS256', typ: 'JWT' }, { iat: 1893456000, exp: 1893459600 }), { nowMs: NOW });
  assert.ok(future.warnings.some((w) => w.code === 'iat-in-future'));
});

test('non-numeric time claim is a warning, not a crash', () => {
  const tok = makeToken({ alg: 'HS256', typ: 'JWT' }, { exp: 'tomorrow' });
  const r = analyze(tok, { nowMs: NOW });
  assert.equal(r.exp.valid, false);
  assert.equal(r.status, 'no-expiry');
  assert.ok(r.warnings.some((w) => w.code === 'bad-time-claim'));
});

test('cleanToken strips Bearer / Authorization / quotes / line wraps', () => {
  assert.equal(cleanToken(`  Bearer ${SAMPLE} `), SAMPLE);
  assert.equal(cleanToken(`Authorization: Bearer ${SAMPLE}`), SAMPLE);
  assert.equal(cleanToken(`"${SAMPLE}"`), SAMPLE);
  const wrapped = `${SAMPLE.slice(0, 20)}\n${SAMPLE.slice(20)}`;
  assert.equal(cleanToken(wrapped), SAMPLE);
});

test('malformed tokens throw JwtError with a reason', () => {
  assert.throws(() => parseJwt('only.two'), JwtError);
  assert.throws(() => parseJwt('a.b.c.d'), JwtError);
  assert.throws(() => parseJwt('!!!.@@@.###'), /base64url/);
  const notJson = `${Buffer.from('hello').toString('base64url')}.${Buffer.from('{}').toString('base64url')}.c2ln`;
  assert.throws(() => parseJwt(notJson), /does not decode to JSON/);
  const arrayPayload = `${Buffer.from('{"alg":"HS256"}').toString('base64url')}.${Buffer.from('[1,2]').toString('base64url')}.c2ln`;
  assert.throws(() => parseJwt(arrayPayload), /not an object/);
  assert.throws(() => parseJwt(''), /empty/);
});

test('unicode payload claims survive decoding', () => {
  const tok = makeToken({ alg: 'HS256', typ: 'JWT' }, { name: '演示用户 🚀', exp: 1767229200 });
  assert.equal(analyze(tok, { nowMs: NOW }).payload.name, '演示用户 🚀');
});

test('humanDelta formats compact durations', () => {
  assert.equal(humanDelta(0), '0s');
  assert.equal(humanDelta(90e3), '1m 30s');
  assert.equal(humanDelta(2 * 24 * 3600e3 + 3 * 3600e3), '2d 3h');
  assert.equal(humanDelta(-3600e3), '1h');
});

test('CLI: token argument, Markdown output says signature not verified', () => {
  const r = run(['--now', '2026-01-01T00:30:00Z', SAMPLE]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /VALID for another 30m/);
  assert.match(r.stdout, /signature NOT verified/);
  assert.match(r.stdout, /alg HS256 · typ JWT · kid demo-key-1/);
  assert.match(r.stdout, /"sub": "user-42"/);
});

test('CLI: --check exits 1 on expired, 0 on valid', () => {
  assert.equal(run(['--check', '--now', '2026-01-01T00:30:00Z', SAMPLE]).status, 0);
  const expired = run(['--check', '--now', '2026-01-02T00:00:00Z', SAMPLE]);
  assert.equal(expired.status, 1);
  assert.match(expired.stdout, /EXPIRED/);
  // Without --check an expired token still exits 0 (it decoded fine).
  assert.equal(run(['--now', '2026-01-02T00:00:00Z', SAMPLE]).status, 0);
});

test('CLI: reads tokens from stdin, one per line, Bearer prefix ok', () => {
  const r = run(['--now', '1767227400'], `Bearer ${SAMPLE}\n${SAMPLE}\n`);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Token 1 of 2/);
  assert.match(r.stdout, /Token 2 of 2/);
});

test('CLI: --json is machine-readable and honest about verification', () => {
  const r = run(['--json', '--now', '2026-01-01T00:30:00Z', SAMPLE]);
  assert.equal(r.status, 0);
  const j = JSON.parse(r.stdout);
  assert.equal(j.status, 'valid');
  assert.equal(j.signatureVerified, false);
  assert.equal(j.exp.iso, '2026-01-01T01:00:00.000Z');
  assert.equal(j.payload.role, 'admin');
});

test('CLI: malformed token and bad usage exit 2', () => {
  const bad = run(['not-a-jwt']);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /3 dot-separated parts/);
  assert.equal(run(['--nope', SAMPLE]).status, 2);
  assert.equal(run(['--now', 'whenever', SAMPLE]).status, 2);
});
