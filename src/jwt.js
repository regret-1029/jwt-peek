'use strict';

// jwt-peek core: decode a JWT's header/payload and report its time claims.
// IMPORTANT: this never verifies the signature. A decoded token is just
// base64url-encoded JSON that anyone can forge — never trust it for auth.

const B64URL_RE = /^[A-Za-z0-9_-]*={0,2}$/;

class JwtError extends Error {}

// Accept the ways people actually paste tokens: surrounding whitespace or
// quotes, an "Authorization: Bearer ..." prefix, line wraps in the middle.
function cleanToken(raw) {
  let s = String(raw == null ? '' : raw).trim();
  s = s.replace(/^authorization\s*:\s*/i, '');
  s = s.replace(/^bearer\s+/i, '');
  if (s.length >= 2 && ((s[0] === '"' && s.endsWith('"')) || (s[0] === "'" && s.endsWith("'")))) {
    s = s.slice(1, -1).trim();
  }
  return s.replace(/\s+/g, '');
}

function decodeSegment(segment, label) {
  if (!B64URL_RE.test(segment)) {
    throw new JwtError(`${label} is not valid base64url (bad characters)`);
  }
  const unpadded = segment.replace(/=+$/, '');
  // A base64 length of 1 mod 4 can never be valid.
  if (unpadded.length % 4 === 1) {
    throw new JwtError(`${label} is not valid base64url (bad length)`);
  }
  let text;
  try {
    text = Buffer.from(unpadded, 'base64url').toString('utf8');
  } catch {
    throw new JwtError(`${label} is not valid base64url`);
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new JwtError(`${label} does not decode to JSON`);
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new JwtError(`${label} JSON is not an object`);
  }
  return value;
}

function parseJwt(raw) {
  const token = cleanToken(raw);
  if (!token) throw new JwtError('empty token');
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new JwtError(`a JWT has 3 dot-separated parts (header.payload.signature), got ${parts.length}`);
  }
  const [headerSeg, payloadSeg, signatureSeg] = parts;
  if (!headerSeg) throw new JwtError('header segment is empty');
  if (!payloadSeg) throw new JwtError('payload segment is empty');
  if (signatureSeg && !B64URL_RE.test(signatureSeg)) {
    throw new JwtError('signature is not valid base64url (bad characters)');
  }
  const header = decodeSegment(headerSeg, 'header');
  const payload = decodeSegment(payloadSeg, 'payload');
  let signatureBytes = 0;
  if (signatureSeg) {
    try {
      signatureBytes = Buffer.from(signatureSeg.replace(/=+$/, ''), 'base64url').length;
    } catch {
      signatureBytes = 0;
    }
  }
  return {
    header,
    payload,
    signature: signatureSeg,
    signatureBytes,
    segments: { header: headerSeg.length, payload: payloadSeg.length, signature: signatureSeg.length },
  };
}

// NumericDate claims (iat/exp/nbf) are seconds since the epoch (RFC 7519).
// Some issuers wrongly use milliseconds; flag that instead of printing 1970+
// or year 50000 nonsense.
function timeClaim(payload, name) {
  const v = payload[name];
  if (v === undefined) return null;
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    return { name, raw: v, valid: false, ms: null, iso: null, looksLikeMs: false };
  }
  const looksLikeMs = v > 1e11; // seconds would be past year 5138
  const ms = looksLikeMs ? v : v * 1000;
  return { name, raw: v, valid: true, ms, iso: new Date(ms).toISOString(), looksLikeMs };
}

function humanDelta(ms) {
  const abs = Math.abs(ms);
  const units = [
    ['y', 365.25 * 24 * 3600e3],
    ['d', 24 * 3600e3],
    ['h', 3600e3],
    ['m', 60e3],
    ['s', 1e3],
  ];
  const parts = [];
  let rest = abs;
  for (const [label, size] of units) {
    const n = Math.floor(rest / size);
    if (n > 0) {
      parts.push(`${n}${label}`);
      rest -= n * size;
    }
    if (parts.length === 2) break;
  }
  if (!parts.length) return '0s';
  return parts.join(' ');
}

const LONG_LIVED_MS = 30 * 24 * 3600e3;

function analyze(raw, { nowMs = Date.now() } = {}) {
  const parsed = parseJwt(raw);
  const { header, payload } = parsed;
  const iat = timeClaim(payload, 'iat');
  const exp = timeClaim(payload, 'exp');
  const nbf = timeClaim(payload, 'nbf');
  const warnings = [];
  const warn = (code, message) => warnings.push({ code, message });

  const alg = typeof header.alg === 'string' ? header.alg : null;
  const typ = typeof header.typ === 'string' ? header.typ : null;
  if (!alg) warn('missing-alg', 'header has no "alg"');
  if (alg && alg.toLowerCase() === 'none') {
    warn('alg-none', 'alg is "none" — the token is unsigned; any server accepting it is broken');
  }
  if (alg && alg.toLowerCase() !== 'none' && !parsed.signature) {
    warn('empty-signature', `alg is ${alg} but the signature segment is empty`);
  }
  if (alg && alg.toLowerCase() === 'none' && parsed.signature) {
    warn('none-with-signature', 'alg is "none" but a signature segment is present');
  }
  if (!typ) warn('missing-typ', 'header has no "typ" (usually "JWT")');
  else if (typ.toLowerCase() !== 'jwt' && !typ.toLowerCase().endsWith('+jwt')) {
    warn('odd-typ', `typ is "${typ}", not "JWT"`);
  }

  for (const claim of [iat, exp, nbf]) {
    if (!claim) continue;
    if (!claim.valid) warn('bad-time-claim', `"${claim.name}" is not a number (${JSON.stringify(claim.raw)})`);
    else if (claim.looksLikeMs) {
      warn('ms-timestamp', `"${claim.name}" looks like milliseconds, not seconds — read as ms for display`);
    }
  }
  if (!exp) warn('no-exp', 'no "exp" claim — this token never expires');
  if (exp && exp.valid && iat && iat.valid && exp.ms <= iat.ms) {
    warn('exp-before-iat', 'exp is not after iat — the token was born expired');
  }
  if (exp && exp.valid && nbf && nbf.valid && nbf.ms >= exp.ms) {
    warn('nbf-after-exp', 'nbf is not before exp — there is no moment this token is valid');
  }
  if (iat && iat.valid && iat.ms > nowMs + 60e3) {
    warn('iat-in-future', 'iat is in the future (clock skew, or a forged/preview token)');
  }
  const lifetimeMs = exp && exp.valid && iat && iat.valid ? exp.ms - iat.ms : null;
  if (lifetimeMs != null && lifetimeMs > LONG_LIVED_MS) {
    warn('long-lived', `lifetime is ${humanDelta(lifetimeMs)} (>30d) — long-lived tokens are risky if leaked`);
  }

  const expired = Boolean(exp && exp.valid && nowMs >= exp.ms);
  const notYetValid = Boolean(nbf && nbf.valid && nowMs < nbf.ms);
  let status;
  if (expired) status = 'expired';
  else if (notYetValid) status = 'not-yet-valid';
  else if (!exp || !exp.valid) status = 'no-expiry';
  else status = 'valid';

  return {
    header,
    payload,
    alg,
    typ,
    kid: typeof header.kid === 'string' ? header.kid : null,
    signatureBytes: parsed.signatureBytes,
    signaturePresent: parsed.signature.length > 0,
    segments: parsed.segments,
    iat,
    exp,
    nbf,
    lifetimeMs,
    expired,
    notYetValid,
    status,
    warnings,
    nowMs,
    signatureVerified: false,
  };
}

module.exports = { JwtError, cleanToken, decodeSegment, parseJwt, timeClaim, humanDelta, analyze };
