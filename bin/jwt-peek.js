#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { analyze, humanDelta, JwtError } = require('../src/jwt');

const USAGE = `Usage: jwt-peek [--json] [--check] [--now ISO|EPOCH] [token ...]
       echo "$TOKEN" | jwt-peek [--json] [--check]

Decode a JWT locally: header (alg/typ/kid), payload claims, and the
iat / nbf / exp time claims as human times with expired / not-yet-valid
status. Accepts a bare token, "Bearer <token>", or a pasted
"Authorization: Bearer ..." line. With no token argument (or "-"),
tokens are read from stdin, one per line.

WARNING: this does NOT verify the signature. Anyone can forge the
contents you see here — never trust a decoded token for auth decisions.
It only answers "what does this token claim, and is it in its window?"

Options:
  --json          machine-readable JSON instead of Markdown
  --check         exit 1 if any token is expired or not yet valid (CI gate)
  --now WHEN      pin "now": an ISO datetime or epoch seconds
                  (default: the current time)
  -h, --help      show this help

Exit codes: 0 ok, 1 expired/not-yet-valid with --check,
2 usage error or malformed token.
`;

function parseArgs(argv) {
  const opts = { json: false, check: false, nowMs: Date.now(), tokens: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = (name) => {
      const eq = arg.indexOf('=');
      if (eq >= 0) return arg.slice(eq + 1);
      i += 1;
      if (i >= argv.length) throw new Error(`${name} needs a value`);
      return argv[i];
    };
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--check') opts.check = true;
    else if (arg === '--now' || arg.startsWith('--now=')) {
      const raw = takeValue('--now');
      const ms = /^\d+(\.\d+)?$/.test(raw) ? Number(raw) * 1000 : Date.parse(raw);
      if (!Number.isFinite(ms)) throw new Error(`--now "${raw}" is not an ISO datetime or epoch seconds`);
      opts.nowMs = ms;
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`unknown option: ${arg}`);
    } else {
      opts.tokens.push(arg);
    }
  }
  return opts;
}

function fmtClaim(label, claim, nowMs) {
  if (!claim) return `- ${label}: (absent)`;
  if (!claim.valid) return `- ${label}: ${JSON.stringify(claim.raw)} (not a number)`;
  const delta = claim.ms - nowMs;
  const rel = delta >= 0 ? `in ${humanDelta(delta)}` : `${humanDelta(delta)} ago`;
  return `- ${label}: ${claim.iso} (${rel})`;
}

function statusLine(report) {
  const { status, exp, nbf, nowMs } = report;
  if (status === 'expired') return `EXPIRED ${humanDelta(nowMs - exp.ms)} ago`;
  if (status === 'not-yet-valid') return `NOT YET VALID (starts in ${humanDelta(nbf.ms - nowMs)})`;
  if (status === 'no-expiry') return 'NO EXPIRY (no usable exp claim)';
  return `VALID for another ${humanDelta(exp.ms - nowMs)}`;
}

function renderMarkdown(report, index, total) {
  const out = [];
  out.push(total > 1 ? `## Token ${index + 1} of ${total}` : '## JWT');
  out.push('');
  out.push(`- status: **${statusLine(report)}** (signature NOT verified)`);
  const headBits = [`alg ${report.alg || '(missing)'}`, `typ ${report.typ || '(missing)'}`];
  if (report.kid) headBits.push(`kid ${report.kid}`);
  out.push(`- header: ${headBits.join(' · ')}`);
  out.push(report.signaturePresent
    ? `- signature: present, ${report.signatureBytes} byte(s) decoded (not verified)`
    : '- signature: (empty)');
  out.push(fmtClaim('iat (issued at)', report.iat, report.nowMs));
  out.push(fmtClaim('nbf (not before)', report.nbf, report.nowMs));
  out.push(fmtClaim('exp (expires)', report.exp, report.nowMs));
  if (report.lifetimeMs != null) out.push(`- lifetime (exp - iat): ${humanDelta(report.lifetimeMs)}`);
  if (report.warnings.length) {
    out.push('');
    out.push('### Warnings');
    out.push('');
    for (const w of report.warnings) out.push(`- \`${w.code}\`: ${w.message}`);
  }
  out.push('');
  out.push('### Header');
  out.push('');
  out.push('```json');
  out.push(JSON.stringify(report.header, null, 2));
  out.push('```');
  out.push('');
  out.push('### Payload');
  out.push('');
  out.push('```json');
  out.push(JSON.stringify(report.payload, null, 2));
  out.push('```');
  return out.join('\n');
}

function claimJson(claim) {
  if (!claim) return null;
  return { raw: claim.raw, iso: claim.iso, valid: claim.valid, looksLikeMs: claim.looksLikeMs };
}

function toJson(report) {
  return {
    status: report.status,
    expired: report.expired,
    notYetValid: report.notYetValid,
    signatureVerified: false,
    alg: report.alg,
    typ: report.typ,
    kid: report.kid,
    signaturePresent: report.signaturePresent,
    signatureBytes: report.signatureBytes,
    iat: claimJson(report.iat),
    nbf: claimJson(report.nbf),
    exp: claimJson(report.exp),
    lifetimeMs: report.lifetimeMs,
    now: new Date(report.nowMs).toISOString(),
    warnings: report.warnings,
    header: report.header,
    payload: report.payload,
  };
}

function readStdinTokens() {
  const text = fs.readFileSync(0, 'utf8');
  return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`jwt-peek: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  let tokens = [];
  for (const t of opts.tokens) {
    if (t === '-') tokens.push(...readStdinTokens());
    else tokens.push(t);
  }
  if (!tokens.length) {
    if (process.stdin.isTTY) {
      process.stderr.write(`jwt-peek: no token given\n\n${USAGE}`);
      return 2;
    }
    tokens = readStdinTokens();
  }
  if (!tokens.length) {
    process.stderr.write('jwt-peek: no token on stdin\n');
    return 2;
  }

  const reports = [];
  for (let i = 0; i < tokens.length; i += 1) {
    try {
      reports.push(analyze(tokens[i], { nowMs: opts.nowMs }));
    } catch (err) {
      if (err instanceof JwtError) {
        const where = tokens.length > 1 ? `token ${i + 1}: ` : '';
        process.stderr.write(`jwt-peek: ${where}${err.message}\n`);
        return 2;
      }
      throw err;
    }
  }

  if (opts.json) {
    const payload = reports.map(toJson);
    process.stdout.write(`${JSON.stringify(reports.length === 1 ? payload[0] : payload, null, 2)}\n`);
  } else {
    process.stdout.write(`${reports.map((r, i) => renderMarkdown(r, i, reports.length)).join('\n\n')}\n`);
  }
  const bad = reports.some((r) => r.expired || r.notYetValid);
  return opts.check && bad ? 1 : 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { main, parseArgs, renderMarkdown, toJson };
