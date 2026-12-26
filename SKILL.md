---
name: jwt-peek
description: Decode a JWT locally — header (alg/typ/kid), payload claims, iat/nbf/exp as human times, expired / not-yet-valid / no-expiry status, and warnings for alg=none, missing exp, empty signature, millisecond timestamps, and long-lived tokens. Use when a user pastes a token and asks what is in it, why auth is failing (expired? not yet valid? wrong claims?), or when a token expires. Never verifies the signature.
---

# jwt-peek

Zero-dependency Node (>= 18) CLI. No install, no network — the token
never leaves the machine (unlike pasting it into a web decoder).

## Usage

```bash
node bin/jwt-peek.js [--json] [--check] [--now ISO|EPOCH] [token ...]
echo "$TOKEN" | node bin/jwt-peek.js [--json] [--check]
```

- Accepts a bare token, `Bearer <token>`, a pasted
  `Authorization: Bearer ...` line, or a quoted / line-wrapped token.
  With no argument (or `-`), reads tokens from stdin, one per line.
- Default output is Markdown: status line, alg/typ/kid, signature
  presence/size, iat/nbf/exp in ISO + relative time, lifetime,
  warnings, then header and payload as JSON.
- `--now 2026-01-01T00:30:00Z` (or epoch seconds) pins "now" so
  expired/valid judgments are reproducible.
- `--json` for machine-readable output (status, time claims with ISO
  instants, warnings, header, payload).
- `--check` exits 1 when any token is expired or not yet valid — a CI
  gate for "is this fixture/service token still usable?".
- Exit codes: 0 ok, 1 expired/not-yet-valid with `--check`,
  2 usage error or malformed token.

## What it checks

- Structure: exactly 3 base64url segments; header and payload must
  decode to JSON objects.
- Status: `valid`, `expired` (exp reached), `not-yet-valid`
  (nbf in the future), `no-expiry` (no usable exp).
- Warnings: `alg-none`, `missing-alg`, `empty-signature`,
  `none-with-signature`, `missing-typ`, `odd-typ`, `no-exp`,
  `exp-before-iat`, `nbf-after-exp`, `iat-in-future`, `long-lived`
  (lifetime > 30d), `ms-timestamp` (iat/exp in milliseconds instead of
  seconds — read as ms for display), `bad-time-claim`.

## Hard limit — say this when reporting

jwt-peek does **not** verify the signature and cannot: it has no key.
Anyone can forge the header/payload it prints. It answers "what does
this token claim, and is it inside its time window?" — never "is this
token genuine?". Do not present decoded claims as authenticated facts,
and do not use it to make auth decisions. Payloads are encoded, not
encrypted: anything in there is readable by whoever holds the token.

## Reporting back

Quote the status with its concrete time ("expired 2d 3h ago, exp
2026-01-01T01:00:00Z"), alg/typ, the claims that matter, and each
warning code. If `--now` was pinned, state the time you used.
