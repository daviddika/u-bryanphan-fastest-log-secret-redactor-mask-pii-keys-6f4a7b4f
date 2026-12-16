# u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

[![u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/daviddika/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/daviddika/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

An entry for make.fun's "Fastest Log Secret Redactor: Mask PII & Keys"
bounty: scrub API keys, email addresses and 16-digit card numbers from a
log, in that exact order, leaving every other byte untouched — least CPU
time wins.

## How it works

`main.ts` is a one-line shim importing `main.mjs` (the kit rules suggest
this shape), so Node's type-stripping transform only sees one line. The
program reads the single `/input/<id>.in` file and writes
`/output/<id>.out`, Node standard library only, no network, deterministic.

The three replacements, in order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

Speed comes from three choices, each argued in the `main.mjs` header:

- **latin1 I/O.** The input is valid UTF-8 and every pattern character is
  ASCII, so mapping bytes 1:1 through latin1 gives byte-identical output
  (non-ASCII bytes are never pattern or word characters) without paying
  for UTF-8 decode/encode.
- **Regex for keys and cards**, where the engine anchors on literal
  prefixes / digit groups and scans natively (the card pattern is
  unrolled, which cannot change its matches).
- **A linear, `@`-anchored scan for emails** instead of the email regex,
  whose `[local]+` is attempted inside every long token and backtracks
  hunting for `@` — that pass is ~85% of the naive program's work. The
  scan reproduces the regex semantics exactly: maximal local run before
  each `@` (bounded by the previous match's end), then the rightmost dot
  in the domain run with a domain character before it and two letters
  after it, taking the full letter run. Successive `@` scans are
  disjoint, so the pass is O(n) even on near-miss-heavy logs.

## Verification

Byte-exact against the kit's reference outputs (all four public cases,
including the 1.8 MB practice log) and against a naive three-regex
reference on 4,000 generated fuzz cases plus hand-written edge cases
(empty input, CRLF, no trailing newline, keys inside emails, cards glued
to emails/letters/underscores, non-ASCII text, very long tokens).

Timing (cold process, Node start included, median of 21 runs, local
Node 24): the 1.74 MiB practice log takes ~155 ms end to end versus
~191 ms for the naive UTF-8 three-regex program; doubled to 3.47 MiB it
takes ~170 ms versus ~295 ms naive. Warm, the redaction work itself is
~11 ms on the practice log versus ~76 ms naive, almost all of the saving
coming from replacing the email regex (~63 ms) with the linear scan.
