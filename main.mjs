// Fastest Log Secret Redactor: Mask PII & Keys
//
// Entry point is main.ts (run as `node main.ts`); it is a one-line shim
// importing this file, as the kit rules suggest, so Node's type-stripping
// transform only ever sees one line and the real code loads as plain JS.
//

// Spec (exact order, each pass over the whole text):
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]
// Every other byte is left untouched.
//
// Why this shape:
// * The input is valid UTF-8 (<= 4 MiB, no BOM, no NUL) and every character
//   the patterns name is ASCII. Reading/writing as latin1 maps bytes 1:1 to
//   code units, so non-ASCII bytes (>= 0x80) are never pattern characters and
//   are never word characters for \b -- exactly as the decoded text behaves
//   (accented letters/emoji are not [A-Za-z0-9_] either). The output bytes
//   are therefore identical, without paying for UTF-8 decode/encode.
// * Keys and cards use the regex engine, which anchors on the literal
//   prefixes / digit groups and scans in native code. The card pattern is
//   unrolled; the optional separators can only sit after a group of four
//   digits and are never digits themselves, so unrolling cannot change
//   which matches are taken or where they end.
// * The email regex is the slow pass: [local]+ is attempted at almost every
//   position inside long alphanumeric tokens and backtracks looking for '@'.
//   Pass 2 below is a linear scan anchored on '@' (found with indexOf, i.e.
//   native search) that reproduces the regex semantics exactly:
//     - For a given '@', a match using it must start at the beginning of
//       the maximal run of local-part characters ending just before '@'
//       (bounded below by the end of the previous match, because the
//       search resumes there -- e.g. the ".x" in "a@b.com.x@y.org"), and
//       needs at least one such character. The local part cannot contain
//       '@', so no match can cross an earlier '@'; processing '@'s left to
//       right therefore finds the same leftmost matches as the regex.
//     - The domain part [A-Za-z0-9.-]+ is greedy and backtracks only to
//       expose a '.' followed by at least two letters. So, within the
//       maximal domain-character run after '@', the match uses the
//       rightmost '.' that has at least one domain character before it
//       (the '+' before the dot) and two letters after it, and then takes
//       the whole letter run after that dot ([A-Za-z]{2,} is greedy and
//       nothing follows it). If no such dot exists, this '@' cannot be
//       part of any match, whatever local start is chosen.
//     - After a match, scanning resumes at its end, as with replace(/g).
//   Left runs, domain runs and dot scans for successive '@'s are disjoint
//   (each stops at an '@' or at the previous match end), so the pass is
//   O(n) even on near-miss-heavy input.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const KEY_RE = /(?:sk_|pk_|mfk_)[A-Za-z0-9_-]{12,}/g;
const CARD_RE = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

function redactEmails(s) {
  const n = s.length;
  const parts = [];
  let cursor = 0; // start of the not-yet-emitted plain text
  let search = 0; // where to look for the next '@'
  for (;;) {
    const at = s.indexOf('@', search);
    if (at < 0) break;

    // Local part: maximal run of [A-Za-z0-9._%+-] ending at `at`,
    // not reaching back before the previous match's end.
    let start = at;
    while (start > cursor) {
      const c = s.charCodeAt(start - 1);
      if (
        (c >= 48 && c <= 57) || // 0-9
        (c >= 65 && c <= 90) || // A-Z
        (c >= 97 && c <= 122) || // a-z
        c === 46 || // .
        c === 95 || // _
        c === 37 || // %
        c === 43 || // +
        c === 45 // -
      ) {
        start--;
      } else {
        break;
      }
    }
    if (start === at) {
      search = at + 1;
      continue;
    }

    // Domain run: maximal run of [A-Za-z0-9.-] after '@'.
    let runEnd = at + 1;
    while (runEnd < n) {
      const c = s.charCodeAt(runEnd);
      if (
        (c >= 48 && c <= 57) ||
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        c === 46 || // .
        c === 45 // -
      ) {
        runEnd++;
      } else {
        break;
      }
    }

    // Rightmost '.' in the domain run with >= 1 domain char before it
    // (position >= at + 2) and >= 2 letters after it; the match then
    // extends over the full letter run after that dot.
    let end = -1;
    for (let p = runEnd - 1; p >= at + 2; p--) {
      if (s.charCodeAt(p) !== 46 || p + 2 >= runEnd) continue;
      const c1 = s.charCodeAt(p + 1);
      const c2 = s.charCodeAt(p + 2);
      if (
        !(
          ((c1 >= 65 && c1 <= 90) || (c1 >= 97 && c1 <= 122)) &&
          ((c2 >= 65 && c2 <= 90) || (c2 >= 97 && c2 <= 122))
        )
      ) {
        continue;
      }
      end = p + 3;
      while (end < runEnd) {
        const c = s.charCodeAt(end);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) end++;
        else break;
      }
      break;
    }
    if (end < 0) {
      search = at + 1;
      continue;
    }

    parts.push(s.slice(cursor, start), '[EMAIL]');
    cursor = end;
    search = end;
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(cursor));
  return parts.join('');
}

const files = readdirSync('/input');
let name = files[0];
for (const f of files) {
  if (f.endsWith('.in')) {
    name = f;
    break;
  }
}
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';

const text = readFileSync('/input/' + name, 'latin1');
const redacted = redactEmails(text.replace(KEY_RE, '[KEY]')).replace(
  CARD_RE,
  '[CARD]',
);
writeFileSync('/output/' + outName, redacted, 'latin1');
