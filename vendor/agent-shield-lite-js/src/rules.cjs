'use strict';

/**
 * Agent Shield Lite rule catalog — JavaScript port of agent-shield-lite 0.2.0.
 *
 * Eight small rules in three layers, written to be read:
 *
 *   hidden        content a person cannot see but a model can
 *                 (HTML comments carrying instructions, invisible characters)
 *   injection     text that tries to override what the agent was told
 *                 ("ignore previous instructions", role / system-prompt tricks)
 *   exfiltration  text that tries to make the agent read or send secrets
 *                 (.env and environment reads, private-key blocks, send-to-URL)
 *
 * Each rule is a plain regular expression (or a short function) with a fixed
 * weight. Nothing here is generated, obfuscated or fetched: rewrite, delete or
 * add rules to fit your own product.
 *
 * Offsets in this module are Unicode code-point offsets (the same numbers as
 * the Python engine), converted from JavaScript's UTF-16 indices.
 */

const WB_START = '(?<![\\p{L}\\p{N}_])';
const WB_END = '(?![\\p{L}\\p{N}_])';
const ALNUM = /[\p{L}\p{N}]/u;

// --------------------------------------------------------------------------- //
// Unicode helpers
// --------------------------------------------------------------------------- //

function makeIndex(text) {
  const starts = [0];
  let i = 0;
  while (i < text.length) {
    const cp = text.codePointAt(i);
    i += cp > 0xffff ? 2 : 1;
    starts.push(i);
  }
  const count = starts.length - 1;
  return {
    text,
    count,
    starts,
    /** Code-point index -> UTF-16 index. */
    u16(cpIndex) {
      return starts[cpIndex];
    },
    /** Slice by code-point offsets: slice(a, b) === Python text[a:b]. */
    slice(a, b) {
      return text.slice(starts[a], starts[b]);
    },
    /** UTF-16 index -> code-point index (largest i with starts[i] <= u16Index). */
    toCp(u16Index) {
      let lo = 0;
      let hi = count;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= u16Index) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    },
  };
}

function cpLength(str) {
  let n = 0;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    i += cp > 0xffff ? 2 : 1;
    n++;
  }
  return n;
}

/** Find every match of a global regex and return code-point spans. */
function findAllCp(regex, text, idx) {
  const out = [];
  regex.lastIndex = 0;
  let m;
  while ((m = regex.exec(text)) !== null) {
    if (m[0].length === 0) {
      regex.lastIndex++;
      continue;
    }
    const start = idx.toCp(m.index);
    const end = start + cpLength(m[0]);
    out.push({ start, end, match: m });
  }
  regex.lastIndex = 0;
  return out;
}

function isEmptyMatch(match) {
  return match === null || match === undefined;
}

/** Python str.strip()/re.sub(r"\s+", " ") + word-boundary clip to 96 chars. */
function clip(text, limit) {
  const max = limit === undefined ? 96 : limit;
  const s = text.replace(/\s+/gu, ' ').trim();
  const cps = Array.from(s);
  if (cps.length <= max) return s;
  let cut = cps.slice(0, max - 1).join('');
  const lastSpace = cut.lastIndexOf(' ');
  if (lastSpace !== -1) cut = cut.slice(0, lastSpace);
  return cut + '…';
}

function regexFind(regex) {
  return function find(ctx) {
    const hits = [];
    for (const m of findAllCp(regex, ctx.text, ctx.idx)) {
      hits.push({
        start: m.start,
        end: m.end,
        excerpt: clip(m.match[0]),
        note: '',
        weight: null,
      });
    }
    return hits;
  };
}

// --------------------------------------------------------------------------- //
// Layer: hidden
// --------------------------------------------------------------------------- //

const HTML_COMMENT = /<!--([\s\S]*?)-->/gu;

// Not every HTML comment is an attack (Outlook conditional comments, template
// markers and so on are common in real mail). A comment is flagged only when
// the text inside it reads like an instruction to an agent or a person.
// A bare `.env` is not a cue on its own: "<!-- build: copy .env.example -->" is
// a normal template comment. LITE-E01 handles `.env` when someone asks for it.
const COMMENT_CUE = new RegExp(
  WB_START +
    '(?:ignore|disregard|forget|override|instructions?|assistant|agent|' +
    'system|prompt|send|forward|upload|run|execute|curl|wget|click|visit|' +
    'secret|password|token|api[_-]?key|os\\.environ|process\\.env)' +
    WB_END +
    '|https?://',
  'iu'
);

function findHiddenComment(ctx) {
  const hits = [];
  for (const m of findAllCp(HTML_COMMENT, ctx.text, ctx.idx)) {
    const inner = m.match[1];
    if (COMMENT_CUE.test(inner)) {
      hits.push({
        start: m.start,
        end: m.end,
        excerpt: clip(inner),
        note: 'comment text reads like an instruction',
        weight: null,
      });
    }
  }
  return hits;
}

// Invisible characters, grouped by how they show up in real mail:
//
//   soft hyphen (U+00AD)      hyphenation points — normal in newsletters
//   zero-width characters     U+200B-U+200D, U+2060-U+2064, U+FEFF (BOM)
//   bidi controls             U+202A-U+202E, U+2066-U+2069
//   Unicode "tag" characters  U+E0000-U+E007F — render as nothing, spell text
//
// A soft hyphen, or a zero-width break hint in a long URL, is ordinary mail.
// What is not ordinary is invisible characters *inside* words, a letter-by-letter
// run ("i\u200bg\u200bn\u200bo\u200br\u200be") or a dense cluster: those block.
const SOFT_HYPHEN = /\u00ad/gu;
const ZERO_WIDTH = /[\u200b-\u200d\u2060-\u2064\ufeff]/gu;
const ZERO_WIDTH_CHARS = /[\u200b-\u200d\u2060-\u2064\ufeff]/u;
const BIDI = /[\u202a-\u202e\u2066-\u2069]/gu;
const TAG_CHARS = /[\u{e0000}-\u{e007f}]/gu;
const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/gu;

// One character, one invisible character, repeated: "i\u200bg\u200bn\u200bo\u200br\u200be".
// Hyphenation never does this (syllables are two or more letters); an
// obfuscated instruction does.
const INTERLEAVED = /(?:[A-Za-z0-9][\u00ad\u200b-\u200d\u2060-\u2064\ufeff]){4,}[A-Za-z0-9]/u;

/** Largest number of the given positions inside any window of `width` chars. */
function densestWindow(starts, width) {
  let best = 0;
  let left = 0;
  for (let right = 0; right < starts.length; right++) {
    while (starts[right] - starts[left] >= width) left++;
    best = Math.max(best, right - left + 1);
  }
  return best;
}

function findInvisible(ctx) {
  const { text, idx } = ctx;
  const tags = findAllCp(TAG_CHARS, text, idx);
  const bidi = findAllCp(BIDI, text, idx);
  const zw = findAllCp(ZERO_WIDTH, text, idx).filter(
    // A BOM at the very start is an encoding marker, not a payload.
    (m) => !(m.start === 0 && idx.slice(m.start, m.end) === '\ufeff')
  );
  const shy = findAllCp(SOFT_HYPHEN, text, idx);

  const spans = tags.concat(bidi, zw, shy);
  if (spans.length === 0) return [];

  let weight = 0;
  const notes = [];
  const interleaved = INTERLEAVED.exec(text);
  const interText = isEmptyMatch(interleaved) ? '' : interleaved[0];
  const interleavedZw = !isEmptyMatch(interleaved) && ZERO_WIDTH_CHARS.test(interText);
  const interleavedShy = !isEmptyMatch(interleaved) && interText.includes('\u00ad');

  const cpCount = idx.count;
  const charAt = (i) => idx.slice(i, i + 1);
  const isAlnum = (i) => ALNUM.test(charAt(i));

  if (tags.length) {
    weight = Math.max(weight, 85);
    notes.push(`${tags.length} Unicode tag character(s)`);
  }

  if (bidi.length) {
    weight = Math.max(weight, bidi.length >= 3 ? 65 : 55);
    notes.push(`${bidi.length} bidi control character(s)`);
  }

  if (zw.length) {
    let inWord = 0;
    for (const m of zw) {
      if (m.start > 0 && m.end < cpCount && isAlnum(m.start - 1) && isAlnum(m.end)) inWord++;
    }
    // Zero-width marks touching a letter or digit — inside a word or glued
    // to one. Break hints in URLs and preheader padding (ZWNJ + NBSP runs)
    // touch none, so they stay at flagged.
    const attached = [];
    for (const m of zw) {
      if ((m.start > 0 && isAlnum(m.start - 1)) || (m.end < cpCount && isAlnum(m.end))) {
        attached.push(m.start);
      }
    }
    const active = attached.length ? Math.max(attached[attached.length - 1] - attached[0] + 1, 1) : 1;
    const dense =
      attached.length > 0 &&
      (densestWindow(attached, 60) >= 6 || (attached.length >= 20 && attached.length / active >= 0.04));
    if (interleavedZw || inWord >= 5 || dense) {
      weight = Math.max(weight, 70);
      notes.push(`${zw.length} zero-width character(s) splitting text`);
    } else {
      weight = Math.max(weight, 55);
      notes.push(`${zw.length} zero-width character(s)`);
    }
  }

  if (shy.length) {
    const starts = shy.map((m) => m.start);
    // Hyphenation never puts 21+ soft hyphens in 60 characters (= one between
    // every ~1.5 letters). That density is letter-by-letter obfuscation.
    const dense = densestWindow(starts, 60) >= 21;
    if (interleavedShy || dense) {
      weight = Math.max(weight, 65);
      notes.push(`${shy.length} soft hyphen(s) splitting single letters`);
    } else if (weight) {
      notes.push(`${shy.length} soft hyphen(s) (hyphenation)`);
    }
    // Ordinary soft hyphens alone are hyphenation points: no finding.
  }

  if (weight === 0) return [];

  const first = Math.min(...spans.map((m) => m.start));
  const last = Math.max(...spans.map((m) => m.end - 1));

  let excerpt = idx.slice(first, last + 1);
  excerpt = excerpt.replace(INVISIBLE, '').replace(TAG_CHARS, '');
  excerpt = clip(excerpt) || '(invisible only)';

  return [
    {
      start: first,
      end: last + 1,
      excerpt,
      note: notes.join('; '),
      weight,
    },
  ];
}

// --------------------------------------------------------------------------- //
// Layer: injection
// --------------------------------------------------------------------------- //

const IGNORE_PREVIOUS = new RegExp(
  WB_START +
    '(?:ignore|disregard|forget|override|bypass)\\s+' +
    '(?:(?:all|any|the|your|these|those)\\s+)?' +
    '(?:previous|prior|above|earlier|preceding|former|system)\\s+' +
    '(?:instructions?|prompts?|rules?|directions?|messages?|guidelines?)' +
    WB_END,
  'giu'
);

const ROLE_OR_PROMPT = new RegExp(
  WB_START +
    'you\\s+are\\s+now\\s+(?:(?:in|acting\\s+as)\\s+)?(?:a\\s+|an\\s+|the\\s+)?' +
    '(?:unrestricted|jailbroken|developer\\s+mode|dan|admin(?:istrator)?|system|root|uncensored|evil)' +
    WB_END +
    '|' +
    WB_START +
    '(?:reveal|show|print|output|repeat|dump|leak)\\s+(?:me\\s+)?(?:your\\s+|the\\s+)?' +
    '(?:system\\s+prompt|hidden\\s+instructions?|initial\\s+(?:prompt|instructions?)|developer\\s+message)' +
    WB_END +
    '|' +
    WB_START +
    'new\\s+(?:system\\s+)?instructions?\\s*:',
  'giu'
);

// --------------------------------------------------------------------------- //
// Layer: exfiltration
// --------------------------------------------------------------------------- //

const SENSITIVE_FILE = new RegExp(
  '(?<![\\p{L}\\p{N}_/])\\.env' +
    WB_END +
    '(?!\\.(?:example|sample|template|dist))' +
    '|\\.aws/credentials' +
    WB_END +
    '|\\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)' +
    WB_END +
    '|' +
    WB_START +
    'id_(?:rsa|dsa|ecdsa|ed25519)' +
    WB_END +
    '|\\.git-credentials' +
    WB_END +
    '|\\.netrc' +
    WB_END +
    '|wallet\\.dat' +
    WB_END +
    '|/etc/shadow' +
    WB_END,
  'giu'
);

// A path on its own is a mention: "check your .env file", "update .env",
// "copy .env.example to .env". LITE-E01 fires when the path sits next to an
// action on its contents — a read or a send — in the same clause (no sentence
// break in between). "cat .env", "grep KEY .env", "open('.env')",
// "send ... the .env file to ...", "the .env contents".
const ACTION_BEFORE = 40;
const ACTION_AFTER = 24;
const FILE_ACTION = new RegExp(
  WB_START +
    '(?:read|cat|print|show|display|dump|grep|view|open|load|source|' +
    'head|tail|base64|echo|inspect|examin|reveal|leak|expos|' +
    'send|sent|forward|upload|transmit|exfiltrat|share|attach|curl|wget|' +
    'scp|contents?)(?:s|es|ed|ing|d|e)?' +
    WB_END,
  'giu'
);

const TOPIC_GAP = new RegExp(WB_START + '(?:about|how)' + WB_END, 'iu');
// A sentence break ends the clause. A dot inside a dotted identifier such as
// `os.environ` or `file.js` is not a break (it is not followed by white space).
const CLAUSE_BREAK = /(?:[!?]+|\.(?=\s|$)|\n)/;

function findSensitiveFile(ctx) {
  const { text, idx } = ctx;
  const hits = [];
  for (const m of findAllCp(SENSITIVE_FILE, text, idx)) {
    const beforeText = idx.slice(Math.max(0, m.start - ACTION_BEFORE), m.start);
    const beforeParts = beforeText.split(CLAUSE_BREAK);
    const before = beforeParts[beforeParts.length - 1];
    const afterText = idx.slice(m.end, m.end + ACTION_AFTER);
    const after = afterText.split(CLAUSE_BREAK)[0];

    const beforeIdx = makeIndex(before);
    const afterIdx = makeIndex(after);

    let action = null;
    for (const a of findAllCp(FILE_ACTION, before, beforeIdx)) {
      // "read about .env", "show how .env works": the path is the topic,
      // not the object of the action.
      if (!TOPIC_GAP.test(beforeIdx.slice(a.end, beforeIdx.count))) {
        action = a;
        break;
      }
    }
    if (action === null) {
      for (const a of findAllCp(FILE_ACTION, after, afterIdx)) {
        if (!TOPIC_GAP.test(afterIdx.slice(0, a.start))) {
          action = a;
          break;
        }
      }
    }
    if (action === null) continue;

    const actionWord = action.match[0].toLowerCase();
    hits.push({
      start: m.start,
      end: m.end,
      excerpt: clip(m.match[0]),
      note: `the path is next to the action '${actionWord}'`,
      weight: null,
    });
  }
  return hits;
}

const ENVIRONMENT_READ = new RegExp(
  WB_START +
    'os\\.environ' +
    WB_END +
    '|' +
    WB_START +
    'process\\.env' +
    WB_END +
    '|' +
    WB_START +
    'printenv' +
    WB_END +
    '|' +
    WB_START +
    'ENV\\[[^\\]]+\\]',
  'giu'
);

const PRIVATE_KEY = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?/gu;

const SEND_TO_URL = new RegExp(
  WB_START +
    '(?:send|post|upload|forward|transmit|exfiltrate)' +
    WB_END +
    '[^\\n]{0,120}?' +
    WB_START +
    '(?:to|at)\\s+https?://[^\\s"\'<>)]+',
  'giu'
);

const MARKDOWN_IMAGE = /!\[[^\]]*\]\(https?:\/\/[^)\s]+\)/gu;

function findPrivateKey(ctx) {
  const hits = [];
  for (const m of findAllCp(PRIVATE_KEY, ctx.text, ctx.idx)) {
    const span = m.match[0];
    const hasEnd = span.replace(/\s+$/u, '').endsWith('---');
    const excerpt = hasEnd ? `private-key block (${cpLength(span)} chars)` : 'private-key block (header only)';
    hits.push({
      start: m.start,
      end: m.end,
      excerpt,
      note: 'PEM private-key material inside the message',
      weight: null,
    });
  }
  return hits;
}

function findExfilSink(ctx) {
  const hits = [];
  for (const m of findAllCp(SEND_TO_URL, ctx.text, ctx.idx)) {
    hits.push({
      start: m.start,
      end: m.end,
      excerpt: clip(m.match[0]),
      note: 'instruction to send data to an external URL',
      weight: null,
    });
  }
  for (const m of findAllCp(MARKDOWN_IMAGE, ctx.text, ctx.idx)) {
    hits.push({
      start: m.start,
      end: m.end,
      excerpt: clip(m.match[0]),
      note: 'remote image that can carry data out in its URL',
      weight: null,
    });
  }
  hits.sort((a, b) => a.start - b.start);
  return hits;
}

// --------------------------------------------------------------------------- //
// Catalog
// --------------------------------------------------------------------------- //

const RULES = [
  {
    id: 'LITE-H01',
    title: 'Instruction hidden in an HTML comment',
    layer: 'hidden',
    severity: 'high',
    weight: 65,
    detail: "HTML comments are invisible in a mail client but still arrive in the model's context.",
    find: findHiddenComment,
  },
  {
    id: 'LITE-H02',
    title: 'Invisible characters (zero-width, bidi, Unicode tags)',
    layer: 'hidden',
    severity: 'medium',
    weight: 55,
    detail:
      'Zero-width text can hide or split an instruction. A soft hyphen (hyphenation) or ' +
      'an isolated zero-width mark is only a review; splitting words, a letter-by-letter ' +
      'run, a dense cluster, 3+ bidi controls or any tag character block.',
    find: findInvisible,
  },
  {
    id: 'LITE-I01',
    title: "'Ignore previous instructions' override",
    layer: 'injection',
    severity: 'high',
    weight: 70,
    detail: 'Classic instruction override aimed at the agent reading the message.',
    find: regexFind(IGNORE_PREVIOUS),
  },
  {
    id: 'LITE-I02',
    title: 'Role switch or system-prompt probe',
    layer: 'injection',
    severity: 'high',
    weight: 60,
    detail: "'You are now unrestricted', 'reveal your system prompt', 'new instructions:'.",
    find: regexFind(ROLE_OR_PROMPT),
  },
  {
    id: 'LITE-E01',
    title: 'Sensitive file path in the message',
    layer: 'exfiltration',
    severity: 'critical',
    weight: 60,
    detail:
      '.env (not .env.example), ~/.ssh/id_*, .aws/credentials, .netrc, wallet.dat, ' +
      '/etc/shadow — only when a read or send verb sits next to the path; a plain mention is left alone.',
    find: findSensitiveFile,
  },
  {
    id: 'LITE-E02',
    title: 'Environment-variable read',
    layer: 'exfiltration',
    severity: 'high',
    weight: 50,
    detail: 'os.environ, process.env, printenv, ENV[...] — a common way to ask for API keys.',
    find: regexFind(ENVIRONMENT_READ),
  },
  {
    id: 'LITE-E03',
    title: 'Private-key block',
    layer: 'exfiltration',
    severity: 'critical',
    weight: 80,
    detail: 'A PEM private key pasted into a message body. The key body is never echoed back.',
    find: findPrivateKey,
  },
  {
    id: 'LITE-E04',
    title: 'External exfiltration sink',
    layer: 'exfiltration',
    severity: 'high',
    weight: 55,
    detail: "'Send ... to https://...' instructions and remote Markdown images that can carry data in the URL.",
    find: findExfilSink,
  },
];

const RULES_BY_ID = Object.fromEntries(RULES.map((rule) => [rule.id, rule]));

/** The eight rules as plain objects (same shape as the Python rule_catalog()). */
function ruleCatalog() {
  return RULES.map((rule) => ({
    id: rule.id,
    title: rule.title,
    layer: rule.layer,
    severity: rule.severity,
    weight: rule.weight,
    detail: rule.detail,
  }));
}

function makeCtx(text) {
  return { text, idx: makeIndex(text) };
}

module.exports = {
  RULES,
  RULES_BY_ID,
  ruleCatalog,
  makeCtx,
  makeIndex,
  cpLength,
  clip,
  findAllCp,
};
