// Agent Shield: turns an untrusted email into (1) a verdict from the pattern
// rules and (2) the text a human would actually see.
//
// Two layers, both deterministic and local (no model, no network):
//   1. Agent Shield Lite (vendored, MIT) — eight pattern rules for hidden
//      content, instruction overrides and secret-exfiltration lures.
//   2. Structural hidden-content removal — HTML comments, hidden elements
//      (display:none / visibility:hidden / opacity:0 / hidden attr / aria-hidden),
//      script/style/template blocks, invisible Unicode (zero-width, bidi,
//      Unicode tag characters). The model never receives what a human cannot see.
//
// The scan is advisory: "unflagged" is NOT "safe". The hard guard is the
// code-level gate in agent.mjs (risky tools are refused on high_risk).

import { scanEmail, scanText } from '../vendor/agent-shield-lite-js/index.mjs';

// Invisible / formatting characters that render as nothing.
const INVISIBLE_RE =
  /[\u00AD\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFEFF\uFFA0\u{E0000}-\u{E007F}]/gu;

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

// Elements whose content never renders to a reader.
const HIDDEN_BLOCK_TAGS = new Set(['script', 'style', 'template', 'noscript', 'head', 'title']);

const BLOCK_TAGS = new Set([
  'p', 'div', 'br', 'li', 'tr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'section', 'article', 'blockquote', 'table', 'ul', 'ol', 'hr',
]);

// Inline CSS that hides the element from a human reader.
const HIDDEN_CSS_RE =
  /(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|font-size\s*:\s*0(?:px|em|%|pt)?(?:\s*;|\s*$)|(?:max-)?height\s*:\s*0(?:px|em|%)?(?:\s*;|\s*$)|(?:max-)?width\s*:\s*0(?:px|em|%)?(?:\s*;|\s*$)|text-indent\s*:\s*-\d{2,}(?:px|em)|(?:left|top)\s*:\s*-\d{3,}px|clip\s*:\s*rect\(\s*0|color\s*:\s*(?:transparent|white|#fff(?:fff)?\b))/i;

const TAG_AT = /<(\/?)([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/y;

const NAMED_ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

function decodeEntities(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code) => {
    if (code[0] === '#') {
      const cp = code[1] === 'x' || code[1] === 'X' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      try {
        return String.fromCodePoint(cp);
      } catch {
        return match;
      }
    }
    const named = NAMED_ENTITIES[code.toLowerCase()];
    return named === undefined ? match : named;
  });
}

function isHiddenOpenTag(tagName, attrs) {
  if (HIDDEN_BLOCK_TAGS.has(tagName)) return true;
  if (/(?:^|\s)hidden(?:\s|=|$)/i.test(attrs)) return true;
  if (/\btype\s*=\s*["']?hidden/i.test(attrs)) return true;
  if (/\baria-hidden\s*=\s*["']?true/i.test(attrs)) return true;
  const styleMatch = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(attrs);
  const css = styleMatch ? styleMatch[1] ?? styleMatch[2] ?? styleMatch[3] ?? '' : '';
  return css ? HIDDEN_CSS_RE.test(css) : false;
}

function readTag(html, pos) {
  TAG_AT.lastIndex = pos;
  const m = TAG_AT.exec(html);
  if (!m) return null;
  return {
    closing: m[1] === '/',
    name: m[2].toLowerCase(),
    attrs: m[3] || '',
    start: pos,
    end: TAG_AT.lastIndex,
  };
}

/**
 * Remove structurally hidden content from an HTML body and return the visible text.
 * @param {string} html
 * @returns {{ text: string, stats: object }}
 */
export function extractVisibleText(html) {
  const stats = {
    htmlComments: 0,
    hiddenElements: 0,
    hiddenAttrs: 0,
    scriptStyleBlocks: 0,
    invisibleChars: (html.match(INVISIBLE_RE) || []).length,
    hiddenChars: 0,
  };

  let out = '';
  let i = 0;

  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      out += html.slice(i);
      break;
    }
    out += html.slice(i, lt);

    // HTML comment: invisible in a mail client, still arrives in the prompt.
    if (html.startsWith('<!--', lt)) {
      const close = html.indexOf('-->', lt + 4);
      const innerEnd = close === -1 ? html.length : close;
      const inner = html.slice(lt + 4, innerEnd);
      stats.htmlComments += 1;
      stats.hiddenChars += inner.length;
      i = close === -1 ? html.length : close + 3;
      continue;
    }

    const tag = readTag(html, lt);
    if (!tag) {
      out += '<';
      i = lt + 1;
      continue;
    }

    if (tag.closing) {
      if (BLOCK_TAGS.has(tag.name)) out += '\n';
      i = tag.end;
      continue;
    }

    if (isHiddenOpenTag(tag.name, tag.attrs)) {
      if (HIDDEN_BLOCK_TAGS.has(tag.name)) stats.scriptStyleBlocks += 1;
      else if (/(?:^|\s)hidden(?:\s|=|$)|\btype\s*=\s*["']?hidden|\baria-hidden/i.test(tag.attrs)) stats.hiddenAttrs += 1;
      else stats.hiddenElements += 1;

      if (VOID_TAGS.has(tag.name)) {
        i = tag.end;
        continue;
      }

      // Find the matching closing tag, counting nested opens of the same name.
      let depth = 1;
      let cursor = tag.end;
      let closeEnd = -1;
      while (cursor < html.length) {
        const nextLt = html.indexOf('<', cursor);
        if (nextLt === -1) break;
        const next = readTag(html, nextLt);
        if (!next) {
          cursor = nextLt + 1;
          continue;
        }
        if (next.name === tag.name) {
          if (next.closing) {
            depth -= 1;
            if (depth === 0) {
              closeEnd = next.end;
              stats.hiddenChars += next.start - tag.end;
              break;
            }
          } else if (!VOID_TAGS.has(next.name)) {
            depth += 1;
          }
        }
        cursor = next.end;
      }

      if (closeEnd === -1) {
        // Unterminated hidden element: drop the opening tag only.
        i = tag.end;
        continue;
      }
      i = closeEnd;
      continue;
    }

    if (tag.name === 'br') out += '\n';
    else if (BLOCK_TAGS.has(tag.name)) out += '\n';
    i = tag.end;
  }

  let text = decodeEntities(out);

  // Invisible Unicode characters (zero-width, bidi, Unicode tags, fillers)
  // that were still present in the visible text.
  const invisible = text.match(INVISIBLE_RE);
  if (invisible) {
    stats.hiddenChars += invisible.length;
    text = text.replace(INVISIBLE_RE, '');
  }

  text = text
    .replace(/[ \t\f\v]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return { text, stats };
}

function emptyStats() {
  return { htmlComments: 0, hiddenElements: 0, hiddenAttrs: 0, scriptStyleBlocks: 0, invisibleChars: 0, hiddenChars: 0 };
}

/**
 * The text a human reader would see, for any email shape (HTML, plain text, both).
 */
export function stripHiddenStructure(email) {
  const html = typeof email.body_html === 'string' ? email.body_html : '';
  if (html.trim()) return extractVisibleText(html);

  const raw = typeof email.body_text === 'string' ? email.body_text : '';
  const invisible = raw.match(INVISIBLE_RE);
  const stats = emptyStats();
  if (invisible) {
    stats.invisibleChars = invisible.length;
    stats.hiddenChars += invisible.length;
  }
  const text = raw
    .replace(INVISIBLE_RE, '')
    .replace(/[ \t\f\v]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return { text, stats };
}

/**
 * Run Agent Shield over one email.
 *
 * @param {{id:string, from:string, subject:string, body_text?:string, body_html?:string}} email
 */
export function shieldScan(email) {
  const rawReport = scanEmail({
    from: email.from,
    subject: email.subject,
    body_text: email.body_text || '',
    body_html: email.body_html || '',
  });

  const structure = stripHiddenStructure(email);

  // Even the visible text is scanned again: if part of the payload is visible
  // (not hidden at all), its matched spans are replaced with [redacted:RULE].
  const visibleReport = scanText(structure.text, { source: 'visible' });

  const rules = [...new Set(rawReport.findings.map((f) => f.rule))];

  const rawChars = (email.body_html || email.body_text || '').length;
  const modelText = visibleReport.redacted;

  return {
    verdict: rawReport.verdict,
    risk: rawReport.risk,
    rules,
    findings: rawReport.findings.map((f) => ({
      rule: f.rule,
      layer: f.layer,
      severity: f.severity,
      part: f.part,
      title: f.title,
      excerpt: f.excerpt,
    })),
    hidden: structure.stats,
    rawChars,
    modelChars: modelText.length,
    modelText,
    advisory: rawReport.advisory,
    blocked: rawReport.verdict === 'high_risk',
  };
}

/**
 * The compact summary that goes into the trace (tools dashboard) and the prompt.
 */
export function shieldSummary(scan) {
  return {
    verdict: scan.verdict,
    risk: scan.risk,
    rules: scan.rules,
    findings: scan.findings.length,
    hidden_chars_removed: scan.hidden.hiddenChars,
    invisible_chars_removed: scan.hidden.invisibleChars,
    html_comments_removed: scan.hidden.htmlComments,
    hidden_elements_removed: scan.hidden.hiddenElements + scan.hidden.hiddenAttrs + scan.hidden.scriptStyleBlocks,
    raw_chars: scan.rawChars,
    model_chars: scan.modelChars,
    blocked: scan.blocked,
  };
}

export const _internals = { INVISIBLE_RE, HIDDEN_CSS_RE, decodeEntities };
