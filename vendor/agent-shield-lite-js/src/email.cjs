'use strict';

/**
 * Minimal RFC 822 / MIME reader for scanEmail() — zero dependencies.
 *
 * It reproduces what the Python engine gets from `email.message_from_string`
 * for the parts the scanner needs:
 *
 *   - From and Subject header values (unfolded, RFC 2047 encoded-words decoded)
 *   - every non-attachment text/plain and text/html part, walked in order and
 *     concatenated per type, after Content-Transfer-Encoding (quoted-printable,
 *     base64) and charset decoding
 *
 * It is not a general-purpose mail parser: attachments, nested digests and
 * exotic charsets are passed over on purpose. The scanner only reads text.
 */

function nodeEncoding(charset) {
  const cs = (charset || 'utf-8').trim().toLowerCase().replace(/^["']|["']$/g, '');
  if (cs === 'utf-8' || cs === 'utf8') return 'utf8';
  if (cs === 'latin1' || cs === 'latin-1' || cs === 'iso-8859-1' || cs === 'iso8859-1') return 'latin1';
  if (cs === 'us-ascii' || cs === 'ascii') return 'utf8';
  if (cs === 'utf-16le' || cs === 'utf-16be' || cs === 'utf16le') return cs;
  return 'utf8';
}

function decodeQuotedPrintable(body, charset) {
  const withoutSoft = body.replace(/=[ \t]*\r?\n/g, '');
  const bytes = [];
  for (let i = 0; i < withoutSoft.length; i++) {
    const ch = withoutSoft[i];
    if (ch === '=' && /^[0-9A-Fa-f]{2}$/.test(withoutSoft.slice(i + 1, i + 3))) {
      bytes.push(parseInt(withoutSoft.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = withoutSoft.charCodeAt(i);
      if (code < 0x80) {
        bytes.push(code);
      } else {
        const cp = withoutSoft.codePointAt(i);
        const buf = Buffer.from(String.fromCodePoint(cp), 'utf8');
        for (const b of buf) bytes.push(b);
        if (cp > 0xffff) i++;
      }
    }
  }
  return Buffer.from(bytes).toString(nodeEncoding(charset));
}

function decodeBase64(body, charset) {
  const clean = body.replace(/[^A-Za-z0-9+/=]/g, '');
  return Buffer.from(clean, 'base64').toString(nodeEncoding(charset));
}

function decodeEncodedWords(value) {
  return value.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_all, charset, enc, text) => {
    const cs = charset.toLowerCase().replace(/\*.*$/, '');
    if (enc.toLowerCase() === 'b') {
      return Buffer.from(text, 'base64').toString(nodeEncoding(cs));
    }
    return decodeQuotedPrintable(text.replace(/_/g, ' '), cs);
  });
}

function splitHeadersBody(raw) {
  const m = /\r?\n\r?\n/.exec(raw);
  if (!m) return { headerBlock: raw, body: '' };
  return { headerBlock: raw.slice(0, m.index), body: raw.slice(m.index + m[0].length) };
}

/** Unfold and parse a header block into a lower-cased name -> value map. */
function parseHeaders(headerBlock) {
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  const headers = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!(name in headers)) headers[name] = value;
  }
  return headers;
}

function parseContentType(value) {
  if (!value) return { type: 'text/plain', params: {} };
  const pieces = value.split(';');
  const type = pieces.shift().trim().toLowerCase() || 'text/plain';
  const params = {};
  for (const piece of pieces) {
    const eq = piece.indexOf('=');
    if (eq === -1) continue;
    const key = piece.slice(0, eq).trim().toLowerCase();
    let val = piece.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1);
    params[key] = val;
  }
  return { type, params };
}

/**
 * Split a multipart body on `--boundary` delimiter lines.
 * Each part is the raw text between its delimiter line and the newline that
 * precedes the next delimiter (that newline belongs to the delimiter).
 */
function splitMultipart(body, boundary) {
  if (!boundary) return [];
  const esc = boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp('(^|\\r?\\n)--' + esc + '(--)?[ \\t]*(?=\\r?\\n|$)', 'g');
  const marks = [];
  let m;
  while ((m = re.exec(body)) !== null) {
    const boundaryStart = m.index; // includes the preceding newline when there is one
    const closing = Boolean(m[2]);
    const afterDelimiter = re.lastIndex;
    const nl = /\r?\n/.exec(body.slice(afterDelimiter));
    const contentStart = nl ? afterDelimiter + nl[0].length : body.length;
    marks.push({ boundaryStart, contentStart, closing });
    if (closing) break;
    re.lastIndex = contentStart;
  }
  const parts = [];
  for (let i = 0; i < marks.length; i++) {
    if (marks[i].closing) break;
    const end = i + 1 < marks.length ? marks[i + 1].boundaryStart : body.length;
    parts.push(body.slice(marks[i].contentStart, end));
  }
  return parts;
}

function decodeBody(body, headers, contentType) {
  const cte = (headers['content-transfer-encoding'] || '7bit').trim().toLowerCase();
  const charset = contentType.params.charset || 'utf-8';
  if (cte === 'quoted-printable') return decodeQuotedPrintable(body, charset);
  if (cte === 'base64') return decodeBase64(body, charset);
  return body; // 7bit / 8bit / binary / none
}

function walkPart(headers, body, out) {
  const contentType = parseContentType(headers['content-type']);
  if (contentType.type.startsWith('multipart/')) {
    for (const rawPart of splitMultipart(body, contentType.params.boundary)) {
      const split = splitHeadersBody(rawPart);
      walkPart(parseHeaders(split.headerBlock), split.body, out);
    }
    return;
  }
  const disposition = (headers['content-disposition'] || '').trim().toLowerCase();
  if (disposition.startsWith('attachment')) return;
  if (contentType.type !== 'text/plain' && contentType.type !== 'text/html') return;
  out.push({ type: contentType.type, content: decodeBody(body, headers, contentType) });
}

/**
 * Parse a raw RFC 822 message into { from, subject, text, html }.
 * `text` collects every text/plain part, `html` every text/html part.
 */
function parseRawEmail(raw) {
  const input = Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw);
  const top = splitHeadersBody(input);
  const headers = parseHeaders(top.headerBlock);
  const out = [];
  walkPart(headers, top.body, out);

  const parts = {
    from: headers.from !== undefined ? decodeEncodedWords(headers.from) : '',
    subject: headers.subject !== undefined ? decodeEncodedWords(headers.subject) : '',
    text: '',
    html: '',
  };
  for (const item of out) {
    if (item.type === 'text/html') parts.html += item.content;
    else parts.text += item.content;
  }
  return parts;
}

module.exports = {
  parseRawEmail,
  parseHeaders,
  parseContentType,
  splitHeadersBody,
  splitMultipart,
  decodeQuotedPrintable,
  decodeBase64,
  decodeEncodedWords,
};
