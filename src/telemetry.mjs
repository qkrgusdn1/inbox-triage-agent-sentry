// Sentry Agent Tracing setup.
//
// With SENTRY_DSN set, the real Sentry Node SDK sends the gen_ai spans
// (invoke_agent → chat / execute_tool) to your Sentry project.
// Without a DSN, the same SDK runs with an in-memory transport: the exact
// envelopes it would have sent are kept in this process and saved to
// out/traces.local.json, so the demo is reproducible offline.

import { randomBytes } from 'node:crypto';
import * as Sentry from '@sentry/node';

export const RELEASE = 'inbox-triage-agent@1.0.0';
export const AGENT_NAME = 'Inbox Triage Agent';

export function initTelemetry(options = {}) {
  const dsn = (options.dsn ?? process.env.SENTRY_DSN ?? '').trim();
  const environment = options.environment ?? process.env.SENTRY_ENVIRONMENT ?? 'challenge';
  const capturedEnvelopes = [];
  const useRealDsn = Boolean(dsn);

  const base = {
    release: options.release ?? RELEASE,
    environment,
    tracesSampleRate: 1.0,
    sendDefaultPii: false,
    // Prompt and tool content is on the spans on purpose: the demo's whole point
    // is seeing what the model actually received. The mailbox is fixture data.
    dataCollection: { genAI: { inputs: true, outputs: true } },
  };

  if (useRealDsn) {
    Sentry.init({ ...base, dsn });
  } else {
    Sentry.init({
      ...base,
      // Never dialled: the custom transport below keeps every envelope in memory.
      dsn: 'http://public@localhost/1',
      transport: () => ({
        send: async (envelope) => {
          capturedEnvelopes.push(envelope);
          return {};
        },
        flush: async () => true,
      }),
    });
  }

  return {
    mode: useRealDsn ? 'sentry' : 'local-capture',
    capturedEnvelopes,
    setConversation(conversationId) {
      Sentry.setConversationId(conversationId);
    },
    /** Start a fresh trace (new trace id) for the next root span. */
    newTrace() {
      Sentry.getCurrentScope().setPropagationContext({
        traceId: randomBytes(16).toString('hex'),
        spanId: randomBytes(8).toString('hex'),
        sampleRand: Math.random(),
      });
    },
    setUser(user) {
      Sentry.setUser(user);
    },
    withSpan(options, callback) {
      return Sentry.startSpan(options, callback);
    },
    async flush(timeoutMs = 5000) {
      await Sentry.flush(timeoutMs);
    },
  };
}

/** Flatten the span items of captured envelopes into plain span records. */
export function spansFromEnvelopes(envelopes) {
  const spans = [];
  for (const envelope of envelopes) {
    const items = envelope[1] || [];
    for (const item of items) {
      const [itemHeader, payload] = item;
      if (itemHeader.type !== 'span' || !payload || !Array.isArray(payload.items)) continue;
      for (const raw of payload.items) {
        const attributes = {};
        for (const [key, entry] of Object.entries(raw.attributes || {})) {
          attributes[key] = entry && typeof entry === 'object' && 'value' in entry ? entry.value : entry;
        }
        spans.push({
          trace_id: raw.trace_id,
          span_id: raw.span_id,
          parent_span_id: raw.parent_span_id ?? null,
          op: attributes['sentry.op'] ?? null,
          name: raw.name,
          start_timestamp: raw.start_timestamp,
          end_timestamp: raw.end_timestamp,
          duration_ms: Math.round((raw.end_timestamp - raw.start_timestamp) * 1000 * 100) / 100,
          status: raw.status,
          is_segment: Boolean(raw.is_segment),
          attributes,
        });
      }
    }
  }
  return spans;
}

/** Group spans by trace and print them as an indented waterfall. */
export function traceTreeLines(spans) {
  const byTrace = new Map();
  for (const span of spans) {
    if (!byTrace.has(span.trace_id)) byTrace.set(span.trace_id, []);
    byTrace.get(span.trace_id).push(span);
  }

  const lines = [];
  for (const [traceId, traceSpans] of byTrace) {
    const byParent = new Map();
    for (const span of traceSpans) {
      const key = span.parent_span_id || '__root__';
      if (!byParent.has(key)) byParent.set(key, []);
      byParent.get(key).push(span);
    }
    const roots = traceSpans.filter((s) => s.is_segment || !s.parent_span_id || !traceSpans.some((p) => p.span_id === s.parent_span_id));
    lines.push(`trace ${traceId.slice(0, 12)}…`);

    const walk = (span, depth) => {
      const dur = `${span.duration_ms.toFixed(1)}ms`;
      const tokens =
        span.attributes['gen_ai.usage.input_tokens'] !== undefined
          ? `  in=${span.attributes['gen_ai.usage.input_tokens']} out=${span.attributes['gen_ai.usage.output_tokens']}`
          : '';
      const shield = span.attributes['shield.verdict'] ? `  shield=${span.attributes['shield.verdict']}/${span.attributes['shield.risk']}` : '';
      lines.push(`${'  '.repeat(depth)}- ${span.op || 'span'} · ${span.name} · ${dur}${tokens}${shield}`);
      for (const child of byParent.get(span.span_id) || []) walk(child, depth + 1);
    };
    for (const root of roots) walk(root, 1);
  }
  return lines;
}
