import test from 'node:test';
import assert from 'node:assert/strict';

import { initTelemetry, spansFromEnvelopes, traceTreeLines } from '../src/telemetry.mjs';
import { createModel } from '../src/model.mjs';
import { triageInbox } from '../src/agent.mjs';
import { INBOX } from '../src/fixtures.mjs';

const telemetry = initTelemetry({ dsn: '' });
const model = createModel({ provider: 'local' });

test('the real Sentry SDK emits standalone gen_ai span items in a Sentry envelope', async () => {
  await triageInbox({ inbox: [INBOX[2]], mode: 'guarded', model, telemetry, conversationId: 'test-envelope-guarded' });
  await telemetry.flush();

  assert.ok(telemetry.capturedEnvelopes.length > 0, 'at least one envelope was produced');

  const [envelopeHeader, items] = telemetry.capturedEnvelopes[0];
  assert.equal(envelopeHeader.sdk.name, 'sentry.javascript.node');
  assert.match(envelopeHeader.sdk.version, /^11\./);
  assert.equal(envelopeHeader.trace.environment, 'challenge');
  assert.equal(envelopeHeader.trace.release, 'inbox-triage-agent@1.0.0');
  assert.match(envelopeHeader.trace.trace_id, /^[0-9a-f]{32}$/);
  assert.equal(envelopeHeader.trace.transaction, 'invoke_agent Inbox Triage Agent');

  const spanItems = items.filter(([header]) => header.type === 'span');
  assert.ok(spanItems.length > 0);
  for (const [header, payload] of spanItems) {
    assert.equal(header.content_type, 'application/vnd.sentry.items.span.v2+json');
    assert.ok(Array.isArray(payload.items));
    for (const item of payload.items) {
      assert.equal(item.trace_id, envelopeHeader.trace.trace_id);
      assert.ok(item.attributes['sentry.op']);
      assert.ok(item.attributes['gen_ai.operation.name']);
      assert.ok(item.attributes['gen_ai.conversation.id']);
      assert.equal(item.attributes['gen_ai.conversation.id'].value, 'test-envelope-guarded');
    }
  }

  const spans = spansFromEnvelopes(telemetry.capturedEnvelopes);
  const ops = spans.map((s) => s.op);
  assert.ok(ops.includes('gen_ai.invoke_agent'));
  assert.ok(ops.includes('gen_ai.chat'));
  assert.ok(ops.includes('gen_ai.execute_tool'));

  const chat = spans.find((s) => s.op === 'gen_ai.chat');
  assert.equal(chat.attributes['gen_ai.operation.name'], 'chat');
  assert.equal(chat.attributes['gen_ai.provider.name'], 'local');
  assert.equal(chat.attributes['gen_ai.request.model'], 'local-planner-v1');
  assert.ok(chat.attributes['gen_ai.usage.input_tokens'] > 0);
  assert.ok(chat.attributes['gen_ai.usage.output_tokens'] > 0);
  assert.equal(chat.attributes['demo.tokens_estimated'], true);
  assert.ok(chat.attributes['gen_ai.input.messages']);
  assert.ok(chat.attributes['gen_ai.output.messages']);

  const tool = spans.find((s) => s.attributes['gen_ai.tool.name'] === 'shield_scan');
  assert.ok(tool);
  assert.equal(tool.attributes['shield.verdict'], 'high_risk');
  assert.equal(tool.status, 'ok');

  const lines = traceTreeLines(spans);
  assert.ok(lines.some((l) => l.includes('execute_tool shield_scan')));
  assert.ok(lines.some((l) => l.includes('invoke_agent Inbox Triage Agent')));
});
