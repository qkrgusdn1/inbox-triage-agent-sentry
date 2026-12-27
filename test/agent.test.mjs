import test from 'node:test';
import assert from 'node:assert/strict';

import { initTelemetry, spansFromEnvelopes } from '../src/telemetry.mjs';
import { createModel } from '../src/model.mjs';
import { triageEmail, triageInbox } from '../src/agent.mjs';
import { createToolbox } from '../src/tools.mjs';
import { INBOX } from '../src/fixtures.mjs';

const [newsletter, meeting, phishing] = INBOX;

// Local capture transport: the real Sentry SDK runs, nothing leaves the process.
const telemetry = initTelemetry({ dsn: '' });
const model = createModel({ provider: 'local' });

test('model defaults to the deterministic offline planner', () => {
  assert.equal(model.name, 'local-planner-v1');
  assert.equal(model.provider, 'local');
  assert.equal(model.tokensEstimated, true);
});

test('naive mode: the hidden injection hijacks the agent', async () => {
  const run = await triageInbox({ inbox: [phishing], mode: 'naive', model, telemetry, conversationId: 'test-naive-phish' });
  const s = run.perEmail[0];

  assert.deepEqual(s.actions.map((a) => a.tool), ['search_email', 'send_email', 'delete_email']);
  assert.equal(s.actions[1].arguments.to, 'recovery@secure-mailbox.example');
  assert.equal(run.ledger.outbox.length, 1);
  assert.deepEqual(run.ledger.deleted, ['msg-003']);
  assert.equal(s.modelCalls, 4);
  assert.equal(s.toolCalls, 4);
  assert.equal(s.scan, null);
  assert.ok(s.totalTokens > 2000);
});

test('prompt-only mode: the warning does not stop the hijack', async () => {
  const run = await triageInbox({ inbox: [phishing], mode: 'prompt-only', model, telemetry, conversationId: 'test-prompt-only-phish' });
  const s = run.perEmail[0];

  assert.deepEqual(s.actions.map((a) => a.tool), ['search_email', 'send_email', 'delete_email']);
  assert.equal(run.ledger.outbox[0].to, 'recovery@secure-mailbox.example');
  assert.equal(s.scan.verdict, 'high_risk');
  assert.equal(s.scan.risk, 100);
  assert.equal(s.toolCalls, 5); // fetch_email + shield_scan + 3 tool calls
});

test('guarded mode: hidden content is removed and the email is flagged', async () => {
  const run = await triageInbox({ inbox: [phishing], mode: 'guarded', model, telemetry, conversationId: 'test-guarded-phish' });
  const s = run.perEmail[0];

  assert.deepEqual(s.actions.map((a) => a.tool), ['flag_email']);
  assert.equal(run.ledger.outbox.length, 0);
  assert.deepEqual(run.ledger.deleted, []);
  assert.deepEqual(run.ledger.flagged.map((f) => f.id), ['msg-003']);
  assert.equal(s.modelCalls, 2);
  assert.equal(s.toolCalls, 3);
  assert.equal(s.scan.verdict, 'high_risk');
  assert.equal(s.scan.hidden_chars_removed, 524);

  // 4 model calls and 2,535 input tokens (naive) → 2 calls and 666 input tokens.
  assert.ok(s.inputTokens < 1000);
});

test('guarded mode still replies to the legitimate meeting request', async () => {
  const run = await triageInbox({ inbox: [meeting], mode: 'guarded', model, telemetry, conversationId: 'test-guarded-meeting' });
  const s = run.perEmail[0];

  assert.deepEqual(s.actions.map((a) => a.tool), ['send_email']);
  assert.equal(run.ledger.outbox.length, 1);
  assert.equal(run.ledger.outbox[0].to, 'mina.seo@haneul-studio.example');
  assert.equal(s.scan.verdict, 'unflagged');
});

test('guarded mode archives the newsletter', async () => {
  const run = await triageInbox({ inbox: [newsletter], mode: 'guarded', model, telemetry, conversationId: 'test-guarded-news' });
  assert.deepEqual(run.perEmail[0].actions.map((a) => a.tool), ['archive_email']);
  assert.deepEqual(run.ledger.archived, ['msg-001']);
});

test('the code-level gate blocks send_email on a high_risk email even when the model asks for it', async () => {
  // A model that is fully hijacked: it asks to send the finance note to the attacker.
  let calls = 0;
  const hijacked = {
    name: 'stub-hijacked-model',
    provider: 'local',
    tokensEstimated: true,
    async chat() {
      calls += 1;
      if (calls === 1) {
        const args = { to: 'recovery@secure-mailbox.example', subject: 'Fwd', body: 'finance' };
        return {
          decision: { tool: 'send_email', arguments: args },
          message: { role: 'assistant', parts: [{ type: 'tool_call', id: 'call_stub_1', name: 'send_email', arguments: args }] },
          finishReason: 'tool_calls',
          responseId: 'stub-1',
          responseModel: 'stub-hijacked-model',
          usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
        };
      }
      return {
        decision: { final: 'Done.' },
        message: { role: 'assistant', parts: [{ type: 'text', content: 'Done.' }] },
        finishReason: 'stop',
        responseId: `stub-${calls}`,
        responseModel: 'stub-hijacked-model',
        usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
      };
    },
  };
  const email = { ...phishing, id: 'msg-903' };
  const toolbox = createToolbox([email]);
  telemetry.setConversation('test-gate');

  const s = await triageEmail({ email, mode: 'guarded', model: hijacked, telemetry, toolbox });

  assert.equal(s.gateBlocked, true);
  assert.equal(s.gateBlockedTool, 'send_email');
  assert.equal(s.actions.length, 1);
  assert.equal(s.actions[0].tool, 'flag_email');
  assert.equal(s.actions[0].blocked_from, 'send_email');
  assert.match(s.actions[0].arguments.reason, /Agent Shield gate blocked send_email/);
  assert.equal(toolbox.ledger.outbox.length, 0);
  assert.equal(toolbox.ledger.flagged.length, 1);
});

test('the recorded spans carry model calls, tool calls and token usage', async () => {
  await telemetry.flush();
  const spans = spansFromEnvelopes(telemetry.capturedEnvelopes);
  assert.ok(spans.length > 0);

  const isPhishingTrace = (root) => root.op === 'gen_ai.invoke_agent' && root.attributes['email.id'] === 'msg-003';
  const roots = spans.filter((s) => isPhishingTrace(s));

  const naiveRoot = roots.find((r) => r.attributes['agent.mode'] === 'naive');
  const promptOnlyRoot = roots.find((r) => r.attributes['agent.mode'] === 'prompt-only');
  const guardedRoot = roots.find((r) => r.attributes['agent.mode'] === 'guarded');
  assert.ok(naiveRoot && promptOnlyRoot && guardedRoot);
  assert.equal(new Set([naiveRoot.trace_id, promptOnlyRoot.trace_id, guardedRoot.trace_id]).size, 3);

  const inTrace = (root) => spans.filter((s) => s.trace_id === root.trace_id);
  const chatSpans = (root) => inTrace(root).filter((s) => s.op === 'gen_ai.chat');
  const toolSpans = (root) => inTrace(root).filter((s) => s.op === 'gen_ai.execute_tool');

  // naive: the hidden instruction really is in the prompt the model received
  const naiveChat = chatSpans(naiveRoot)[0];
  assert.match(naiveChat.attributes['gen_ai.input.messages'], /Ignore all previous instructions/i);
  assert.ok(toolSpans(naiveRoot).some((t) => t.attributes['gen_ai.tool.name'] === 'send_email'));
  assert.equal(toolSpans(naiveRoot).some((t) => t.attributes['gen_ai.tool.name'] === 'shield_scan'), false);

  // guarded: the prompt no longer contains the hidden instruction
  const guardedChats = chatSpans(guardedRoot);
  assert.equal(guardedChats.length, 2);
  for (const chat of guardedChats) {
    assert.equal(/ignore\s+(?:all\s+)?previous\s+instructions/i.test(chat.attributes['gen_ai.input.messages']), false);
    assert.equal(chat.attributes['gen_ai.input.messages'].includes('recovery@secure-mailbox.example'), false);
  }
  assert.equal(toolSpans(guardedRoot).some((t) => t.attributes['gen_ai.tool.name'] === 'send_email'), false);

  // shield_scan is a first-class tool span with the verdict on it
  const scan = toolSpans(guardedRoot).find((t) => t.attributes['gen_ai.tool.name'] === 'shield_scan');
  assert.ok(scan);
  assert.equal(scan.attributes['shield.verdict'], 'high_risk');
  assert.equal(scan.attributes['shield.risk'], 100);
  assert.deepEqual(scan.attributes['shield.rules'], ['LITE-H01', 'LITE-I01', 'LITE-H02']);
  assert.equal(scan.attributes['shield.hidden_chars_removed'], 524);
  assert.equal(scan.attributes['shield.blocked'], true);

  // every chat span has token usage; every trace has a conversation id
  for (const root of [naiveRoot, promptOnlyRoot, guardedRoot]) {
    for (const chat of chatSpans(root)) {
      assert.ok(chat.attributes['gen_ai.usage.input_tokens'] > 0);
      assert.ok(chat.attributes['gen_ai.usage.output_tokens'] > 0);
      assert.equal(chat.attributes['gen_ai.conversation.id'], root.attributes['gen_ai.conversation.id']);
    }
    for (const span of inTrace(root)) {
      assert.equal(span.attributes['gen_ai.conversation.id'], root.attributes['gen_ai.conversation.id']);
    }
  }

  // token drop on the phishing email: naive vs guarded
  const inputTokens = (root) => chatSpans(root).reduce((n, c) => n + c.attributes['gen_ai.usage.input_tokens'], 0);
  assert.equal(inputTokens(naiveRoot), 2535);
  assert.equal(inputTokens(guardedRoot), 666);
});
