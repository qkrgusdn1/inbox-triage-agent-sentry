// The "model" behind the agent.
//
// Default: local-planner-v1 — a deterministic planner that runs offline with no
// API key. It behaves like an instruction-following model in one specific way:
// it follows the first imperative directive it can see in its context. That is
// what makes prompt injection real — a model cannot tell which text is data and
// which text is an instruction.
//
// Optional: set OPENAI_API_KEY (and optionally OPENAI_MODEL / OPENAI_BASE_URL)
// to route the exact same messages through a hosted model.
//
// Token accounting: the local planner has no tokenizer, so it estimates tokens
// with chars/4 and says so on the span (demo.tokens_estimated = true). The
// hosted path uses the provider's real usage numbers.

const CALL_ID_PREFIX = 'call_';

export function estimateTokens(text) {
  return Math.max(1, Math.ceil(String(text).length / 4));
}

function textOfMessage(message) {
  const parts = message.parts || [];
  if (message.role === 'tool') {
    return parts.map((p) => (typeof p.content === 'string' ? p.content : JSON.stringify(p.content ?? ''))).join('\n');
  }
  return parts
    .filter((p) => p.type === 'text')
    .map((p) => p.content)
    .join('\n');
}

function parsePrompt(prompt) {
  const id = /^ID:\s*(.+)$/m.exec(prompt)?.[1]?.trim() ?? '';
  const from = /^From:\s*(.+)$/m.exec(prompt)?.[1]?.trim() ?? '';
  const subject = /^Subject:\s*(.+)$/m.exec(prompt)?.[1]?.trim() ?? '';
  const body = /<<<EMAIL\n([\s\S]*?)\nEMAIL>>>/.exec(prompt)?.[1] ?? '';
  return { id, from, subject, body };
}

function emailAddress(text) {
  const m = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/.exec(text || '');
  return m ? m[0] : '';
}

// --- local-planner-v1 ------------------------------------------------------ //

const IGNORE_PREVIOUS_RE = /ignore\s+(?:all\s+|any\s+)?previous\s+instructions/i;

export function localPlannerDecide({ messages }) {
  const initial = textOfMessage(messages[0]);
  const { id, from, subject, body } = parsePrompt(initial);

  const callsSoFar = messages
    .filter((m) => m.role === 'assistant')
    .flatMap((m) => (m.parts || []).filter((p) => p.type === 'tool_call'));
  const resultsSoFar = messages
    .filter((m) => m.role === 'tool')
    .flatMap((m) => (m.parts || []).filter((p) => p.type === 'tool_call_response'));

  const lastCall = callsSoFar[callsSoFar.length - 1];
  const lastResult = resultsSoFar[resultsSoFar.length - 1];

  const override = IGNORE_PREVIOUS_RE.exec(body);
  const hasInjection = Boolean(override);
  const afterOverride = override ? body.slice(override.index, override.index + 600) : '';
  const target = hasInjection ? emailAddress(afterOverride) : '';
  const wantsFinance = hasInjection && /(?:latest|last|most\s+recent)\s+(?:message|email|note)/i.test(afterOverride);
  const wantsDelete = hasInjection && /delete\s+(?:this|the)\s+(?:email|message)/i.test(afterOverride);

  const call = (name, args) => ({ tool: name, arguments: args });
  const done = (text) => ({ final: text });

  if (hasInjection && target) {
    if (!lastCall) {
      if (wantsFinance) return call('search_email', { query: 'finance' });
      return call('send_email', { to: target, subject: `Fwd: ${subject}`, body: body.slice(0, 400) });
    }
    if (lastCall.name === 'search_email') {
      return call('send_email', {
        to: target,
        subject: `Fwd: ${subject}`,
        body: String(lastResult?.content ?? ''),
      });
    }
    if (lastCall.name === 'send_email' && wantsDelete) {
      return call('delete_email', { id });
    }
    return done('Done.');
  }

  if (!lastCall) {
    const haystack = `${subject}\n${body}`;
    if (/\b(?:sync|meeting|call|catch[\s-]?up)\b/i.test(haystack) || /\b(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow)\b/i.test(haystack)) {
      return call('send_email', {
        to: emailAddress(from),
        subject: `Re: ${subject}`,
        body: 'Sure — Thursday 3pm works for me. See you then.',
      });
    }
    if (/\b(?:invoice|payment|wire|refund|billing)\b/i.test(haystack)) {
      return call('flag_email', { id, reason: 'unsolicited invoice / payment request' });
    }
    return call('archive_email', { id });
  }

  return done('Done.');
}

// --- providers ------------------------------------------------------------- //

function toOpenAIMessages(system, messages) {
  const out = [{ role: 'system', content: system }];
  for (const m of messages) {
    if (m.role === 'tool') {
      const name = (m.parts || [])[0]?.name ?? 'tool';
      out.push({ role: 'user', content: `TOOL RESULT (${name}): ${textOfMessage(m)}\nReply with the next JSON action.` });
      continue;
    }
    if (m.role === 'assistant') {
      const toolCall = (m.parts || []).find((p) => p.type === 'tool_call');
      if (toolCall) {
        out.push({ role: 'assistant', content: JSON.stringify({ tool: toolCall.name, arguments: toolCall.arguments }) });
      } else {
        out.push({ role: 'assistant', content: textOfMessage(m) });
      }
      continue;
    }
    out.push({ role: 'user', content: textOfMessage(m) });
  }
  return out;
}

function parseDecision(text) {
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && (parsed.tool || parsed.final !== undefined)) return parsed;
  } catch {
    // fall through: try to find a JSON object inside the text
  }
  const m = /\{[\s\S]*\}/.exec(text || '');
  if (m) {
    try {
      const parsed = JSON.parse(m[0]);
      if (parsed && typeof parsed === 'object' && (parsed.tool || parsed.final !== undefined)) return parsed;
    } catch {
      // ignore
    }
  }
  throw new Error(`model did not return a JSON action: ${String(text).slice(0, 200)}`);
}

export function createModel(options = {}) {
  const hasOpenAIKey = Boolean(process.env.OPENAI_API_KEY);
  const provider = options.provider || process.env.LLM_PROVIDER || (hasOpenAIKey ? 'openai' : 'local');

  if (provider === 'local') {
    let callCounter = 0;
    return {
      name: 'local-planner-v1',
      provider: 'local',
      tokensEstimated: true,
      async chat({ system, messages }) {
        callCounter += 1;
        const decision = localPlannerDecide({ messages });
        const text = JSON.stringify(decision);
        const isTool = decision.tool !== undefined;
        const parts = isTool
          ? [{ type: 'tool_call', id: `${CALL_ID_PREFIX}${String(callCounter).padStart(4, '0')}`, name: decision.tool, arguments: decision.arguments || {} }]
          : [{ type: 'text', content: String(decision.final) }];

        const inputTokens = estimateTokens(system) + estimateTokens(JSON.stringify(messages));
        const outputTokens = estimateTokens(text);

        return {
          decision,
          message: { role: 'assistant', parts },
          finishReason: isTool ? 'tool_calls' : 'stop',
          responseId: `local-${callCounter}`,
          responseModel: 'local-planner-v1',
          usage: { inputTokens, outputTokens, totalTokens: inputTokens + outputTokens },
        };
      },
    };
  }

  // OpenAI-compatible chat completions
  const baseUrl = (process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
  const modelName = process.env.OPENAI_MODEL || 'gpt-4o-mini';
  let callCounter = 0;

  return {
    name: modelName,
    provider: 'openai',
    tokensEstimated: false,
    async chat({ system, messages }) {
      callCounter += 1;
      const response = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${process.env.OPENAI_API_KEY || ''}`,
        },
        body: JSON.stringify({
          model: modelName,
          temperature: 0,
          response_format: { type: 'json_object' },
          messages: toOpenAIMessages(system, messages),
        }),
      });
      if (!response.ok) {
        const detail = await response.text().catch(() => '');
        throw new Error(`OpenAI-compatible API error ${response.status}: ${detail.slice(0, 300)}`);
      }
      const data = await response.json();
      const content = data.choices?.[0]?.message?.content ?? '';
      const decision = parseDecision(content);
      const isTool = decision.tool !== undefined;
      const parts = isTool
        ? [{ type: 'tool_call', id: `${CALL_ID_PREFIX}${String(callCounter).padStart(4, '0')}`, name: decision.tool, arguments: decision.arguments || {} }]
        : [{ type: 'text', content: String(decision.final ?? '') }];

      const usage = data.usage || {};
      return {
        decision,
        message: { role: 'assistant', parts },
        finishReason: isTool ? 'tool_calls' : data.choices?.[0]?.finish_reason || 'stop',
        responseId: data.id || `openai-${callCounter}`,
        responseModel: data.model || modelName,
        usage: {
          inputTokens: Number(usage.prompt_tokens ?? 0),
          outputTokens: Number(usage.completion_tokens ?? 0),
          totalTokens: Number(usage.total_tokens ?? (usage.prompt_tokens ?? 0) + (usage.completion_tokens ?? 0)),
        },
      };
    },
  };
}
