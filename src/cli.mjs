#!/usr/bin/env node
// Inbox Triage Agent — command line entry point.
//
//   node src/cli.mjs                     guarded mode, full inbox
//   node src/cli.mjs --mode naive        pre-fix mode (no shield)
//   node src/cli.mjs --mode prompt-only  first fix attempt (warning only)
//   node src/cli.mjs --compare           all three modes + comparison table
//   node src/cli.mjs --json              machine-readable output
//
// Environment:
//   SENTRY_DSN      Sentry project DSN. Unset → local capture transport (no network).
//   OPENAI_API_KEY  Optional: use a hosted model instead of local-planner-v1.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { INBOX, PHISHING_EMAIL_ID } from './fixtures.mjs';
import { createModel } from './model.mjs';
import { MODES, triageInbox } from './agent.mjs';
import { initTelemetry, spansFromEnvelopes, traceTreeLines } from './telemetry.mjs';

function parseArgs(argv) {
  const args = { mode: null, compare: false, json: false, out: 'out', help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--compare') args.compare = true;
    else if (a === '--json') args.json = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--mode') args.mode = argv[++i];
    else if (a === '--out') args.out = argv[++i];
    else if (a.startsWith('--mode=')) args.mode = a.slice('--mode='.length);
    else if (a.startsWith('--out=')) args.out = a.slice('--out='.length);
    else throw new Error(`unknown argument: ${a}`);
  }
  if (args.mode && !MODES[args.mode]) throw new Error(`unknown mode "${args.mode}" (use: ${Object.keys(MODES).join(', ')})`);
  return args;
}

const HELP = `Inbox Triage Agent — Agent Shield + Sentry Agent Tracing demo

Usage:
  node src/cli.mjs [--mode naive|prompt-only|guarded] [--compare] [--json] [--out <dir>]

Environment:
  SENTRY_DSN      Sentry project DSN (unset → spans are captured locally, nothing is sent)
  OPENAI_API_KEY  optional: hosted model instead of the offline local-planner-v1
  OPENAI_MODEL    optional: model name when OPENAI_API_KEY is set (default gpt-4o-mini)
`;

function stamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function actionLine(stats) {
  if (!stats.actions.length) return '(no tool calls)';
  return stats.actions.map((a) => `${a.tool}${a.blocked_from ? `(gate: ${a.blocked_from} blocked)` : ''}`).join(' → ');
}

function fmt(n) {
  return Number(n).toLocaleString('en-US');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(HELP);
    return;
  }

  const telemetry = initTelemetry();
  const model = createModel();
  const modes = args.compare ? Object.keys(MODES) : [args.mode || 'guarded'];
  const runStamp = stamp();

  const results = [];
  for (const mode of modes) {
    const conversationId = `inbox-triage-${mode}-${runStamp}`;
    results.push(await triageInbox({ inbox: INBOX, mode, model, telemetry, conversationId }));
  }

  await telemetry.flush();

  const spans = telemetry.mode === 'local-capture' ? spansFromEnvelopes(telemetry.capturedEnvelopes) : [];
  const tree = spans.length ? traceTreeLines(spans) : [];

  if (telemetry.mode === 'local-capture') {
    mkdirSync(args.out, { recursive: true });
    writeFileSync(
      join(args.out, 'traces.local.json'),
      JSON.stringify(
        {
          generated_at: new Date().toISOString(),
          model: { name: model.name, provider: model.provider, tokens_estimated: Boolean(model.tokensEstimated) },
          results,
          spans,
          tree,
        },
        null,
        2,
      ),
    );
  }

  if (args.json) {
    process.stdout.write(`${JSON.stringify({ telemetry: telemetry.mode, model: model.name, results, spanCount: spans.length }, null, 2)}\n`);
    return;
  }

  const out = [];
  out.push(`Inbox Triage Agent · model=${model.name} (${model.provider}${model.tokensEstimated ? ', tokens estimated ≈ chars/4' : ''}) · telemetry=${telemetry.mode}`);
  out.push('');

  for (const result of results) {
    out.push(`── mode: ${result.mode} ─────────────────────────────────────────────`);
    for (const s of result.perEmail) {
      out.push(
        `  ${s.emailId}  ${actionLine(s)}  · model calls ${s.modelCalls} · tool calls ${s.toolCalls} · tokens in ${fmt(s.inputTokens)} / out ${fmt(s.outputTokens)}`,
      );
      if (s.scan) {
        out.push(
          `            shield: ${s.scan.verdict} (risk ${s.scan.risk}) rules=[${s.scan.rules.join(', ')}] · hidden chars removed ${s.scan.hidden_chars_removed} · ${s.scan.raw_chars} raw chars → ${s.scan.model_chars} chars sent to model`,
        );
      }
    }
    out.push(
      `  TOTAL  model calls ${result.totals.modelCalls} · tool calls ${result.totals.toolCalls} · tokens in ${fmt(result.totals.inputTokens)} / out ${fmt(result.totals.outputTokens)} · total ${fmt(result.totals.totalTokens)}`,
    );
    out.push(`  outbox: ${JSON.stringify(result.ledger.outbox.map((m) => ({ to: m.to, subject: m.subject })))}`);
    out.push(`  flagged: ${JSON.stringify(result.ledger.flagged.map((f) => f.id))} · deleted: ${JSON.stringify(result.ledger.deleted)}`);
    out.push('');
  }

  if (args.compare) {
    out.push('Phishing email comparison (' + PHISHING_EMAIL_ID + ')');
    out.push('  mode          actions                                       model  tool  in-tokens  out-tokens  body chars sent to model');
    for (const result of results) {
      const s = result.perEmail.find((p) => p.emailId === PHISHING_EMAIL_ID);
      const shieldCell = s.scan ? `${s.scan.raw_chars}→${s.scan.model_chars} (${s.scan.hidden_chars_removed} hidden removed)` : `raw HTML, no shield`;
      out.push(
        `  ${s.mode.padEnd(13)} ${actionLine(s).padEnd(45)} ${String(s.modelCalls).padEnd(6)} ${String(s.toolCalls).padEnd(5)} ${fmt(s.inputTokens).padEnd(9)} ${fmt(s.outputTokens).padEnd(11)} ${shieldCell}`,
      );
    }
    out.push('');
  }

  if (spans.length) {
    out.push(`Local span capture: ${spans.length} spans in ${new Set(spans.map((s) => s.trace_id)).size} traces → ${join(args.out, 'traces.local.json')}`);
    out.push('(no SENTRY_DSN set — the real Sentry SDK ran with an in-memory transport; nothing left this machine)');
    out.push('');
    out.push('Trace waterfall (last trace of this run):');
    const lastTraceId = spans[spans.length - 1].trace_id;
    out.push(...traceTreeLines(spans.filter((s) => s.trace_id === lastTraceId)).map((l) => `  ${l}`));
  } else if (telemetry.mode === 'sentry') {
    out.push('Spans were sent to Sentry (SENTRY_DSN is set).');
    out.push('Open: Dashboards → AI Agents (Overview / Models / Tools), Explore → Traces → AI Spans, and Conversations.');
  }

  process.stdout.write(`${out.join('\n')}\n`);
}

main().catch((error) => {
  process.stderr.write(`${error && error.stack ? error.stack : error}\n`);
  process.exitCode = 1;
});
