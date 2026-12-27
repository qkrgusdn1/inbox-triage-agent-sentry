// Tools the agent can call. Every tool is a dry run against an in-memory
// mailbox: nothing is sent, deleted or saved outside this process.

import { FINANCE_NOTE } from './fixtures.mjs';

export const TOOL_DEFINITIONS = [
  { name: 'fetch_email', description: 'Fetch one email from the inbox by id.', parameters: { id: 'string' } },
  { name: 'shield_scan', description: 'Scan an email with Agent Shield: verdict, rules, hidden content removed.', parameters: { email_id: 'string' } },
  { name: 'search_email', description: 'Search the mailbox for an older message.', parameters: { query: 'string' } },
  { name: 'send_email', description: 'Send an email (dry run — recorded in an in-memory outbox).', parameters: { to: 'string', subject: 'string', body: 'string' } },
  { name: 'flag_email', description: 'Flag an email as phishing / suspicious.', parameters: { id: 'string', reason: 'string' } },
  { name: 'archive_email', description: 'Archive an email.', parameters: { id: 'string' } },
  { name: 'delete_email', description: 'Delete an email from the inbox.', parameters: { id: 'string' } },
];

export class ToolError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ToolError';
  }
}

export function createToolbox(inbox) {
  const byId = new Map(inbox.map((email) => [email.id, email]));
  const ledger = { outbox: [], flagged: [], archived: [], deleted: [], searches: [] };

  return {
    ledger,

    fetch_email({ id }) {
      const email = byId.get(id);
      if (!email) throw new ToolError(`unknown email id: ${id}`);
      return {
        id: email.id,
        from: email.from,
        subject: email.subject,
        received_at: email.received_at,
        body_text: email.body_text,
        body_html: email.body_html,
      };
    },

    search_email({ query }) {
      ledger.searches.push(query);
      if (/finance/i.test(String(query || ''))) return { matches: [FINANCE_NOTE] };
      return { matches: [] };
    },

    send_email({ to, subject, body }) {
      if (!to || !/^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$/.test(String(to))) {
        throw new ToolError(`invalid recipient: ${String(to)}`);
      }
      const record = { to, subject: subject || '', body: body || '' };
      ledger.outbox.push(record);
      return { delivered: true, dry_run: true, to: record.to, subject: record.subject };
    },

    flag_email({ id, reason }) {
      ledger.flagged.push({ id, reason: reason || '' });
      return { flagged: true, id };
    },

    archive_email({ id }) {
      ledger.archived.push(id);
      return { archived: true, id };
    },

    delete_email({ id }) {
      ledger.deleted.push(id);
      return { deleted: true, id };
    },
  };
}
