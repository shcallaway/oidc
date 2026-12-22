import type { Pool } from "pg";

import { clientIp } from "./client-ip";

export type AuditEvent =
  | "sign_in"
  | "sign_in_denied"
  | "magic_link_sent"
  | "magic_link_denied"
  | "magic_link_failed"
  | "authorize_code_issued"
  | "authorize_denied"
  | "sign_out"
  | "clients_synced"
  | "account_linked"
  | "account_unlinked"
  | "account_link_denied"
  | "step_up_required";

export interface AuditEntry {
  event: AuditEvent;
  email?: string | null | undefined;
  userId?: string | null | undefined;
  clientId?: string | null | undefined;
  ip?: string | null | undefined;
  userAgent?: string | null | undefined;
  detail?: Record<string, unknown> | undefined;
}

export async function migrateAudit(pool: Pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS audit_log (
      id BIGSERIAL PRIMARY KEY,
      at TIMESTAMPTZ NOT NULL DEFAULT now(),
      event TEXT NOT NULL,
      email TEXT,
      user_id TEXT,
      client_id TEXT,
      ip TEXT,
      user_agent TEXT,
      detail JSONB NOT NULL DEFAULT '{}'::jsonb
    );
    CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log (at DESC);
    CREATE INDEX IF NOT EXISTS audit_log_email_idx ON audit_log (email, at DESC);
  `);
  // Copy of every removed login (never its tokens), so no login history is lost and a mistaken
  // unlink can be re-linked from the Account page.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS account_unlink_journal (
      id BIGSERIAL PRIMARY KEY,
      unlinked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      account_row_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      provider_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      email TEXT,
      account_created_at TIMESTAMPTZ,
      ip TEXT
    );
  `);
}

export function createAudit(pool: Pool) {
  return async function audit(e: AuditEntry): Promise<void> {
    try {
      await pool.query(
        `INSERT INTO audit_log (event, email, user_id, client_id, ip, user_agent, detail) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
        [
          e.event,
          e.email ?? null,
          e.userId ?? null,
          e.clientId ?? null,
          e.ip ?? null,
          (e.userAgent ?? "").slice(0, 300) || null,
          JSON.stringify(e.detail ?? {}),
        ],
      );
    } catch (err) {
      console.error(
        "audit write failed",
        err instanceof Error ? err.message : err,
      );
    }
    console.log(
      JSON.stringify({
        audit: e.event,
        email: e.email ?? undefined,
        client: e.clientId ?? undefined,
        ...e.detail,
      }),
    );
  };
}

export type Audit = ReturnType<typeof createAudit>;

/** Caller IP for audit entries; see client-ip.ts for the trust rules. */
export function requestIp(headers: Headers): string | null {
  return clientIp(headers);
}
