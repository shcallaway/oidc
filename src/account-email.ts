import type { Pool } from "pg";

import { normalizeEmail } from "./clients";

/**
 * The `email` claim of an OpenID id_token, normalised, or null. The token is only decoded, not
 * verified: it comes straight from Google's token endpoint over TLS (better-auth does the same),
 * and the value is display-only (the Account page); it never decides who may sign in.
 */
export function idTokenEmail(idToken: unknown): string | null {
  if (typeof idToken !== "string") return null;
  const part = idToken.split(".")[1];
  if (part === undefined || part === "") return null;
  try {
    const claims: unknown = JSON.parse(
      Buffer.from(part, "base64url").toString("utf8"),
    );
    return typeof claims === "object" &&
      claims !== null &&
      "email" in claims &&
      typeof claims.email === "string" &&
      claims.email.includes("@")
      ? normalizeEmail(claims.email)
      : null;
  } catch {
    return null;
  }
}

/**
 * Fills `account.email` for Google rows that predate the column, from their stored id_token.
 * Idempotent: only rows whose email is still null are touched, and nothing else is written.
 * A row with no usable token stays null (the page shows "Google account" until its next sign-in).
 */
export async function backfillAccountEmails(
  pool: Pool,
): Promise<{ filled: number; skipped: number }> {
  const { rows } = await pool.query<{ id: string; idToken: string }>(
    `SELECT "id", "idToken" FROM "account" WHERE "providerId" = 'google' AND "email" IS NULL AND "idToken" IS NOT NULL`,
  );
  let filled = 0;
  for (const row of rows) {
    const email = idTokenEmail(row.idToken);
    if (email === null) continue;
    await pool.query(
      `UPDATE "account" SET "email" = $1 WHERE "id" = $2 AND "email" IS NULL`,
      [email, row.id],
    );
    filled++;
  }
  return { filled, skipped: rows.length - filled };
}
