import type { Hono } from "hono";
import type { Pool } from "pg";

import { requestIp, type Audit } from "./audit";
import { stepUpMaxAgeSeconds, type Auth } from "./auth";
import { withTrustedClientIp } from "./client-ip";
import { emailAllowed, normalizeEmail } from "./clients";
import type { Config } from "./config";

const jsonResponse = (status: number, code: string, message: string) =>
  new Response(JSON.stringify({ code, message }), {
    status,
    headers: { "content-type": "application/json" },
  });

/** A same-origin path ("/", "/?linked=1"), never an absolute or protocol-relative URL. */
const isLocalPath = (v: unknown) =>
  typeof v === "string" && /^\/(?![/\\])/.test(v) && !/[\r\n]/.test(v);

/** The request's JSON body as an object of unknown values, or null when it is not a JSON object. */
async function readJsonObject(
  req: Request,
): Promise<Record<string, unknown> | null> {
  const parsed: unknown = await req
    .clone()
    .json()
    .catch((): unknown => null);
  if (typeof parsed !== "object" || parsed === null) return null;
  return Object.fromEntries(Object.entries(parsed));
}

const LINK_KEYS = new Set([
  "provider",
  "callbackURL",
  "errorCallbackURL",
  "disableRedirect",
]);

/**
 * Fronts better-auth's `link-social` and `unlink-account` (the Account page's Add and Remove). It
 * adds what better-auth doesn't: only the primary user, a same-origin request, a session made in the
 * last STEP_UP_MAX_AGE_SECONDS (better-auth's link check ignores session age), redirect flow only
 * with same-origin return paths, and Remove addressed by the login's email so no internal id ever
 * reaches the page. Everything else (state, CSRF origin check, last-login lockout, rate limits)
 * stays better-auth's.
 */
export function registerAccountGuard(
  app: Hono,
  d: {
    config: Config;
    auth: Auth;
    pool: Pool;
    globalAllowed: readonly string[];
    audit: Audit;
  },
) {
  const { config, auth, pool, audit } = d;
  const stepUp = stepUpMaxAgeSeconds(config);

  /** Common checks. Returns the session, or the response that refuses the request. */
  const gate = async (req: Request, action: "link" | "unlink") => {
    const ip = requestIp(req.headers);
    const session = await auth.api.getSession({ headers: req.headers });
    if (!session) return jsonResponse(401, "unauthorized", "Sign in first.");
    const base = {
      email: session.user.email,
      userId: session.user.id,
      ip,
      userAgent: req.headers.get("user-agent"),
    };
    const deny = async (
      status: number,
      code: string,
      message: string,
      event: "account_link_denied" | "step_up_required" = "account_link_denied",
    ) => {
      await audit({ event, ...base, detail: { action, reason: code } });
      return jsonResponse(status, code, message);
    };
    if (!emailAllowed(session.user.email, d.globalAllowed))
      return deny(
        403,
        "not_allowed",
        "Only the primary account can change login methods.",
      );
    if (req.headers.get("origin") !== config.publicUrl)
      return deny(403, "bad_origin", "Request origin not allowed.");
    const age = Date.now() - new Date(session.session.createdAt).getTime();
    if (!(age >= 0 && age <= stepUp * 1000))
      return deny(
        403,
        "reauth_required",
        "Confirm it's you to change login methods.",
        "step_up_required",
      );
    return session;
  };

  app.post("/api/auth/link-social", async (c, next) => {
    const g = await gate(c.req.raw, "link");
    if (g instanceof Response) return g;
    const body = await readJsonObject(c.req.raw);
    const bad = async (why: string) => {
      await audit({
        event: "account_link_denied",
        email: g.user.email,
        userId: g.user.id,
        ip: requestIp(c.req.raw.headers),
        detail: { action: "link", reason: why },
      });
      return jsonResponse(400, "bad_request", "Couldn't start the link.");
    };
    if (body === null) return bad("body");
    // Whitelist: no idToken (a token can't be pasted in), no extra scopes, params or data.
    if (Object.keys(body).some((k) => !LINK_KEYS.has(k)))
      return bad("unexpected_field");
    if (body.provider !== "google") return bad("provider");
    for (const k of ["callbackURL", "errorCallbackURL"] as const)
      if (body[k] !== undefined && !isLocalPath(body[k])) return bad(k);
    await next();
    return undefined;
  });

  app.post("/api/auth/unlink-account", async (c) => {
    const raw = c.req.raw;
    const g = await gate(raw, "unlink");
    if (g instanceof Response) return g;
    const body = await readJsonObject(raw);
    if (body?.providerId !== "google" || typeof body.email !== "string")
      return jsonResponse(400, "bad_request", "Couldn't remove that login.");
    const email = normalizeEmail(body.email);
    const { rows } = await pool.query<{ id: string }>(
      `SELECT "id" FROM "account" WHERE "userId" = $1 AND "providerId" = 'google' AND lower("email") = $2`,
      [g.user.id, email],
    );
    // Exactly one row per Google email; a miss is the same answer as any other bad request.
    const row = rows[0];
    if (rows.length !== 1 || row === undefined)
      return jsonResponse(404, "not_found", "That login isn't linked.");
    const headers = new Headers(raw.headers);
    headers.delete("content-length");
    const res = await auth.handler(
      withTrustedClientIp(
        new Request(raw.url, {
          method: "POST",
          headers,
          body: JSON.stringify({ accountId: row.id }),
        }),
      ),
    );
    // A session opened with the removed login must die: end every other auth-service session. App
    // refresh tokens stay valid (his decision); the session making this request stays.
    if (res.ok)
      await auth.api
        .revokeOtherSessions({ headers: raw.headers })
        .catch(() => undefined);
    return res;
  });
}
