import { readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";

import { getMigrations } from "better-auth/db/migration";
import { Hono } from "hono";
import { Pool } from "pg";

import { backfillAccountEmails } from "./account-email";
import { registerAccountGuard } from "./account-guard";
import { createAudit, migrateAudit, requestIp } from "./audit";
import { createAuth, type Auth } from "./auth";
import { withTrustedClientIp } from "./client-ip";
import {
  clientAllowedEmails,
  emailAllowed,
  validateClients,
  type ClientConfig,
} from "./clients";
import type { Config } from "./config";
import { MemoryEmailSender, resendSender, type EmailSender } from "./email";
import {
  accountPage,
  debugCallbackPage,
  messagePage,
  signInPage,
  type LoginMethod,
} from "./pages";
import { syncClients, type SyncResult } from "./sync-clients";

export interface BootOptions {
  config: Config;
  clients?: readonly ClientConfig[];
  globalAllowed?: readonly string[];
  /** Override the email transport (tests). */
  email?: EmailSender | null;
  pool?: Pool;
}

export interface Service {
  app: Hono;
  auth: Auth;
  pool: Pool;
  sync: SyncResult;
  email: EmailSender | null;
  close(): Promise<void>;
}

const SIGNED_PARAMS = new Set([
  "sig",
  "exp",
  "ba_iat",
  "ba_param",
  "ba_pl",
  "error",
  "error_description",
]);
const PUBLIC_DIR = join(import.meta.dir, "..", "public");
const ASSET_TYPES: Record<string, string> = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
};

function emailSenderFor(config: Config): EmailSender | null {
  if (config.email.transport === "console")
    return {
      send(message) {
        console.log(`[local email] ${message.subject}\n${message.text}`);
        return Promise.resolve({ ok: true });
      },
    };
  if (config.email.transport === "memory") return new MemoryEmailSender();
  const apiKey = config.email.resendApiKey;
  if (
    config.email.transport === "resend" &&
    apiKey !== undefined &&
    apiKey !== ""
  )
    return resendSender(apiKey, config.email.from);
  return null;
}

export async function boot(opts: BootOptions): Promise<Service> {
  const { config } = opts;
  const clients = opts.clients ?? config.registry.clients;
  const globalAllowed = opts.globalAllowed ?? config.registry.globalAllowed;
  validateClients(clients, globalAllowed, config.registry.resources);

  const pool =
    opts.pool ?? new Pool({ connectionString: config.databaseUrl, max: 10 });
  const audit = createAudit(pool);
  const email = opts.email !== undefined ? opts.email : emailSenderFor(config);
  const auth = createAuth({
    config,
    pool,
    clients,
    globalAllowed,
    audit,
    email,
  });

  // Schema: better-auth tables (+ plugins) and our audit table. Idempotent.
  const lock = await pool.connect();
  let sync: SyncResult;
  try {
    await lock.query("SELECT pg_advisory_lock(hashtext('auth:boot'))");
    const { runMigrations } = await getMigrations(auth.options);
    await runMigrations();
    await migrateAudit(pool);
    const backfill = await backfillAccountEmails(pool);
    if (backfill.filled > 0 || backfill.skipped > 0)
      console.log(
        `[accounts] email backfill: filled ${backfill.filled}, no usable id_token ${backfill.skipped}`,
      );
    sync = await syncClients(
      auth,
      clients,
      config.env,
      globalAllowed,
      config.registry.resources,
    );
  } finally {
    await lock
      .query("SELECT pg_advisory_unlock(hashtext('auth:boot'))")
      .catch(() => undefined);
    lock.release();
  }
  for (const w of sync.warnings) console.warn(`[clients] ${w}`);
  await audit({
    event: "clients_synced",
    detail: {
      upserted: sync.upserted,
      disabled: sync.disabled,
      warnings: sync.warnings.length,
    },
  });

  const app = buildApp({
    config,
    auth,
    pool,
    clients,
    globalAllowed,
    email,
    audit,
  });
  return {
    app,
    auth,
    pool,
    sync,
    email,
    async close() {
      if (!opts.pool) await pool.end();
    },
  };
}

const html = (body: string, status = 200) =>
  new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    },
  });

/** The `email` column better-auth's account rows carry (backfilled by account-email.ts), if any. */
function accountEmail(account: object): string | null {
  return "email" in account && typeof account.email === "string"
    ? account.email
    : null;
}

type AppDeps = Parameters<typeof buildApp>[0];

function registerAuthorizeGate(app: Hono, d: AppDeps) {
  const { config, auth, clients, audit } = d;
  // Per-client allowlist, enforced before better-auth issues a code. (Token issuance
  // re-checks via client metadata, so this is the friendly path, not the only one.)
  app.get("/api/auth/oauth2/authorize", async (c, next) => {
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id");
    const client =
      clientId === null ? undefined : clients.find((x) => x.id === clientId);
    const session = client
      ? await auth.api.getSession({ headers: c.req.raw.headers })
      : null;
    if (client && session) {
      const allowed = clientAllowedEmails(client, d.globalAllowed);
      if (!emailAllowed(session.user.email, allowed)) {
        await audit({
          event: "authorize_denied",
          email: session.user.email,
          userId: session.user.id,
          clientId: client.id,
          ip: requestIp(c.req.raw.headers),
          detail: { reason: "client_allowlist" },
        });
        const redirectUri = url.searchParams.get("redirect_uri");
        if (redirectUri !== null && client.redirectUris.includes(redirectUri)) {
          const to = new URL(redirectUri);
          to.searchParams.set("error", "access_denied");
          to.searchParams.set(
            "error_description",
            "This account is not allowed to use this app",
          );
          const state = url.searchParams.get("state");
          if (state !== null && state !== "")
            to.searchParams.set("state", state);
          to.searchParams.set("iss", config.publicUrl);
          return c.redirect(to.toString(), 302);
        }
        return html(
          messagePage(
            config.brand,
            "Not allowed",
            `${session.user.email} isn't allowed to use ${client.name}.`,
            403,
          ),
          403,
        );
      }
    }
    await next();
    const loc = c.res.headers.get("location");
    if (
      c.res.status >= 300 &&
      c.res.status < 400 &&
      loc !== null &&
      loc !== "" &&
      session
    ) {
      const u = URL.parse(loc);
      if (u?.searchParams.has("code") === true) {
        await audit({
          event: "authorize_code_issued",
          email: session.user.email,
          userId: session.user.id,
          clientId,
          ip: requestIp(c.req.raw.headers),
        });
      }
    }
    return undefined;
  });
}

function registerPages(app: Hono, d: AppDeps) {
  const { config, auth, clients } = d;
  const googleEnabled = Boolean(config.google);
  const emailEnabled = Boolean(d.email);

  app.get("/", async (c) => {
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    if (session) {
      // Only the primary user manages logins; people admitted per app see their email and Sign out.
      let methods: LoginMethod[] | null = null;
      if (emailAllowed(session.user.email, d.globalAllowed)) {
        const accounts = await auth.api.listUserAccounts({
          headers: c.req.raw.headers,
        });
        const google = accounts
          .filter((a) => a.providerId === "google")
          .toSorted(
            (a, b) =>
              new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime(),
          )
          .map((a): LoginMethod => ({
            kind: "google",
            email: accountEmail(a),
          }));
        // The last Google login can't be removed (better-auth refuses it too).
        for (const g of google) g.removable = google.length > 1;
        const emailMethod: LoginMethod = {
          kind: "email",
          email: session.user.email,
        };
        methods = [...google, ...(emailEnabled ? [emailMethod] : [])];
      }
      return html(
        accountPage(config.brand, session.user, methods, {
          linked: c.req.query("linked") === "1",
          error: c.req.query("error"),
        }),
      );
    }
    return html(
      signInPage(config.brand, {
        appName: null,
        callbackURL: "/",
        errorCallbackURL: "/sign-in",
        googleEnabled,
        emailEnabled,
        error: c.req.query("error"),
      }),
    );
  });

  // loginPage for the OAuth provider. Query = the signed authorization request.
  app.get("/sign-in", (c) => {
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id");
    const client =
      clientId === null ? undefined : clients.find((x) => x.id === clientId);
    const pass = new URLSearchParams();
    for (const [k, v] of url.searchParams)
      if (!SIGNED_PARAMS.has(k) && k !== "prompt") pass.append(k, v);
    const authorizeURL = client
      ? `/api/auth/oauth2/authorize?${pass.toString()}`
      : "/";
    const back = new URLSearchParams();
    for (const [k, v] of url.searchParams)
      if (k !== "error" && k !== "error_description") back.append(k, v);
    const errorCallbackURL = `/sign-in${back.size > 0 ? `?${back.toString()}` : ""}`;
    return html(
      signInPage(config.brand, {
        appName: client?.name ?? null,
        callbackURL: authorizeURL,
        errorCallbackURL,
        googleEnabled,
        emailEnabled,
        error: url.searchParams.get("error"),
      }),
    );
  });
}

function buildApp(d: {
  config: Config;
  auth: Auth;
  pool: Pool;
  clients: readonly ClientConfig[];
  globalAllowed: readonly string[];
  email: EmailSender | null;
  audit: ReturnType<typeof createAudit>;
}) {
  const { config, auth, pool, clients, audit } = d;
  const app = new Hono();
  // Everything in public/ with a known type is served flat at /assets/<file>: the hand-written style.css and
  // app.js plus the generated gui.css, fonts and favicon (scripts/build-ui.ts).
  const assets: Record<string, { body: Buffer<ArrayBuffer>; type: string }> =
    {};
  for (const file of readdirSync(PUBLIC_DIR)) {
    const type = ASSET_TYPES[extname(file)];
    if (type !== undefined)
      assets[file] = { body: readFileSync(join(PUBLIC_DIR, file)), type };
  }
  const googleEnabled = Boolean(config.google);
  const emailEnabled = Boolean(d.email);

  app.use("*", async (c, next) => {
    await next();
    const h = c.res.headers;
    h.set("x-content-type-options", "nosniff");
    h.set("referrer-policy", "no-referrer");
    h.set("x-frame-options", "DENY");
    h.set(
      "content-security-policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    if (config.production)
      h.set("strict-transport-security", "max-age=31536000; includeSubDomains");
  });

  app.get("/health", async (c) => {
    const db = await pool.query("SELECT 1").then(
      () => true,
      () => false,
    );
    return c.json(
      {
        ok: db,
        db,
        google: googleEnabled,
        magicLink: emailEnabled,
        clients: clients.filter((x) => x.enabled !== false).length,
        commit: config.commit,
      },
      db ? 200 : 503,
    );
  });

  if (config.legacyOrigin !== null) {
    const legacyHost = new URL(config.legacyOrigin).host;
    app.use("*", async (c, next) => {
      const url = new URL(c.req.url);
      if (url.host !== legacyHost || url.pathname === "/robots.txt")
        return next();
      c.header("Cache-Control", "no-store");
      if (
        (c.req.method === "GET" || c.req.method === "HEAD") &&
        (url.pathname === "/" || url.pathname === "/sign-in")
      ) {
        // Move bookmarks, not in-flight OAuth requests, cookies or callback parameters.
        return c.redirect(`${config.publicUrl}${url.pathname}`, 302);
      }
      return c.text(
        "This sign-in address has moved. Start sign-in again from your app.",
        410,
      );
    });
  }

  app.get("/assets/:file", (c) => {
    const a = assets[c.req.param("file")];
    if (!a) return c.notFound();
    return new Response(a.body, {
      status: 200,
      headers: {
        "content-type": a.type,
        "cache-control": "public, max-age=300",
      },
    });
  });

  app.get("/robots.txt", (c) => c.text("User-agent: *\nDisallow: /\n"));

  registerPages(app, d);

  app.get("/consent", () =>
    html(
      messagePage(
        config.brand,
        "Not available",
        "This service only serves first-party apps, which never need a consent screen.",
      ),
      400,
    ),
  );

  app.get("/error", async (c) => {
    const code = c.req.query("error") ?? "unknown_error";
    if (code === "state_mismatch") {
      c.header("Cache-Control", "no-store");
      const session = await auth.api.getSession({
        headers: c.req.raw.headers,
        query: { disableCookieCache: true, disableRefresh: true },
      });
      // The consumed OAuth state no longer supplies a trusted destination. Don't
      // restart authorization or take a destination from the error request.
      if (session) return c.redirect("/", 302);
      return html(
        messagePage(
          config.brand,
          "Sign-in interrupted",
          "This sign-in attempt expired or was already used. Go back to try again.",
        ),
        400,
      );
    }
    const desc = c.req.query("error_description");
    return html(
      messagePage(
        config.brand,
        "Sign-in error",
        `${code}${desc !== undefined && desc !== "" ? `: ${desc}` : ""}`,
        400,
      ),
      400,
    );
  });

  // Landing page for the `example` test client's optional provider-hosted redirect URI.
  app.get("/debug/callback", (c) =>
    html(
      debugCallbackPage(config.brand, {
        code: c.req.query("code"),
        state: c.req.query("state"),
        iss: c.req.query("iss"),
        error: c.req.query("error"),
        error_description: c.req.query("error_description"),
      }),
    ),
  );

  registerAuthorizeGate(app, d);

  registerAccountGuard(app, {
    config,
    auth,
    pool,
    globalAllowed: d.globalAllowed,
    audit,
  });

  // Better Auth rate limits and session IPs key on CLIENT_IP_HEADER, which only we set.
  app.on(["GET", "POST"], "/api/auth/*", (c) =>
    auth.handler(withTrustedClientIp(c.req.raw)),
  );
  app.on(["GET", "HEAD"], "/.well-known/*", (c) =>
    auth.handler(withTrustedClientIp(c.req.raw)),
  );

  app.notFound(() =>
    html(messagePage(config.brand, "Not found", "Nothing here."), 404),
  );
  app.onError((err) => {
    console.error("unhandled", err);
    return html(
      messagePage(
        config.brand,
        "Something went wrong",
        "Try again in a moment.",
        500,
      ),
      500,
    );
  });
  return app;
}
