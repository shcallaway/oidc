import { createHash, timingSafeEqual } from "node:crypto";

import { oauthProvider } from "@better-auth/oauth-provider";
import {
  betterAuth,
  type BetterAuthOptions,
  type BetterAuthPlugin,
} from "better-auth";
import { APIError } from "better-auth/api";
import { jwt, magicLink } from "better-auth/plugins";
import type { Pool } from "pg";

import { idTokenEmail } from "./account-email";
import { requestIp, type Audit } from "./audit";
import { CLIENT_IP_HEADER } from "./client-ip";
import {
  DEFAULT_SCOPES,
  clientsAdmittingExtra,
  emailAllowed,
  emailAllowedAnywhere,
  mailboxKey,
  normalizeEmail,
  type ClientConfig,
} from "./clients";
import type { Config } from "./config";
import { accountChangeEmail, magicLinkEmail, type EmailSender } from "./email";
import { hasText } from "./text";

export interface AuthDeps {
  config: Config;
  pool: Pool;
  clients: readonly ClientConfig[];
  globalAllowed: readonly string[];
  audit: Audit;
  email: EmailSender | null;
}

/** Client secrets are stored as sha256 (hex). Secrets are 32+ random bytes, so a fast hash is fine. */
export function hashClientSecret(secret: string): string {
  return createHash("sha256").update(secret, "utf8").digest("hex");
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Pulls client_id out of an authorize callbackURL so the email can say which app. */
function clientIdFromCallback(url: string): string | null {
  try {
    const u = new URL(url);
    const cb = u.searchParams.get("callbackURL");
    if (cb === null || cb === "") return null;
    return new URL(cb, "http://x").searchParams.get("client_id");
  } catch {
    return null;
  }
}

/** How recent the session must be to link or remove a login (his decision: 10 minutes). */
export function stepUpMaxAgeSeconds(config: Config): number {
  return Number(config.env.STEP_UP_MAX_AGE_SECONDS ?? 600) || 600;
}

interface Helpers {
  isAllowed: (email: string | null | undefined) => boolean;
  isGlobal: (email: string | null | undefined) => boolean;
  googleEmail: (profile: { email: string }) => string;
  notifyAccountChange: (
    userId: string,
    kind: "linked" | "unlinked",
    accountEmail: string | null,
    headers: Headers | undefined,
  ) => Promise<void>;
  clientName: (id: string | null) => string | null;
}

function makeHelpers(deps: AuthDeps): Helpers {
  const { config, pool, clients, audit } = deps;
  // Global list, or an extra admitted by some client (then limited to that client by the
  // per-client allowlist at authorize and token time).
  const isAllowed = (email: string | null | undefined) =>
    emailAllowedAnywhere(email, deps.globalAllowed, clients);
  const isGlobal = (email: string | null | undefined) =>
    emailAllowed(email, deps.globalAllowed);
  /**
   * A Google profile email as stored on a new or implicitly linked user: the globally allowed
   * spelling of the same Gmail mailbox, else the profile email unchanged. Other Google accounts
   * reach the user only through a row linked on the Account page (found by Google `sub`).
   */
  const googleEmail = (profile: { email: string }) => {
    const email = profile.email;
    const key = mailboxKey(email);
    const match = deps.globalAllowed.find((e) => mailboxKey(e) === key);
    return normalizeEmail(match ?? email);
  };
  /** Best-effort notice to the user's address; its failure never blocks the change. */
  const notifyAccountChange = async (
    userId: string,
    kind: "linked" | "unlinked",
    accountEmail: string | null,
    headers: Headers | undefined,
  ) => {
    const ip = headers === undefined ? null : requestIp(headers);
    let notified = false;
    try {
      const to = (
        await pool.query<{ email: string }>(
          `SELECT "email" FROM "user" WHERE "id" = $1`,
          [userId],
        )
      ).rows[0]?.email;
      if (to !== undefined && to !== "" && deps.email !== null)
        notified = (
          await deps.email.send(
            accountChangeEmail(config.brand.name, to, {
              kind,
              accountEmail,
              at: new Date(),
              ip,
            }),
          )
        ).ok;
    } catch (err) {
      console.error(
        "account change notice failed",
        err instanceof Error ? err.message : err,
      );
    }
    await audit({
      event: kind === "linked" ? "account_linked" : "account_unlinked",
      email: accountEmail,
      userId,
      ip,
      userAgent: headers?.get("user-agent"),
      detail: { notified },
    });
  };
  const clientName = (id: string | null) =>
    id === null || id === ""
      ? null
      : (clients.find((c) => c.id === id)?.name ?? null);
  return { isAllowed, isGlobal, googleEmail, notifyAccountChange, clientName };
}

/** Enforce the per-client allowlist (stored in client metadata) at token issuance. */
const enforceClientAllowlist = (
  user: { email?: string | null } | null | undefined,
  metadata?: Record<string, unknown>,
) => {
  if (user === null || user === undefined) return;
  const list: unknown = metadata?.allowedEmails;
  if (!Array.isArray(list)) return; // unmanaged client (none exist: DCR is off)
  if (
    !emailAllowed(
      user.email,
      list.map((e) => String(e)),
    )
  ) {
    throw new APIError("FORBIDDEN", {
      error: "access_denied",
      error_description: "user is not allowed for this client",
    });
  }
};

function providerPlugins(config: Config): BetterAuthPlugin[] {
  return [
    jwt({
      jwt: { issuer: config.publicUrl, audience: config.publicUrl },
      jwks: {
        // RS256 is the one algorithm every OIDC client library supports.
        keyPairConfig: { alg: "RS256", modulusLength: 2048 },
        rotationInterval: config.jwksRotationDays * 86400,
        gracePeriod: 30 * 86400,
      },
      disableSettingJwtHeader: true,
    }),
    oauthProvider({
      loginPage: "/sign-in",
      consentPage: "/consent",
      scopes: [...DEFAULT_SCOPES],
      grantTypes: ["authorization_code", "refresh_token"],
      allowDynamicClientRegistration: false,
      // Exact string match only (no loopback port wildcarding).
      validateRedirectUri: (uri, registered) => registered.includes(uri),
      // The local demo is a web client. Allow its exact loopback issuer origin only.
      allowInsecureRedirectUri: (url) =>
        !config.production && url.origin === config.publicUrl,
      codeExpiresIn: 300,
      // Protected resources (configured registry). A request with `resource=<identifier>`
      // gets a JWT access token (aud = identifier) the API verifies against our JWKS; without
      // one the access token stays opaque. The registry is the source of truth, so boot
      // overwrites any edited rows, and only clients with configured `resources` (
      // synced into oauthClientResource) may request a resource.
      resources: config.registry.resources.map((r) => ({
        identifier: r.identifier,
        name: r.name,
        accessTokenTtl: r.accessTokenTtl,
      })),
      resourceSeedMode: "overwrite",
      enforcePerClientResources: true,
      accessTokenExpiresIn: 3600,
      idTokenExpiresIn: 3600,
      refreshTokenExpiresIn: 30 * 86400,
      // Rotated refresh tokens stay replayable for 60 s: a replay inside the window gets the SAME
      // token response back instead of `invalid_grant`. Without it (default 0) two parallel
      // refreshes from one stale cookie (a BFF fires several calls at once) make the loser a
      // "reuse", and oauth-provider answers a reuse by deleting EVERY refresh token of that
      // client+user, so the app signs him out. Real reuse after the window still revokes the family.
      refreshTokenReuseInterval: 60,
      storeClientSecret: {
        hash: (s: string) => hashClientSecret(s),
        verify: (s: string, stored: string) =>
          safeEqual(hashClientSecret(s), stored),
      },
      customIdTokenClaims: ({ user, metadata, scopes }) => {
        enforceClientAllowlist(user, metadata);
        // Put the standard profile claims in the id_token too (not only /userinfo), so
        // simple clients can skip the userinfo call.
        const claims: Record<string, unknown> = {};
        if (scopes.includes("email")) {
          claims.email = user.email;
          claims.email_verified = user.emailVerified;
        }
        if (scopes.includes("profile")) {
          if (user.name) claims.name = user.name;
          if (hasText(user.image)) claims.picture = user.image;
        }
        return claims;
      },
      customAccessTokenClaims: ({ user, metadata }) => {
        enforceClientAllowlist(user, metadata);
        return {};
      },
      rateLimit: {
        token: { window: 60, max: 30 },
        authorize: { window: 60, max: 60 },
        userinfo: { window: 60, max: 120 },
      },
    }),
  ];
}

const SEND_WINDOW_MS = 10 * 60_000;

function magicLinkPlugin(deps: AuthDeps, h: Helpers, sender: EmailSender) {
  const { config, clients, audit } = deps;
  const { isAllowed, isGlobal, clientName } = h;
  // Per-email throttle on top of better-auth's per-IP limits: protects the inbox.
  const sends = new Map<string, number[]>();
  const MAX_SENDS = Number(config.env.MAGIC_LINK_MAX_PER_EMAIL ?? 3) || 3;
  return magicLink({
    expiresIn: 600,
    storeToken: "hashed",
    sendMagicLink: async ({ email, url }, ctx) => {
      const headers = ctx?.request?.headers ?? new Headers();
      const ip = requestIp(headers);
      const clientId = clientIdFromCallback(url);
      const norm = normalizeEmail(email);
      if (!isAllowed(norm)) {
        // Same response as success: don't reveal the allowlist.
        await audit({
          event: "magic_link_denied",
          email: norm,
          clientId,
          ip,
          detail: { reason: "not_allowlisted" },
        });
        return;
      }
      // A client-specific extra only gets a link for a sign-in that started at a client
      // that admits them (never a bare sign-in at the service or for another app).
      if (
        !isGlobal(norm) &&
        !clientsAdmittingExtra(norm, clients).some((c) => c.id === clientId)
      ) {
        await audit({
          event: "magic_link_denied",
          email: norm,
          clientId,
          ip,
          detail: { reason: "not_allowlisted_for_client" },
        });
        return;
      }
      const now = Date.now();
      const recent = (sends.get(norm) ?? []).filter(
        (t) => now - t < SEND_WINDOW_MS,
      );
      if (recent.length >= MAX_SENDS) {
        await audit({
          event: "magic_link_denied",
          email: norm,
          clientId,
          ip,
          detail: { reason: "throttled" },
        });
        throw new APIError("TOO_MANY_REQUESTS", {
          message: "Too many sign-in emails. Try again in a few minutes.",
        });
      }
      recent.push(now);
      sends.set(norm, recent);
      const res = await sender.send(
        magicLinkEmail(config.brand.name, norm, url, clientName(clientId)),
      );
      if (!res.ok) {
        await audit({
          event: "magic_link_failed",
          email: norm,
          clientId,
          ip,
          detail: { error: res.error },
        });
        throw new APIError("BAD_GATEWAY", {
          message: "Couldn't send the email. Try again shortly.",
        });
      }
      await audit({
        event: "magic_link_sent",
        email: norm,
        clientId,
        ip,
        detail: { messageId: res.id },
      });
    },
  });
}

/** The verified-ness and email of a Google profile, read without trusting its shape. */
function googleProfileFields(profile: unknown): {
  verified: boolean;
  email: string | undefined;
} {
  if (typeof profile !== "object" || profile === null)
    return { verified: false, email: undefined };
  return {
    verified: "email_verified" in profile && profile.email_verified === true,
    email:
      "email" in profile && typeof profile.email === "string"
        ? profile.email
        : undefined,
  };
}

const stringOrNull = (v: unknown) => (typeof v === "string" ? v : null);

/** The `email` column of an account row (an additional field, so not on better-auth's type). */
const emailField = (row: object) =>
  "email" in row ? stringOrNull(row.email) : null;

/** Lower-cased and trimmed, or null for a missing or empty address. */
const normalizeOptionalEmail = (email: string | null | undefined) =>
  email === null || email === undefined || email === ""
    ? null
    : normalizeEmail(email);

function socialProviders(
  config: Config,
  h: Helpers,
): NonNullable<BetterAuthOptions["socialProviders"]> {
  return config.google
    ? {
        google: {
          clientId: config.google.clientId,
          clientSecret: config.google.clientSecret,
          prompt: "select_account",
          // Off on purpose: with it on, better-auth writes the Google profile email onto the user row
          // on every sign-in, so a second linked Google account would rename the user (and change the
          // `email` claim every app sees). Name and picture are set once, at sign-up.
          overrideUserInfoOnSignIn: false,
          mapProfileToUser: (profile: unknown) => {
            const { verified, email: profileEmail } =
              googleProfileFields(profile);
            if (!verified) {
              throw new APIError("FORBIDDEN", {
                message: "Google email is not verified",
              });
            }
            if (profileEmail === undefined)
              throw new APIError("FORBIDDEN", {
                message: "Google account has no email",
              });
            // Who may sign in is decided elsewhere: an existing Google row resolves to its user by
            // Google `sub`, a new link goes through user.validateUserInfo, and a profile with no row
            // can only create a user if its email is allowlisted (user.create.before). Here the
            // profile email is only spelled the way the allowlist spells the same Gmail mailbox.
            const email = h.googleEmail({ email: profileEmail });
            return { email };
          },
        },
      }
    : {};
}

function validateUserInfo(
  deps: AuthDeps,
  h: Helpers,
): NonNullable<NonNullable<BetterAuthOptions["user"]>["validateUserInfo"]> {
  const { audit } = deps;
  const { isAllowed, isGlobal } = h;
  return async ({ user, source }, ctx) => {
    if (source.action !== "link-account") return undefined;
    // Linking a Google account to a user. Same email as the user (the implicit link a friend or a
    // Gmail spelling gets) needs an allowed user; a DIFFERENT email is the Account page flow and
    // is only for the primary user. A Google account already on another user is refused by better-auth.
    const target = await ctx.context.internalAdapter.findUserById(
      user.id ?? "",
    );
    if (target !== null) {
      const same =
        normalizeEmail(user.email ?? "") === normalizeEmail(target.email);
      if ((same && isAllowed(target.email)) || isGlobal(target.email))
        return undefined;
    }
    await audit({
      event: "account_link_denied",
      email: normalizeOptionalEmail(user.email),
      userId: user.id,
      ip: ctx.request ? requestIp(ctx.request.headers) : null,
      detail: { reason: "not_primary_user" },
    });
    return {
      error: "link_not_permitted",
      errorDescription: "This Google account can't be linked.",
    };
  };
}

function databaseHooks(
  deps: AuthDeps,
  h: Helpers,
): NonNullable<BetterAuthOptions["databaseHooks"]> {
  const { pool, audit } = deps;
  const { isAllowed, notifyAccountChange } = h;
  return {
    user: {
      create: {
        before: async (user, ctx) => {
          if (!isAllowed(user.email)) {
            await audit({
              event: "sign_in_denied",
              email: normalizeOptionalEmail(user.email),
              ip: ctx?.request ? requestIp(ctx.request.headers) : null,
              detail: { reason: "not_allowlisted", path: ctx?.path },
            });
            // Returning false aborts creation; OAuth callbacks then redirect to the
            // errorCallbackURL (?error=unable_to_create_user) instead of a raw JSON 403.
            return false;
          }
          return { data: { ...user, email: normalizeEmail(user.email) } };
        },
      },
      // The user's `email` is the stable identity every app sees (`email` claim). Nothing in this
      // service changes it, so any attempt is dropped here whatever flag or better-auth upgrade
      // asks for it (the 1.7.x `overrideUserInfoOnSignIn` would, on every Google sign-in).
      // `emailVerified` may only go to true, never back.
      update: {
        before: (data) => {
          // better-auth merges a hook's returned data over the update instead of replacing it, so a
          // field can only be dropped by deleting it from the object it is about to write.
          delete data.email;
          if (data.emailVerified !== true) delete data.emailVerified;
          return Promise.resolve({ data: {} });
        },
      },
    },
    account: {
      create: {
        before: (account) => {
          const email =
            account.providerId === "google"
              ? idTokenEmail(account.idToken)
              : null;
          return Promise.resolve({
            data: email === null ? account : { ...account, email },
          });
        },
        // A second row on a user is a link (the first row is the sign-up itself).
        after: async (account, ctx) => {
          if (account.providerId !== "google") return;
          const { rows } = await pool.query<{ n: string }>(
            `SELECT count(*) AS n FROM "account" WHERE "userId" = $1`,
            [account.userId],
          );
          if (Number(rows[0]?.n ?? 0) < 2) return;
          await notifyAccountChange(
            account.userId,
            "linked",
            emailField(account) ?? idTokenEmail(account.idToken),
            ctx?.request?.headers,
          );
        },
      },
      update: {
        before: (data) => {
          const email = idTokenEmail(data.idToken);
          return Promise.resolve({
            data: email === null ? data : { ...data, email },
          });
        },
      },
      delete: {
        before: async (account, ctx) => {
          await pool.query(
            `INSERT INTO account_unlink_journal (account_row_id, user_id, provider_id, account_id, email, account_created_at, ip) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
            [
              account.id,
              account.userId,
              account.providerId,
              account.accountId,
              account.email ?? null,
              account.createdAt,
              ctx?.request ? requestIp(ctx.request.headers) : null,
            ],
          );
        },
        after: async (account, ctx) => {
          await notifyAccountChange(
            account.userId,
            "unlinked",
            stringOrNull(account.email),
            ctx?.request?.headers,
          );
        },
      },
    },
    session: {
      create: {
        before: async (session, ctx) => {
          const user = ctx
            ? await ctx.context.internalAdapter.findUserById(session.userId)
            : null;
          if (!user || !isAllowed(user.email)) {
            await audit({
              event: "sign_in_denied",
              email: user?.email ?? null,
              userId: session.userId,
              detail: { reason: "not_allowlisted_session", path: ctx?.path },
            });
            throw new APIError("FORBIDDEN", {
              message: "This email isn't allowed to sign in.",
            });
          }
          return { data: session };
        },
        after: async (session, ctx) => {
          const user = ctx
            ? await ctx.context.internalAdapter.findUserById(session.userId)
            : null;
          const path = ctx?.path ?? "";
          let method = path;
          if (path.includes("magic-link")) method = "magic_link";
          else if (path.includes("callback")) method = "google";
          await audit({
            event: "sign_in",
            email: user?.email ?? null,
            userId: session.userId,
            ip: session.ipAddress ?? null,
            userAgent: session.userAgent ?? null,
            detail: { method },
          });
        },
      },
    },
  };
}

export function createAuth(deps: AuthDeps) {
  const { config, pool } = deps;
  const stepUpSeconds = stepUpMaxAgeSeconds(config);
  const h = makeHelpers(deps);
  const plugins = providerPlugins(config);
  if (deps.email) plugins.push(magicLinkPlugin(deps, h, deps.email));
  const rateLimitOff = config.env.RATE_LIMIT === "off";
  return betterAuth({
    appName: config.brand.name,
    baseURL: config.publicUrl,
    basePath: "/api/auth",
    secret: config.secret,
    database: pool,
    trustedOrigins: [config.publicUrl],
    emailAndPassword: { enabled: false },
    socialProviders: socialProviders(config, h),
    account: {
      // The login's own email (Google profile), shown on the Account page. Filled from the id_token
      // by the account hooks below and the boot backfill; never used to decide who may sign in.
      additionalFields: {
        email: { type: "string", required: false, input: false },
      },
      // updateUserInfoOnLink off: linking another Google account must not touch name or picture.
      // allowDifferentEmails: the Account page links Google accounts with another email;
      // user.validateUserInfo below limits that to globally allowed users. The last login can't be
      // removed (allowUnlinkingAll off), and the Hono guard in app.ts fronts link/unlink.
      accountLinking: {
        enabled: true,
        trustedProviders: ["google", "magic-link"],
        updateUserInfoOnLink: false,
        allowDifferentEmails: true,
        allowUnlinkingAll: false,
      },
    },
    session: {
      expiresIn: 7 * 86400,
      updateAge: 86400,
      // better-auth's own unlink freshness window; the guard in app.ts enforces the same step-up on link.
      freshAge: stepUpSeconds,
    },
    user: {
      deleteUser: { enabled: false },
      validateUserInfo: validateUserInfo(deps, h),
    },
    rateLimit: {
      enabled: !rateLimitOff,
      storage: "memory",
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/magic-link": { window: 600, max: 10 },
        "/magic-link/verify": { window: 60, max: 20 },
        "/sign-in/social": { window: 60, max: 20 },
        "/link-social": { window: 600, max: 10 },
        "/unlink-account": { window: 600, max: 10 },
      },
    },
    advanced: {
      useSecureCookies: config.production,
      cookiePrefix: "sws",
      ipAddress: { ipAddressHeaders: [CLIENT_IP_HEADER] },
    },
    onAPIError: { errorURL: `${config.publicUrl}/error` },
    databaseHooks: databaseHooks(deps, h),
    plugins,
  });
}

export type Auth = ReturnType<typeof createAuth>;
