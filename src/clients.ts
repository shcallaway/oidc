export type ClientType =
  /** Browser/native app without a secret. PKCE (S256) required. */
  | "public"
  /** Server-side app with a secret (CLIENT_SECRET_<ID> env var). PKCE (S256) still required. */
  | "confidential";

export interface ClientConfig {
  /** client_id. Lowercase letters, digits and hyphens. Never reuse a retired id. */
  id: string;
  /** Shown on the sign-in page ("Sign in to <name>"). */
  name: string;
  type: ClientType;
  /** Exact-match redirect URIs (no wildcards). https only, except http://localhost / 127.0.0.1. */
  redirectUris: string[];
  /** Exact-match post-logout redirect URIs for RP-initiated logout (/api/auth/oauth2/end-session). */
  postLogoutRedirectUris?: string[] | undefined;
  /** Narrows AUTH_ALLOWED_EMAILS for this client. Defaults to the global list. */
  allowedEmails?: string[];
  /**
   * Admits these extra people to THIS client only, although they are not in
   * AUTH_ALLOWED_EMAILS: users of a single app. They can sign in here and nowhere else: every other client's
   * allowlist (authorize, token issuance) still refuses them, and a magic link is only sent
   * to them when the sign-in started from a client that lists them. Must not repeat a
   * globally allowed address.
   */
  extraAllowedEmails?: string[];
  /** Allowed scopes. Default: openid profile email offline_access. */
  scopes?: string[];
  /**
   * Protected resources (RFC 8707 `resource` values, configured resource identifiers) this client may
   * request access tokens for. Requesting any other resource fails with invalid_target.
   */
  resources?: string[];
  /** Set false to disable the client without deleting it. Default true. */
  enabled?: boolean;
  /** Free-form note for humans (which repo/service uses it). */
  notes?: string;
}

export const DEFAULT_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
] as const;

/**
 * A protected resource (API) that accepts access tokens from this service.
 *
 * An authorize/token request with `resource=<identifier>` gets a JWT access token (RS256,
 * signed with the JWKS at /api/auth/jwks) with `aud` = the identifier (plus the userinfo
 * endpoint when `openid` is requested), which the API verifies itself. Requests without a
 * resource keep getting opaque access tokens. Only clients listing the resource in
 * `resources` may request it.
 */
export interface ResourceConfig {
  /** The RFC 8707 `resource` value and the token's `aud`. Absolute https URL. */
  identifier: string;
  name: string;
  /** Access-token lifetime in seconds for this resource. */
  accessTokenTtl: number;
  notes?: string;
}

/** Parses AUTH_TAILNET_SUFFIX: comma-separated, bare suffixes (no leading dot), with no implicit suffix. */
export function tailnetSuffixes(raw: string | undefined): string[] {
  const list = (raw ?? "")
    .split(",")
    .map((v) => v.trim().replace(/^\.+/, "").toLowerCase())
    .filter(Boolean);
  return [...new Set(list)];
}

function mirrorUris(
  uris: readonly string[],
  hosts: readonly string[],
): string[] {
  const primary = uris
    .map((u) => new URL(u))
    .find((u) => u.protocol === "https:")?.host;
  if (primary === undefined || primary === "") return [];
  return uris.flatMap((u) => {
    const url = new URL(u);
    return url.protocol === "https:" && url.host === primary
      ? hosts.map((h) => `https://${h}${url.pathname}${url.search}`)
      : [];
  });
}

/**
 * Adds, for every client in `nodes`, the same callback paths on `https://<node>.<suffix>` next to
 * the existing ones. The paths are taken from the client's PRIMARY host (the host of its first
 * https redirect URI), so loopback and legacy-host entries are not copied. Throws on a node entry
 * for a client that does not exist, so a stale map fails the boot instead of silently doing nothing.
 */
export function withTailnetUris(
  list: readonly ClientConfig[],
  suffixes: readonly string[],
  nodes: Readonly<Record<string, readonly string[]>>,
): ClientConfig[] {
  const ids = new Set(list.map((c) => c.id));
  for (const id of Object.keys(nodes))
    if (!ids.has(id))
      throw new Error(`TAILNET_NODES lists unknown client "${id}"`);
  return list.map((c) => {
    const labels = nodes[c.id];
    if (labels === undefined || labels.length === 0) return c;
    const hosts = labels.flatMap((l) => suffixes.map((s) => `${l}.${s}`));
    const merge = (existing: readonly string[]) => [
      ...new Set([...existing, ...mirrorUris(existing, hosts)]),
    ];
    return {
      ...c,
      redirectUris: merge(c.redirectUris),
      postLogoutRedirectUris:
        c.postLogoutRedirectUris === undefined
          ? undefined
          : merge(c.postLogoutRedirectUris),
    };
  });
}

// ---------------------------------------------------------------------------

const ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * Mailbox of an address: lower-cased, and for Gmail the dots and +tag in the local part are
 * dropped (googlemail.com = gmail.com). Only used to map a Google profile of an allowed Gmail
 * mailbox to its allowlisted spelling; never for allowlist checks, storage or delivery.
 */
export function mailboxKey(email: string): string {
  const e = normalizeEmail(email);
  const at = e.lastIndexOf("@");
  if (at < 0) return e;
  const local = e.slice(0, at);
  const domain = e.slice(at + 1);
  if (domain !== "gmail.com" && domain !== "googlemail.com") return e;
  return `${(local.split("+")[0] ?? "").replace(/\./g, "")}@gmail.com`;
}

/** Allowlist check: exact match on the normalized address. */
export function emailAllowed(
  email: string | null | undefined,
  list: readonly string[],
): boolean {
  if (!email) return false;
  const e = normalizeEmail(email);
  return list.some((x) => normalizeEmail(x) === e);
}

/** Env var holding a confidential client's secret, e.g. "my-app" -> CLIENT_SECRET_MY_APP. */
export function secretEnvName(id: string): string {
  return `CLIENT_SECRET_${id.toUpperCase().replace(/-/g, "_")}`;
}

export function validateRedirectUri(uri: string): string | null {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return `not an absolute URL: ${uri}`;
  }
  if (uri !== uri.trim() || /[\s*\\]/.test(uri))
    return "redirect URI must not contain whitespace, wildcards, or backslashes";
  if (u.hash || uri.includes("#")) return `fragment not allowed: ${uri}`;
  if (u.username || u.password) return `credentials not allowed: ${uri}`;
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:" && LOOPBACK.has(u.hostname)) return null;
  return `must be https (or http on localhost): ${uri}`;
}

/** Runtime check of the `type` field: registry JSON is only checked to be a string. */
const isClientType = (t: string) => t === "public" || t === "confidential";

function clientErrors(
  c: ClientConfig,
  seen: ReadonlySet<string>,
  globalAllowed: readonly string[],
  resources: readonly ResourceConfig[],
): string[] {
  const errors: string[] = [];
  const where = `client "${c.id}"`;
  if (!ID_RE.test(c.id)) errors.push(`${where}: id must match ${ID_RE}`);
  if (seen.has(c.id)) errors.push(`${where}: duplicate id`);
  if (c.name.trim() === "") errors.push(`${where}: name is required`);
  if (!isClientType(c.type))
    errors.push(`${where}: type must be public|confidential`);
  if (c.redirectUris.length === 0)
    errors.push(`${where}: at least one redirect URI is required`);
  for (const uri of [...c.redirectUris, ...(c.postLogoutRedirectUris ?? [])]) {
    const e = validateRedirectUri(uri);
    if (e) errors.push(`${where}: ${e}`);
  }
  for (const email of c.allowedEmails ?? []) {
    if (!emailAllowed(email, globalAllowed)) {
      errors.push(
        `${where}: ${email} is not in AUTH_ALLOWED_EMAILS (per-client lists can only narrow)`,
      );
    }
  }
  for (const email of c.extraAllowedEmails ?? []) {
    if (!EMAIL_RE.test(email.trim()))
      errors.push(`${where}: extraAllowedEmails entry is not an email address`);
    else if (emailAllowed(email, globalAllowed)) {
      errors.push(
        `${where}: an extraAllowedEmails entry is already globally allowed (use allowedEmails)`,
      );
    }
  }
  for (const s of c.scopes ?? []) {
    if (!(DEFAULT_SCOPES as readonly string[]).includes(s))
      errors.push(`${where}: unsupported scope ${s}`);
  }
  for (const r of c.resources ?? []) {
    if (!resources.some((x) => x.identifier === r))
      errors.push(`${where}: resource ${r} is not configured`);
  }
  return errors;
}

function resourceErrors(
  r: ResourceConfig,
  seen: ReadonlySet<string>,
): string[] {
  const errors: string[] = [];
  const where = `resource "${r.identifier}"`;
  if (seen.has(r.identifier))
    errors.push(`${where}: duplicate identifier`);
  const u = URL.parse(r.identifier);
  if (u?.protocol !== "https:" || u.hash !== "" || r.identifier.includes("#"))
    errors.push(
      `${where}: identifier must be an absolute https URL without a fragment`,
    );
  if (r.name.trim() === "") errors.push(`${where}: name is required`);
  if (
    !Number.isInteger(r.accessTokenTtl) ||
    r.accessTokenTtl < 60 ||
    r.accessTokenTtl > 3600
  )
    errors.push(`${where}: accessTokenTtl must be 60..3600 seconds`);
  return errors;
}

/** Throws with every problem found. Called before database synchronization. */
export function validateClients(
  list: readonly ClientConfig[],
  globalAllowed: readonly string[],
  resources: readonly ResourceConfig[],
): void {
  const errors: string[] = [];
  if (
    globalAllowed.length === 0 ||
    globalAllowed.some((email) => !EMAIL_RE.test(email.trim()))
  ) {
    errors.push(
      "AUTH_ALLOWED_EMAILS must list at least one valid email address",
    );
  }
  const seen = new Set<string>();
  for (const c of list) {
    errors.push(...clientErrors(c, seen, globalAllowed, resources));
    seen.add(c.id);
  }
  const seenResources = new Set<string>();
  for (const r of resources) {
    errors.push(...resourceErrors(r, seenResources));
    seenResources.add(r.identifier);
  }
  if (errors.length)
    throw new Error(`Invalid client config:\n- ${errors.join("\n- ")}`);
}

/** Effective allowlist for a client (normalized): the (narrowed) global list plus its extras. */
export function clientAllowedEmails(
  c: ClientConfig,
  globalAllowed: readonly string[],
): string[] {
  const global = globalAllowed.map(normalizeEmail);
  const base = c.allowedEmails
    ? c.allowedEmails.map(normalizeEmail).filter((e) => emailAllowed(e, global))
    : global;
  const extra = (c.extraAllowedEmails ?? [])
    .map(normalizeEmail)
    .filter((e) => !base.includes(e));
  return [...base, ...extra];
}

/** Enabled clients that admit this address through `extraAllowedEmails`. */
export function clientsAdmittingExtra(
  email: string | null | undefined,
  list: readonly ClientConfig[],
): ClientConfig[] {
  if (!email) return [];
  return list.filter(
    (c) =>
      c.enabled !== false &&
      c.extraAllowedEmails?.length &&
      emailAllowed(email, c.extraAllowedEmails),
  );
}

/**
 * May this address hold a session at the auth service at all? Globally allowed people, plus
 * people some enabled client admits as an extra (who are then limited to that client by the
 * per-client allowlist checks).
 */
export function emailAllowedAnywhere(
  email: string | null | undefined,
  globalAllowed: readonly string[],
  list: readonly ClientConfig[],
): boolean {
  return (
    emailAllowed(email, globalAllowed) ||
    clientsAdmittingExtra(email, list).length > 0
  );
}
