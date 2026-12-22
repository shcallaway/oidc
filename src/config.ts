import { loadRegistry } from "./registry";

export interface Config {
  publicUrl: string;
  legacyOrigin: string | null;
  brand: { name: string; host: string; signInHint: string };
  registry: ReturnType<typeof loadRegistry>;
  databaseUrl: string;
  secret: string;
  google: { clientId: string; clientSecret: string } | null;
  email: {
    transport: "resend" | "memory" | "console" | "disabled";
    resendApiKey?: string | undefined;
    from: string;
  };
  jwksRotationDays: number;
  /** Production = https public URL. Controls secure cookies and the debug page. */
  production: boolean;
  commit: string;
  env: Record<string, string | undefined>;
}

/** Values like "", "PLACEHOLDER", "PLACEHOLDER_xyz", "changeme" count as unset. */
export function isConfigured(v: string | undefined): v is string {
  const s = v?.trim();
  if (s === undefined || s === "") return false;
  return !/^(placeholder|changeme|todo|unset|none)/i.test(s);
}

type Env = Record<string, string | undefined>;

/** Trimmed value, or undefined when unset or blank. */
function nonEmpty(v: string | undefined): string | undefined {
  const s = v?.trim();
  return s === undefined || s === "" ? undefined : s;
}

function parsePublicUrl(env: Env): { publicUrl: string; issuer: URL } {
  const publicUrl = (env.PUBLIC_URL ?? "").trim().replace(/\/+$/, "");
  const issuer = URL.parse(publicUrl);
  if (
    !issuer ||
    issuer.origin !== publicUrl ||
    (issuer.protocol !== "https:" &&
      !(
        issuer.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(issuer.hostname)
      ))
  ) {
    throw new Error(
      "PUBLIC_URL must be a canonical HTTPS origin (HTTP permitted on loopback)",
    );
  }
  return { publicUrl, issuer };
}

function parseLegacyOrigin(env: Env, issuer: URL): string | null {
  const legacyOrigin = (env.AUTH_LEGACY_ORIGIN ?? "")
    .trim()
    .replace(/\/+$/, "");
  if (legacyOrigin === "") return null;
  const legacy = URL.parse(legacyOrigin);
  if (
    !legacy ||
    legacy.protocol !== "https:" ||
    legacy.origin !== legacyOrigin ||
    legacy.host === issuer.host
  ) {
    throw new Error(
      "AUTH_LEGACY_ORIGIN must be a different canonical HTTPS origin",
    );
  }
  return legacyOrigin;
}

function parseGoogle(env: Env): Config["google"] {
  const { GOOGLE_CLIENT_ID: clientId, GOOGLE_CLIENT_SECRET: clientSecret } =
    env;
  return isConfigured(clientId) && isConfigured(clientSecret)
    ? { clientId, clientSecret }
    : null;
}

function parseTransport(env: Env, issuer: URL): Config["email"]["transport"] {
  const transportEnv = env.EMAIL_TRANSPORT;
  if (transportEnv === "console" && issuer.protocol !== "http:") {
    throw new Error("EMAIL_TRANSPORT=console requires a local HTTP issuer");
  }
  if (transportEnv === "memory" || transportEnv === "console")
    return transportEnv;
  return isConfigured(env.RESEND_API_KEY) && isConfigured(env.AUTH_EMAIL_FROM)
    ? "resend"
    : "disabled";
}

export function loadConfig(env: Env = process.env): Config {
  const { publicUrl, issuer } = parsePublicUrl(env);
  const legacyOrigin = parseLegacyOrigin(env, issuer);
  const name = nonEmpty(env.AUTH_BRAND) ?? "Sign in";
  const databaseUrl = env.DATABASE_URL ?? "";
  if (databaseUrl === "") throw new Error("DATABASE_URL is required");
  const secret = env.BETTER_AUTH_SECRET ?? "";
  if (secret.length < 32)
    throw new Error("BETTER_AUTH_SECRET must be at least 32 characters");
  const google = parseGoogle(env);
  const transport = parseTransport(env, issuer);
  const rotationDays = Number(env.JWKS_ROTATION_DAYS ?? 90);
  return {
    publicUrl,
    legacyOrigin,
    brand: {
      name,
      host: issuer.host,
      signInHint: nonEmpty(env.AUTH_SIGN_IN_HINT) ?? "Use an allowed account.",
    },
    registry: loadRegistry(env),
    databaseUrl,
    secret,
    google,
    email: {
      transport,
      resendApiKey: transport === "resend" ? env.RESEND_API_KEY : undefined,
      from: nonEmpty(env.AUTH_EMAIL_FROM) ?? `${name} <login@localhost>`,
    },
    jwksRotationDays:
      Number.isNaN(rotationDays) || rotationDays === 0 ? 90 : rotationDays,
    production: publicUrl.startsWith("https://"),
    commit: (env.RAILWAY_GIT_COMMIT_SHA ?? env.GIT_SHA ?? "dev").slice(0, 12),
    env,
  };
}
