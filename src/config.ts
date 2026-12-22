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
    resendApiKey?: string;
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
  if (!v) return false;
  const s = v.trim();
  if (!s) return false;
  return !/^(placeholder|changeme|todo|unset|none)/i.test(s);
}

export function loadConfig(
  env: Record<string, string | undefined> = process.env,
): Config {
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
  const legacyOrigin = (env.AUTH_LEGACY_ORIGIN ?? "")
    .trim()
    .replace(/\/+$/, "");
  if (legacyOrigin) {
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
  }
  const name = env.AUTH_BRAND?.trim() || "Sign in";
  const databaseUrl = env.DATABASE_URL ?? "";
  if (!databaseUrl) throw new Error("DATABASE_URL is required");
  const secret = env.BETTER_AUTH_SECRET ?? "";
  if (secret.length < 32)
    throw new Error("BETTER_AUTH_SECRET must be at least 32 characters");
  const google =
    isConfigured(env.GOOGLE_CLIENT_ID) && isConfigured(env.GOOGLE_CLIENT_SECRET)
      ? {
          clientId: env.GOOGLE_CLIENT_ID,
          clientSecret: env.GOOGLE_CLIENT_SECRET,
        }
      : null;
  const transportEnv = env.EMAIL_TRANSPORT;
  if (transportEnv === "console" && issuer.protocol !== "http:") {
    throw new Error("EMAIL_TRANSPORT=console requires a local HTTP issuer");
  }
  const transport: Config["email"]["transport"] =
    transportEnv === "memory" || transportEnv === "console"
      ? transportEnv
      : isConfigured(env.RESEND_API_KEY) && isConfigured(env.AUTH_EMAIL_FROM)
        ? "resend"
        : "disabled";
  return {
    publicUrl,
    legacyOrigin: legacyOrigin || null,
    brand: {
      name,
      host: issuer.host,
      signInHint: env.AUTH_SIGN_IN_HINT?.trim() || "Use an allowed account.",
    },
    registry: loadRegistry(env),
    databaseUrl,
    secret,
    google,
    email: {
      transport,
      resendApiKey: transport === "resend" ? env.RESEND_API_KEY : undefined,
      from: env.AUTH_EMAIL_FROM?.trim() || `${name} <login@localhost>`,
    },
    jwksRotationDays: Number(env.JWKS_ROTATION_DAYS ?? 90) || 90,
    production: publicUrl.startsWith("https://"),
    commit: (env.RAILWAY_GIT_COMMIT_SHA ?? env.GIT_SHA ?? "dev").slice(0, 12),
    env,
  };
}
