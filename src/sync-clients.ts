import { hashClientSecret, type Auth } from "./auth";
import {
  DEFAULT_SCOPES,
  clientAllowedEmails,
  secretEnvName,
  type ClientConfig,
  type ResourceConfig,
} from "./clients";

export interface SyncResult {
  upserted: string[];
  disabled: string[];
  warnings: string[];
}

/**
 * Make the oauthClient table match the registry. Idempotent: safe on every boot.
 * Clients missing from the registry are disabled (never deleted, so ids are never reused by accident).
 */
export async function syncClients(
  auth: Auth,
  list: readonly ClientConfig[],
  env: Record<string, string | undefined>,
  globalAllowed: readonly string[],
  resources: readonly ResourceConfig[],
): Promise<SyncResult> {
  const ctx = await auth.$context;
  const adapter = ctx.adapter;
  const result: SyncResult = { upserted: [], disabled: [], warnings: [] };
  const now = new Date();

  for (const c of list) {
    let clientSecret: string | null = null;
    let disabled = c.enabled === false;
    if (c.type === "confidential") {
      const envName = secretEnvName(c.id);
      const secret = env[envName];
      if (secret === undefined || secret.length < 32) {
        result.warnings.push(
          `${c.id}: ${envName} missing or shorter than 32 chars; client disabled`,
        );
        disabled = true;
      } else {
        clientSecret = hashClientSecret(secret);
      }
    }
    const data: Record<string, unknown> = {
      clientId: c.id,
      clientSecret,
      disabled,
      skipConsent: true, // first-party apps only
      enableEndSession: true,
      subjectType: "public",
      scopes: c.scopes ?? [...DEFAULT_SCOPES],
      name: c.name,
      redirectUris: c.redirectUris,
      postLogoutRedirectUris: c.postLogoutRedirectUris ?? [],
      tokenEndpointAuthMethod:
        c.type === "public" ? "none" : "client_secret_basic",
      grantTypes: ["authorization_code", "refresh_token"],
      responseTypes: ["code"],
      applicationType: "web",
      requirePKCE: true,
      metadata: JSON.stringify({
        managedBy: "clients.ts",
        allowedEmails: clientAllowedEmails(c, globalAllowed),
      }),
      updatedAt: now,
    };
    const existing = await adapter.findOne<{ id: string }>({
      model: "oauthClient",
      where: [{ field: "clientId", value: c.id }],
    });
    if (existing !== null) {
      await adapter.update({
        model: "oauthClient",
        where: [{ field: "clientId", value: c.id }],
        update: data,
      });
    } else {
      await adapter.create({
        model: "oauthClient",
        data: { ...data, createdAt: now },
      });
    }
    result.upserted.push(c.id);
  }

  // Protected resources (oauthResource), exactly as listed in the registry. The
  // oauth-provider plugin seeds the same rows from its `resources` option, but its init-time
  // seed can run before the migrations above created the table (then it only retries lazily on
  // the first token request), and the client links below need the rows now. Resources removed
  // from the file are disabled (no new tokens), never deleted.
  for (const r of resources) {
    const data = {
      name: r.name,
      accessTokenTtl: r.accessTokenTtl,
      disabled: false,
      updatedAt: now,
    };
    const existing = await adapter.findOne({
      model: "oauthResource",
      where: [{ field: "identifier", value: r.identifier }],
    });
    if (existing !== null) {
      await adapter.update({
        model: "oauthResource",
        where: [{ field: "identifier", value: r.identifier }],
        update: data,
      });
    } else {
      await adapter.create({
        model: "oauthResource",
        data: {
          ...data,
          identifier: r.identifier,
          policyVersion: 1,
          createdAt: now,
        },
      });
    }
  }
  const allResources = await adapter.findMany<{
    identifier: string;
    disabled?: boolean;
  }>({ model: "oauthResource" });
  for (const row of allResources) {
    if (
      !resources.some((r) => r.identifier === row.identifier) &&
      row.disabled !== true
    ) {
      await adapter.update({
        model: "oauthResource",
        where: [{ field: "identifier", value: row.identifier }],
        update: { disabled: true, updatedAt: now },
      });
    }
  }

  // Client -> resource links (oauthClientResource), exactly as listed in the registry. Links are
  // access grants, not data: stale ones are removed so dropping a resource from a client
  // revokes new tokens for it.
  const known = new Set(resources.map((r) => r.identifier));
  for (const c of list) {
    const want = new Set((c.resources ?? []).filter((r) => known.has(r)));
    const have = await adapter.findMany<{ id: string; resourceId: string }>({
      model: "oauthClientResource",
      where: [{ field: "clientId", value: c.id }],
    });
    for (const link of have) {
      if (!want.has(link.resourceId)) {
        await adapter.delete({
          model: "oauthClientResource",
          where: [{ field: "id", value: link.id }],
        });
      }
    }
    for (const r of want) {
      if (have.some((l) => l.resourceId === r)) continue;
      await adapter.create({
        model: "oauthClientResource",
        data: { clientId: c.id, resourceId: r, createdAt: now },
      });
    }
  }

  const ids = new Set(list.map((c) => c.id));
  const all = await adapter.findMany<{ clientId: string; disabled?: boolean }>({
    model: "oauthClient",
  });
  for (const row of all) {
    if (!ids.has(row.clientId) && row.disabled !== true) {
      await adapter.update({
        model: "oauthClient",
        where: [{ field: "clientId", value: row.clientId }],
        update: { disabled: true, updatedAt: now },
      });
      result.disabled.push(row.clientId);
    }
  }
  return result;
}
