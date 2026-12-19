import { normalizeEmail, tailnetSuffixes, validateClients, withTailnetUris, type ClientConfig, type ResourceConfig } from "./clients";

function object(value: unknown, path: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${path} must be an object`);
  return value as Record<string, unknown>;
}

function fields(value: unknown, path: string, shape: Record<string, [string, boolean?]>) {
  const row = object(value, path);
  for (const key of Object.keys(row)) {
    if (!Object.hasOwn(shape, key)) throw new Error(`${path} has an unknown field`);
  }
  for (const [key, [type, optional]] of Object.entries(shape)) {
    const v = row[key];
    if (v === undefined && optional) continue;
    const valid = type === "strings" ? Array.isArray(v) && v.every((item) => typeof item === "string") : typeof v === type;
    if (!valid) throw new Error(`${path}.${key} must be ${type === "strings" ? "an array of strings" : `a ${type}`}`);
  }
  return row;
}

const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function loadRegistry(env: Record<string, string | undefined>) {
  let raw: unknown;
  try {
    raw = JSON.parse(env.AUTH_CLIENTS_JSON ?? "");
  } catch {
    throw new Error("AUTH_CLIENTS_JSON must contain a JSON object");
  }
  const config = object(raw, "AUTH_CLIENTS_JSON");
  if (Object.keys(config).some((key) => !["clients", "resources", "tailnetNodes"].includes(key))) {
    throw new Error("AUTH_CLIENTS_JSON has an unknown top-level field");
  }
  if (!Array.isArray(config.clients) || config.clients.length === 0) throw new Error("AUTH_CLIENTS_JSON.clients must be a nonempty array");
  if (config.resources !== undefined && !Array.isArray(config.resources)) throw new Error("AUTH_CLIENTS_JSON.resources must be an array");
  const clients = config.clients.map((row, i) => fields(row, `clients[${i}]`, {
    id: ["string"], name: ["string"], type: ["string"], redirectUris: ["strings"],
    postLogoutRedirectUris: ["strings", true], allowedEmails: ["strings", true],
    extraAllowedEmails: ["strings", true], scopes: ["strings", true], resources: ["strings", true],
    enabled: ["boolean", true], notes: ["string", true],
  }) as unknown as ClientConfig);
  const resources = (config.resources ?? []).map((row, i) => fields(row, `resources[${i}]`, {
    identifier: ["string"], name: ["string"], accessTokenTtl: ["number"], notes: ["string", true],
  }) as unknown as ResourceConfig);
  const globalAllowed = [...new Set((env.AUTH_ALLOWED_EMAILS ?? "").split(",").map(normalizeEmail).filter(Boolean))];
  validateClients(clients, globalAllowed, resources);

  const nodes: Record<string, string[]> = Object.create(null);
  for (const [id, labels] of Object.entries(object(config.tailnetNodes === undefined ? {} : config.tailnetNodes, "tailnetNodes"))) {
    if (!Array.isArray(labels) || labels.length === 0 || labels.some((v) => typeof v !== "string" || !dnsLabel.test(v))) {
      throw new Error("tailnetNodes must map client IDs to nonempty lists of DNS labels");
    }
    nodes[id] = labels;
  }
  const suffixes = tailnetSuffixes(env.AUTH_TAILNET_SUFFIX);
  if (Object.keys(nodes).length && !suffixes.length) throw new Error("AUTH_TAILNET_SUFFIX is required with tailnetNodes");
  if (suffixes.some((s) => s.length > 189 || !s.includes(".") || s.split(".").some((l) => !dnsLabel.test(l)))) {
    throw new Error("AUTH_TAILNET_SUFFIX must list valid DNS suffixes");
  }
  const effectiveClients = withTailnetUris(clients, suffixes, nodes);
  validateClients(effectiveClients, globalAllowed, resources);
  return { clients: effectiveClients, globalAllowed, resources };
}
