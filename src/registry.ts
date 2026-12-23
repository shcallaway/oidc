import {
  normalizeEmail,
  tailnetSuffixes,
  validateClients,
  withTailnetUris,
  type ClientConfig,
  type ResourceConfig,
} from "./clients";

type Row = Record<string, unknown>;

function object(value: unknown, path: string): Row {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${path} must be an object`);
  return Object.fromEntries(Object.entries(value));
}

/** An object whose keys are all in `allowed`. */
function knownFields(
  value: unknown,
  path: string,
  allowed: readonly string[],
): Row {
  const row = object(value, path);
  for (const key of Object.keys(row)) {
    if (!allowed.includes(key)) throw new Error(`${path} has an unknown field`);
  }
  return row;
}

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((item) => typeof item === "string");

function str(row: Row, path: string, key: string): string {
  const v = row[key];
  if (typeof v !== "string")
    throw new TypeError(`${path}.${key} must be a string`);
  return v;
}

function optStr(row: Row, path: string, key: string): string | undefined {
  return row[key] === undefined ? undefined : str(row, path, key);
}

function strings(row: Row, path: string, key: string): string[] {
  const v = row[key];
  if (!isStrings(v))
    throw new Error(`${path}.${key} must be an array of strings`);
  return v;
}

function optStrings(row: Row, path: string, key: string): string[] | undefined {
  return row[key] === undefined ? undefined : strings(row, path, key);
}

function optBool(row: Row, path: string, key: string): boolean | undefined {
  const v = row[key];
  if (v === undefined) return undefined;
  if (typeof v !== "boolean")
    throw new TypeError(`${path}.${key} must be a boolean`);
  return v;
}

function num(row: Row, path: string, key: string): number {
  const v = row[key];
  if (typeof v !== "number")
    throw new TypeError(`${path}.${key} must be a number`);
  return v;
}

const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function parseRegistry(
  raw: string,
  source: string,
  allowedKeys: readonly string[],
) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${source} must contain a JSON object`);
  }
  const config = object(parsed, source);
  if (Object.keys(config).some((key) => !allowedKeys.includes(key))) {
    throw new Error(`${source} has an unknown top-level field`);
  }
  return config;
}

const CLIENT_FIELDS = [
  "id",
  "name",
  "type",
  "redirectUris",
  "postLogoutRedirectUris",
  "allowedEmails",
  "extraAllowedEmails",
  "scopes",
  "resources",
  "enabled",
  "notes",
] as const;

const RESOURCE_FIELDS = [
  "identifier",
  "name",
  "accessTokenTtl",
  "notes",
] as const;

function parseClients(
  value: unknown,
  source: string,
  requireNonempty = false,
): ClientConfig[] {
  if (!Array.isArray(value) || (requireNonempty && value.length === 0)) {
    throw new Error(
      `${source}.clients must be ${requireNonempty ? "a nonempty" : "an"} array`,
    );
  }
  return value.map((raw: unknown, i): ClientConfig => {
    const path = `${source}.clients[${i}]`;
    const row = knownFields(raw, path, CLIENT_FIELDS);
    const id = str(row, path, "id");
    const name = str(row, path, "name");
    const type = str(row, path, "type");
    if (type !== "public" && type !== "confidential")
      throw new Error(`${path}.type must be public|confidential`);
    return {
      id,
      name,
      type,
      redirectUris: strings(row, path, "redirectUris"),
      postLogoutRedirectUris: optStrings(row, path, "postLogoutRedirectUris"),
      allowedEmails: optStrings(row, path, "allowedEmails"),
      extraAllowedEmails: optStrings(row, path, "extraAllowedEmails"),
      scopes: optStrings(row, path, "scopes"),
      resources: optStrings(row, path, "resources"),
      enabled: optBool(row, path, "enabled"),
      notes: optStr(row, path, "notes"),
    };
  });
}

export function loadRegistry(env: Record<string, string | undefined>) {
  const config = parseRegistry(
    env.AUTH_CLIENTS_JSON ?? "",
    "AUTH_CLIENTS_JSON",
    ["clients", "resources", "tailnetNodes"],
  );
  const clients = parseClients(config.clients, "AUTH_CLIENTS_JSON", true);
  // Additive sources: AUTH_CLIENTS_EXTRA_JSON and any AUTH_CLIENTS_EXTRA_JSON_<NAME>,
  // so one app can add a client without reading or rewriting another's entry.
  const extraSources = Object.keys(env)
    .filter(
      (key) =>
        key === "AUTH_CLIENTS_EXTRA_JSON" ||
        key.startsWith("AUTH_CLIENTS_EXTRA_JSON_"),
    )
    .toSorted();
  for (const source of extraSources) {
    const raw = env[source];
    if (raw === undefined) continue;
    const extra = parseRegistry(raw, source, ["clients"]);
    clients.push(...parseClients(extra.clients, source));
  }
  if (config.resources !== undefined && !Array.isArray(config.resources))
    throw new Error("AUTH_CLIENTS_JSON.resources must be an array");
  const rawResources: unknown[] = config.resources ?? [];
  const resources = rawResources.map((raw, i): ResourceConfig => {
    const path = `resources[${i}]`;
    const row = knownFields(raw, path, RESOURCE_FIELDS);
    return {
      identifier: str(row, path, "identifier"),
      name: str(row, path, "name"),
      accessTokenTtl: num(row, path, "accessTokenTtl"),
      notes: optStr(row, path, "notes"),
    };
  });
  const globalAllowed = [
    ...new Set(
      (env.AUTH_ALLOWED_EMAILS ?? "")
        .split(",")
        .map(normalizeEmail)
        .filter((e) => e !== ""),
    ),
  ];
  validateClients(clients, globalAllowed, resources);

  const nodes = new Map<string, string[]>();
  const tailnetNodes = object(config.tailnetNodes ?? {}, "tailnetNodes");
  for (const id of Object.keys(tailnetNodes)) {
    const labels = tailnetNodes[id];
    if (
      !Array.isArray(labels) ||
      labels.length === 0 ||
      !labels.every(
        (v): v is string => typeof v === "string" && dnsLabel.test(v),
      )
    ) {
      throw new Error(
        "tailnetNodes must map client IDs to nonempty lists of DNS labels",
      );
    }
    nodes.set(id, labels);
  }
  const suffixes = tailnetSuffixes(env.AUTH_TAILNET_SUFFIX);
  if (nodes.size > 0 && suffixes.length === 0)
    throw new Error("AUTH_TAILNET_SUFFIX is required with tailnetNodes");
  if (
    suffixes.some(
      (s) =>
        s.length > 189 ||
        !s.includes(".") ||
        s.split(".").some((l) => !dnsLabel.test(l)),
    )
  ) {
    throw new Error("AUTH_TAILNET_SUFFIX must list valid DNS suffixes");
  }
  const effectiveClients = withTailnetUris(clients, suffixes, nodes);
  validateClients(effectiveClients, globalAllowed, resources);
  return { clients: effectiveClients, globalAllowed, resources };
}
