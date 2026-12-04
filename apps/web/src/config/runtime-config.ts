export const RUNTIME_CONFIG_PATH = "/runtime-config.json";
const MAX_CONFIG_BYTES = 16 * 1024;

const CONFIG_KEYS = [
  "environment",
  "apiBaseUrl",
  "supabaseUrl",
  "supabasePublishableKey",
] as const;

const ENVIRONMENTS = ["local", "test", "staging", "production"] as const;

export type DeploymentEnvironment = (typeof ENVIRONMENTS)[number];

export interface RuntimeConfig {
  readonly environment: DeploymentEnvironment;
  readonly apiBaseUrl: string;
  readonly supabaseUrl: string;
  readonly supabasePublishableKey: string;
}

export class RuntimeConfigError extends Error {
  readonly code:
    | "fetch_failed"
    | "invalid_content_type"
    | "payload_too_large"
    | "invalid_json"
    | "invalid_schema";

  constructor(code: RuntimeConfigError["code"], message: string) {
    super(message);
    this.name = "RuntimeConfigError";
    this.code = code;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertExactKeys(value: Record<string, unknown>): void {
  const allowed = new Set<string>(CONFIG_KEYS);
  const unknownKeys = Object.keys(value).filter((key) => !allowed.has(key));

  if (unknownKeys.length > 0) {
    throw new RuntimeConfigError(
      "invalid_schema",
      `Runtime configuration contains disallowed fields: ${unknownKeys.join(", ")}`,
    );
  }

  const missingKeys = CONFIG_KEYS.filter((key) => !(key in value));
  if (missingKeys.length > 0) {
    throw new RuntimeConfigError(
      "invalid_schema",
      `Runtime configuration is missing required fields: ${missingKeys.join(", ")}`,
    );
  }
}

function parseHttpUrl(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    throw new RuntimeConfigError("invalid_schema", `${field} must be a valid URL.`);
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new RuntimeConfigError("invalid_schema", `${field} must be a valid URL.`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new RuntimeConfigError("invalid_schema", `${field} only accepts HTTP(S) URLs.`);
  }

  if (parsed.username || parsed.password) {
    throw new RuntimeConfigError("invalid_schema", `${field} must not contain credentials.`);
  }

  return parsed.toString().replace(/\/$/, "");
}

function decodeJwtPayload(value: string): Record<string, unknown> | undefined {
  const segments = value.split(".");
  const payload = segments[1];
  if (segments.length !== 3 || payload === undefined || typeof globalThis.atob !== "function") {
    return undefined;
  }

  try {
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    const parsed: unknown = JSON.parse(globalThis.atob(padded));
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function parsePublishableKey(
  value: unknown,
  environment: DeploymentEnvironment,
): string {
  if (typeof value !== "string" || value.length < 20 || value.length > 4096) {
    throw new RuntimeConfigError(
      "invalid_schema",
      "supabasePublishableKey must be a valid publishable or anon key.",
    );
  }

  const normalized = value.toLowerCase();
  const jwtPayload = decodeJwtPayload(value);
  if (
    normalized.includes("service_role") ||
    normalized.includes("service-role") ||
    jwtPayload?.role === "service_role"
  ) {
    throw new RuntimeConfigError(
      "invalid_schema",
      "Service-role keys are forbidden in browser configuration.",
    );
  }

  const isModernPublishableKey = value.startsWith("sb_publishable_");
  const isLegacyAnonJwt = jwtPayload?.role === "anon";
  const isLocalFixture =
    (environment === "local" || environment === "test") &&
    value.startsWith("local-publishable-");
  if (!isModernPublishableKey && !isLegacyAnonJwt && !isLocalFixture) {
    throw new RuntimeConfigError(
      "invalid_schema",
      "Only Supabase publishable or legacy anon keys are accepted.",
    );
  }

  return value;
}

export function parseRuntimeConfig(value: unknown): RuntimeConfig {
  if (!isRecord(value)) {
    throw new RuntimeConfigError("invalid_schema", "Runtime configuration must be an object.");
  }

  assertExactKeys(value);

  if (
    typeof value.environment !== "string" ||
    !ENVIRONMENTS.includes(value.environment as DeploymentEnvironment)
  ) {
    throw new RuntimeConfigError("invalid_schema", "Unsupported environment value.");
  }

  const config: RuntimeConfig = Object.freeze({
    environment: value.environment as DeploymentEnvironment,
    apiBaseUrl: parseHttpUrl(value.apiBaseUrl, "apiBaseUrl"),
    supabaseUrl: parseHttpUrl(value.supabaseUrl, "supabaseUrl"),
    supabasePublishableKey: parsePublishableKey(
      value.supabasePublishableKey,
      value.environment as DeploymentEnvironment,
    ),
  });

  if (config.environment === "production") {
    if (!config.apiBaseUrl.startsWith("https://") || !config.supabaseUrl.startsWith("https://")) {
      throw new RuntimeConfigError(
        "invalid_schema",
        "Production runtime configuration URLs must use HTTPS.",
      );
    }
  }

  return config;
}

export async function loadRuntimeConfig(
  fetcher: typeof fetch = globalThis.fetch,
): Promise<RuntimeConfig> {
  let response: Response;
  try {
    response = await fetcher(RUNTIME_CONFIG_PATH, {
      cache: "no-store",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      redirect: "error",
    });
  } catch {
    throw new RuntimeConfigError("fetch_failed", "Failed to load runtime configuration.");
  }

  if (!response.ok) {
    throw new RuntimeConfigError(
      "fetch_failed",
      `Failed to load runtime configuration (HTTP ${response.status}).`,
    );
  }

  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  if (!contentType.includes("application/json")) {
    throw new RuntimeConfigError(
      "invalid_content_type",
      "Runtime configuration must be served with a JSON content type.",
    );
  }

  const declaredLength = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_CONFIG_BYTES) {
    throw new RuntimeConfigError("payload_too_large", "Runtime configuration exceeds maximum size.");
  }

  const raw = await response.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_CONFIG_BYTES) {
    throw new RuntimeConfigError("payload_too_large", "Runtime configuration exceeds maximum size.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new RuntimeConfigError("invalid_json", "Runtime configuration is not valid JSON.");
  }

  return parseRuntimeConfig(parsed);
}

