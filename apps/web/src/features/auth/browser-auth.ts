import { routeManifest } from "../../routes/manifest";

const MAX_AUTH_RESPONSE_BYTES = 256 * 1024;
// Pinned GoTrue includes an SVG QR document in TOTP enrollment responses.
// It is parsed but never rendered; only this endpoint gets the larger cap.
const MAX_TOTP_ENROLLMENT_BYTES = 1024 * 1024;
const MAX_ACCESS_TOKEN_BYTES = 16 * 1024;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOTP_SECRET_PATTERN = /^[A-Z2-7]{16,128}$/;

export class BrowserAuthError extends Error {
  readonly code: string;

  constructor(code: string) {
    super("Authentication could not be completed safely.");
    this.name = "BrowserAuthError";
    this.code = code;
  }
}

export interface BrowserSessionSecret {
  readonly csrfToken: string;
  readonly expiresAt: string;
}

interface SignInConfig {
  readonly supabaseUrl: string;
  readonly apiBaseUrl: string;
  readonly publishableKey: string;
  readonly email: string;
  readonly password: string;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}

let pendingSession: BrowserSessionSecret | undefined;
let authGeneration = 0;
let pendingPasswordChange: { readonly accessToken: string; readonly generation: number } | undefined;

interface PendingMFAState {
  readonly generation: number;
  readonly accessToken: string;
  readonly verifiedFactorIds: readonly string[];
  enrollment?: {
    readonly factorId: string;
    readonly secret: string;
    readonly uri: string;
  };
}

let pendingMFA: PendingMFAState | undefined;

export interface PendingMFASummary {
  readonly mode: "challenge" | "enroll";
  readonly factorCount: number;
  readonly enrollment?: {
    readonly secret: string;
    readonly uri: string;
  };
}

/**
 * Password credentials go directly to the same-origin Supabase Auth endpoint.
 * The short-lived access token is exchanged immediately and is never returned,
 * persisted, logged, placed in a URL, or copied into browser storage.
 */
export async function signInAndExchange(config: SignInConfig): Promise<void> {
  clearPendingMFA();
  const generation = authGeneration;
  assertCurrentAttempt(generation, config.signal);
  const fetcher = config.fetcher ?? globalThis.fetch;
  const email = config.email.trim().toLocaleLowerCase("en-US");
  if (!validEmail(email) || config.password.length < 6 || config.password.length > 1_024) {
    throw new BrowserAuthError("invalid_credentials");
  }
  if (!validPublicKey(config.publishableKey)) {
    throw new BrowserAuthError("runtime_config_invalid");
  }
  const authBase = validatedBase(config.supabaseUrl);
  const apiBase = validatedBase(config.apiBaseUrl);
  const signInURL = new URL("/auth/v1/token?grant_type=password", authBase);
  let signInResponse: Response;
  try {
    signInResponse = await fetcher(signInURL, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        apikey: config.publishableKey,
      },
      body: JSON.stringify({ email, password: config.password }),
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      ...(config.signal === undefined ? {} : { signal: config.signal }),
    });
  } catch {
    throw new BrowserAuthError("auth_unavailable");
  }
  const signInPayload = await boundedJSON(signInResponse);
  assertCurrentAttempt(generation, config.signal);
  if (!signInResponse.ok) {
    throw new BrowserAuthError(signInResponse.status === 400 ? "invalid_credentials" : "auth_unavailable");
  }
  const accessToken = readAccessToken(signInPayload);
  const assuranceLevel = readAuthenticatorLevel(accessToken);
  const verifiedFactorIds = readVerifiedTOTPFactors(signInPayload);
  const setup = await readSetupStatus(apiBase, accessToken, fetcher, config.signal);
  assertCurrentAttempt(generation, config.signal);
  // Existing verified factors must be challenged before GoTrue permits a
  // password change. Brand-new accounts change the one-time password first.
  if (setup.passwordChangeRequired && (!setup.mfaRequired || verifiedFactorIds.length === 0)) {
    pendingPasswordChange = { accessToken, generation };
    throw new BrowserAuthError("password_change_required");
  }
  if (setup.mfaRequired) {
    pendingMFA = {
      generation,
      accessToken,
      verifiedFactorIds: Object.freeze(verifiedFactorIds),
    };
    throw new BrowserAuthError(
      verifiedFactorIds.length === 0 ? "mfa_enrollment_required" : "mfa_required",
    );
  }
  if (assuranceLevel !== "aal2") throw new BrowserAuthError("invalid_auth_response");
  await exchangeAccessToken(apiBase, accessToken, fetcher, config.signal, generation);
}

/** Returns volatile MFA setup information, never an access token. */
export function getPendingMFASummary(): PendingMFASummary | undefined {
  const current = pendingMFA;
  if (current === undefined) return undefined;
  return Object.freeze({
    mode: current.verifiedFactorIds.length === 0 ? "enroll" : "challenge",
    factorCount: current.verifiedFactorIds.length,
    ...(current.enrollment === undefined
      ? {}
      : {
          enrollment: Object.freeze({
            secret: current.enrollment.secret,
            uri: current.enrollment.uri,
          }),
        }),
  });
}

interface MFAConfig {
  readonly supabaseUrl: string;
  readonly apiBaseUrl: string;
  readonly publishableKey: string;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}

/**
 * Enrolls a TOTP factor only for the volatile AAL1 login in progress. The
 * reveal-once secret is kept in module memory and is never persisted.
 */
export async function beginPendingMFAEnrollment(config: MFAConfig): Promise<PendingMFASummary> {
  const current = requirePendingMFA();
  if (current.verifiedFactorIds.length !== 0) {
    throw new BrowserAuthError("mfa_state_invalid");
  }
  if (current.enrollment !== undefined) {
    return getPendingMFASummary()!;
  }
  const payload = await supabaseAuthJSON(
    new URL("/auth/v1/factors", validatedBase(config.supabaseUrl)),
    current.accessToken,
    config.publishableKey,
    { factor_type: "totp", friendly_name: "Toplu SMS Paneli" },
    config.fetcher ?? globalThis.fetch,
    config.signal,
    "POST",
    MAX_TOTP_ENROLLMENT_BYTES,
  );
  assertPendingMFA(current, config.signal);
  if (
    !isRecord(payload) || typeof payload.id !== "string" || !UUID_PATTERN.test(payload.id) ||
    !isRecord(payload.totp) || typeof payload.totp.secret !== "string" ||
    !TOTP_SECRET_PATTERN.test(payload.totp.secret) || typeof payload.totp.uri !== "string" ||
    !validOTPAuthURI(payload.totp.uri, payload.totp.secret)
  ) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  current.enrollment = Object.freeze({
    factorId: payload.id,
    secret: payload.totp.secret,
    uri: payload.totp.uri,
  });
  return getPendingMFASummary()!;
}

/**
 * Creates and verifies a fresh Supabase challenge, then exchanges only the
 * returned AAL2 token for the HttpOnly BFF session. The TOTP code is never
 * returned, logged, persisted, or included in an error.
 */
export async function verifyPendingMFA(config: MFAConfig, code: string): Promise<void> {
  const normalizedCode = code.trim();
  if (!/^\d{6}$/.test(normalizedCode)) {
    throw new BrowserAuthError("invalid_mfa_code");
  }
  const current = requirePendingMFA();
  const factorId = current.verifiedFactorIds[0] ?? current.enrollment?.factorId;
  if (factorId === undefined || !UUID_PATTERN.test(factorId)) {
    throw new BrowserAuthError("mfa_enrollment_required");
  }
  const fetcher = config.fetcher ?? globalThis.fetch;
  const authBase = validatedBase(config.supabaseUrl);
  const challenge = await supabaseAuthJSON(
    new URL(`/auth/v1/factors/${factorId}/challenge`, authBase),
    current.accessToken,
    config.publishableKey,
    {},
    fetcher,
    config.signal,
  );
  assertPendingMFA(current, config.signal);
  if (!isRecord(challenge) || typeof challenge.id !== "string" || !UUID_PATTERN.test(challenge.id)) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  const verified = await supabaseAuthJSON(
    new URL(`/auth/v1/factors/${factorId}/verify`, authBase),
    current.accessToken,
    config.publishableKey,
    { challenge_id: challenge.id, code: normalizedCode },
    fetcher,
    config.signal,
  );
  assertPendingMFA(current, config.signal);
  const elevatedToken = readAccessToken(verified);
  if (readAuthenticatorLevel(elevatedToken) !== "aal2") {
    throw new BrowserAuthError("mfa_verification_failed");
  }
  const setup = await readSetupStatus(validatedBase(config.apiBaseUrl), elevatedToken, fetcher, config.signal);
  assertPendingMFA(current, config.signal);
  if (setup.mfaRequired) throw new BrowserAuthError("mfa_verification_failed");
  if (setup.passwordChangeRequired) {
    pendingPasswordChange = { accessToken: elevatedToken, generation: current.generation };
    pendingMFA = undefined;
    throw new BrowserAuthError("password_change_required");
  }
  await exchangeAccessToken(
    validatedBase(config.apiBaseUrl),
    elevatedToken,
    fetcher,
    config.signal,
    current.generation,
  );
  pendingMFA = undefined;
}

export function clearPendingMFA(): void {
  authGeneration++;
  pendingMFA = undefined;
  pendingPasswordChange = undefined;
  pendingSession = undefined;
}

export function hasPendingPasswordChange(): boolean {
  return pendingPasswordChange !== undefined;
}

/** Passwords go only to GoTrue; success requires a new password grant + MFA. */
export async function changePendingPassword(config: MFAConfig, password: string, confirmation: string): Promise<void> {
  const current = pendingPasswordChange;
  if (current === undefined) throw new BrowserAuthError("password_context_missing");
  assertCurrentAttempt(current.generation, config.signal);
  if (password.length < 12 || password.length > 1_024 || password.trim().length < 12 || password !== confirmation) {
    throw new BrowserAuthError("invalid_new_password");
  }
  try {
    await supabaseAuthJSON(new URL("/auth/v1/user", validatedBase(config.supabaseUrl)),
      current.accessToken, config.publishableKey, { password }, config.fetcher ?? globalThis.fetch, config.signal, "PUT");
  } catch (error: unknown) {
    if (error instanceof BrowserAuthError && ["auth_unavailable", "invalid_auth_response"].includes(error.code)) throw error;
    throw new BrowserAuthError("password_change_failed");
  }
  assertCurrentAttempt(current.generation, config.signal);
  clearPendingMFA();
}

function assertCurrentAttempt(generation: number, signal?: AbortSignal): void {
  if (generation !== authGeneration || signal?.aborted === true) throw new BrowserAuthError("auth_attempt_cancelled");
}

function assertPendingMFA(current: PendingMFAState, signal?: AbortSignal): void {
  assertCurrentAttempt(current.generation, signal);
  if (pendingMFA !== current) throw new BrowserAuthError("mfa_context_missing");
}

async function readSetupStatus(apiBase: URL, accessToken: string, fetcher: typeof fetch, signal?: AbortSignal): Promise<{ passwordChangeRequired: boolean; mfaRequired: boolean }> {
  let response: Response;
  try {
    response = await fetcher(new URL("/v1/auth/setup", apiBase), {
      method: "GET", headers: { Accept: "application/json", Authorization: `Bearer ${accessToken}` },
      credentials: "omit", cache: "no-store", redirect: "error", ...(signal === undefined ? {} : { signal }),
    });
  } catch { throw new BrowserAuthError("auth_unavailable"); }
  const payload = await boundedJSON(response);
  if (response.status !== 200) throw new BrowserAuthError(response.status === 401 ? "unauthorized" : "auth_unavailable");
  if (!isRecord(payload) || Object.keys(payload).length !== 2 || typeof payload.password_change_required !== "boolean" || typeof payload.mfa_required !== "boolean") {
    throw new BrowserAuthError("invalid_auth_response");
  }
  return { passwordChangeRequired: payload.password_change_required, mfaRequired: payload.mfa_required };
}

async function exchangeAccessToken(
  apiBase: URL,
  accessToken: string,
  fetcher: typeof fetch,
  signal?: AbortSignal,
  generation = authGeneration,
): Promise<void> {
  assertCurrentAttempt(generation, signal);
  let exchangeResponse: Response;
  try {
    exchangeResponse = await fetcher(new URL("/v1/auth/session/exchange", apiBase), {
      method: "POST",
      headers: { Accept: "application/json", Authorization: `Bearer ${accessToken}` },
      cache: "no-store",
      credentials: "include",
      redirect: "error",
      ...(signal === undefined ? {} : { signal }),
    });
  } catch {
    throw new BrowserAuthError("auth_unavailable");
  }
  const exchangePayload = await boundedJSON(exchangeResponse);
  assertCurrentAttempt(generation, signal);
  if (exchangeResponse.status !== 201) {
    throw new BrowserAuthError(exchangeResponse.status === 403 ? "membership_required" : "auth_unavailable");
  }
  pendingSession = readSessionSecret(exchangePayload);
}

/** Consumes the reveal-once secret held only in volatile module memory. */
export function consumeExchangedSession(): BrowserSessionSecret | undefined {
  const current = pendingSession;
  pendingSession = undefined;
  return current;
}

/**
 * Selects a landing page from fresh BFF-authenticated API responses, never JWT
 * metadata or a caller-selected tenant. This is navigation, not authorization:
 * each destination still loads its own current server-verified permissions.
 * Does not consume the reveal-once CSRF secret needed by the destination.
 */
export async function resolvePostLoginRoute(
  apiBaseUrl: string,
  fetcher: typeof fetch = globalThis.fetch,
  signal?: AbortSignal,
): Promise<"ops-overview" | "dashboard"> {
  const base = validatedBase(apiBaseUrl);
  async function read(path: string): Promise<Response> {
    try {
      return await fetcher(new URL(path, base), {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        cache: "no-store",
        redirect: "error",
        ...(signal === undefined ? {} : { signal }),
      });
    } catch {
      throw new BrowserAuthError("auth_unavailable");
    }
  }
  const platformResponse = await read("/v1/admin/ops/session");
  if (platformResponse.status === 200) {
    const payload = await boundedJSON(platformResponse);
    const allowedRoles = routeManifest.find((route) => route.id === "ops-overview")!.allowedRoles;
    if (!isRecord(payload) || !validLandingUUID(payload.subject_id) ||
      payload.credential !== "bff_session" || !validLandingPermissions(payload.permissions) ||
      !Array.isArray(payload.roles) || payload.roles.length < 1 || payload.roles.length > 16 ||
      !payload.roles.every((role) => isRecord(role) && validLandingUUID(role.membership_id) &&
        allowedRoles.some((allowed) => allowed === role.role_code) &&
        validLandingPermissions(role.permissions) && validLandingExpiry(role.valid_until))) {
      throw new BrowserAuthError("invalid_auth_response");
    }
    return "ops-overview";
  }
  // Only an explicit lack of platform authority permits the tenant branch.
  // Outages, unauthorized cookies, redirects and malformed successes do not.
  if (platformResponse.status !== 403) {
    throw new BrowserAuthError(platformResponse.status === 401 ? "unauthorized" : "auth_unavailable");
  }
  // Drain the bounded denial body before navigating/unmounting. Otherwise the
  // page's AbortController can abort an unread, already-answered fetch.
  await boundedJSON(platformResponse);
  const tenantResponse = await read("/v1/memberships");
  if (tenantResponse.status !== 200) {
    throw new BrowserAuthError(tenantResponse.status === 401 ? "unauthorized" : "auth_unavailable");
  }
  const payload = await boundedJSON(tenantResponse);
  if (!isRecord(payload) || !Array.isArray(payload.memberships) || payload.memberships.length > 200 ||
    !payload.memberships.every((membership) => isRecord(membership) &&
      validLandingUUID(membership.tenant_id) && validLandingPermissions(membership.permissions) &&
      validLandingExpiry(membership.valid_until))) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  if (payload.memberships.length === 0) throw new BrowserAuthError("membership_required");
  // The tenant context deliberately refuses to silently select among multiple
  // tenants. Its explicit selection flow is a separate F1 acceptance item.
  return "dashboard";
}

function validLandingUUID(value: unknown): value is string {
  return typeof value === "string" && UUID_PATTERN.test(value);
}

function validLandingPermissions(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.length <= 256 && value.every((permission) =>
    typeof permission === "string" && permission.length <= 128 &&
    /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/.test(permission));
}

function validLandingExpiry(value: unknown): boolean {
  return value === undefined || (typeof value === "string" && value.length <= 64 &&
    Number.isFinite(Date.parse(value)) && Date.parse(value) > Date.now());
}

/**
 * Restores mutation capability after a full browser reload. The server checks
 * exact Origin and atomically rotates the HttpOnly host cookie before revealing
 * a replacement CSRF secret.
 */
export async function refreshBrowserSession(
  apiBaseUrl: string,
  fetcher: typeof fetch,
  signal: AbortSignal,
): Promise<BrowserSessionSecret> {
  let response: Response;
  try {
    response = await fetcher(new URL("/v1/auth/session/refresh", validatedBase(apiBaseUrl)), {
      method: "POST",
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "include",
      redirect: "error",
      signal,
    });
  } catch {
    throw new BrowserAuthError("auth_unavailable");
  }
  const payload = await boundedJSON(response);
  if (!response.ok) {
    throw new BrowserAuthError(response.status === 401 ? "unauthorized" : "auth_unavailable");
  }
  return readSessionSecret(payload);
}

export async function logoutBrowserSession(
  apiBaseUrl: string,
  csrfToken: string,
  fetcher: typeof fetch,
  signal?: AbortSignal,
): Promise<void> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(csrfToken)) {
    throw new BrowserAuthError("csrf_context_missing");
  }
  let response: Response;
  try {
    response = await fetcher(new URL("/v1/auth/session/logout", validatedBase(apiBaseUrl)), {
      method: "POST",
      headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
      cache: "no-store",
      credentials: "include",
      redirect: "error",
      ...(signal === undefined ? {} : { signal }),
    });
  } catch {
    throw new BrowserAuthError("auth_unavailable");
  }
  if (response.status !== 204) {
    throw new BrowserAuthError(response.status === 401 ? "unauthorized" : "auth_unavailable");
  }
}

function validatedBase(value: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new BrowserAuthError("runtime_config_invalid");
  }
  if (
    !["http:", "https:"].includes(parsed.protocol) || parsed.username !== "" ||
    parsed.password !== "" || parsed.search !== "" || parsed.hash !== ""
  ) {
    throw new BrowserAuthError("runtime_config_invalid");
  }
  return parsed;
}

async function boundedJSON(response: Response, maxBytes = MAX_AUTH_RESPONSE_BYTES): Promise<unknown> {
  if (!response.headers.get("content-type")?.toLocaleLowerCase("en-US").includes("application/json")) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  if (response.body === null) throw new BrowserAuthError("invalid_auth_response");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  const chunks: string[] = [];
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      bytes += next.value.byteLength;
      if (bytes > maxBytes) {
        await reader.cancel();
        throw new BrowserAuthError("invalid_auth_response");
      }
      chunks.push(decoder.decode(next.value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join("")) as unknown;
  } catch {
    throw new BrowserAuthError("invalid_auth_response");
  } finally {
    reader.releaseLock();
  }
}

function readAccessToken(value: unknown): string {
  if (!isRecord(value) || typeof value.access_token !== "string") {
    throw new BrowserAuthError("invalid_auth_response");
  }
  const token = value.access_token;
  if (
    token.length < 64 || token.length > MAX_ACCESS_TOKEN_BYTES ||
    token.split(".").length !== 3 || !/^[A-Za-z0-9._-]+$/.test(token)
  ) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  return token;
}

function readAuthenticatorLevel(token: string): "aal1" | "aal2" {
  const segments = token.split(".");
  const payload = segments[1];
  if (payload === undefined) throw new BrowserAuthError("invalid_auth_response");
  let decoded: unknown;
  try {
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    decoded = JSON.parse(globalThis.atob(padded));
  } catch {
    throw new BrowserAuthError("invalid_auth_response");
  }
  if (!isRecord(decoded) || (decoded.aal !== "aal1" && decoded.aal !== "aal2")) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  return decoded.aal;
}

function readVerifiedTOTPFactors(value: unknown): string[] {
  if (!isRecord(value) || !isRecord(value.user)) return [];
  const factors = value.user.factors;
  if (factors === undefined) return [];
  if (!Array.isArray(factors) || factors.length > 10) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  const result: string[] = [];
  for (const factor of factors) {
    if (!isRecord(factor) || typeof factor.id !== "string" || !UUID_PATTERN.test(factor.id) ||
        typeof factor.factor_type !== "string" || typeof factor.status !== "string") {
      throw new BrowserAuthError("invalid_auth_response");
    }
    if (factor.factor_type === "totp" && factor.status === "verified") result.push(factor.id);
  }
  return result;
}

function requirePendingMFA(): PendingMFAState {
  if (pendingMFA === undefined) throw new BrowserAuthError("mfa_context_missing");
  return pendingMFA;
}

async function supabaseAuthJSON(
  url: URL,
  accessToken: string,
  publishableKey: string,
  body: Readonly<Record<string, unknown>>,
  fetcher: typeof fetch,
  signal?: AbortSignal,
  method: "POST" | "PUT" = "POST",
  maxResponseBytes = MAX_AUTH_RESPONSE_BYTES,
): Promise<unknown> {
  if (!validPublicKey(publishableKey)) throw new BrowserAuthError("runtime_config_invalid");
  let response: Response;
  try {
    response = await fetcher(url, {
      method,
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessToken}`,
        apikey: publishableKey,
      },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      ...(signal === undefined ? {} : { signal }),
    });
  } catch {
    throw new BrowserAuthError("auth_unavailable");
  }
  const payload = await boundedJSON(response, maxResponseBytes);
  if (!response.ok) {
    throw new BrowserAuthError(response.status === 429 ? "mfa_rate_limited" : "mfa_verification_failed");
  }
  return payload;
}

function validOTPAuthURI(value: string, secret: string): boolean {
  if (value.length < 24 || value.length > 2_048 || /[\x00-\x20\x7f]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "otpauth:" && parsed.hostname === "totp" &&
      parsed.searchParams.get("secret") === secret;
  } catch {
    return false;
  }
}

function readSessionSecret(value: unknown): BrowserSessionSecret {
  if (
    !isRecord(value) || typeof value.csrf_token !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(value.csrf_token) ||
    typeof value.expires_at !== "string" || !validFutureTime(value.expires_at)
  ) {
    throw new BrowserAuthError("invalid_auth_response");
  }
  return Object.freeze({ csrfToken: value.csrf_token, expiresAt: value.expires_at });
}

function validFutureTime(value: string): boolean {
  const time = Date.parse(value);
  return Number.isFinite(time) && time > Date.now() && time <= Date.now() + 25 * 60 * 60 * 1_000;
}

function validPublicKey(value: string): boolean {
  return value.length >= 20 && value.length <= 4_096 && /^[\x21-\x7e]+$/.test(value);
}

function validEmail(value: string): boolean {
  return value.length >= 3 && value.length <= 254 && !/[\x00-\x20\x7f]/.test(value) &&
    /^[^@]+@[^@]+\.[^@]+$/.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
