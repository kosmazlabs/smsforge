// Hand-maintained OpenAPI 3.1 projection.
//
// The repository has no TypeScript OpenAPI generator yet. These types mirror
// contracts/openapi/public-v1.yaml and contract tests cover request headers,
// response bounds, and PII-safe projections. Replace this file with generated
// output once a pinned offline generator is adopted.

const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_CUSTOM_FIELD_RULE_BYTES = 16 * 1024;

export const CONTACT_CUSTOM_FIELD_DATA_TYPES = [
  "text",
  "number",
  "boolean",
  "date",
  "enum",
] as const;

export type ContactCustomFieldDataType =
  typeof CONTACT_CUSTOM_FIELD_DATA_TYPES[number];

export interface TenantSession {
  readonly tenantId: string;
  readonly permissions: readonly string[];
  readonly roles?: readonly string[];
  readonly credential: "bearer" | "api_key" | "bff_session";
  readonly csrfToken?: string;
}

export interface CursorPage<T> {
  readonly items: readonly T[];
  readonly next_cursor?: string;
}

export interface Application {
  readonly id: string;
  readonly source: "portal" | "kep" | "operator";
  readonly requested_services: readonly string[];
  readonly risk_score: number;
  readonly status: string;
  readonly submitted_at?: string;
  readonly decided_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ApplicationDocument {
  readonly id: string;
  readonly application_id: string;
  readonly object_id: string;
  readonly document_type: string;
  readonly content_sha256: string;
  readonly detected_mime: string;
  readonly scan_status: "clean";
  readonly created_at: string;
}

export interface ApplicationReview {
  readonly id: string;
  readonly target_id: string;
  readonly actor_id: string;
  readonly decision: string;
  readonly reason_code: string;
  readonly reason_text: string;
  readonly policy_version: string;
  readonly request_id: string;
  readonly created_at: string;
}

export interface SenderHeader {
  readonly id: string;
  readonly display_value: string;
  readonly evidence_object_id?: string;
  readonly status: string;
  readonly submitted_at?: string;
  readonly decided_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface VerifiedDomain {
  readonly id: string;
  readonly domain: string;
  readonly verification_method: "dns_txt" | "well_known_file";
  readonly verification_status: string;
  readonly status: string;
  readonly verified_at?: string;
  readonly submitted_at?: string;
  readonly decided_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface Contact {
  readonly id: string;
  readonly source: string;
  readonly status: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface NamedRecord {
  readonly id: string;
  readonly name: string;
  readonly description?: string;
  readonly color?: string;
  readonly status: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ContactCustomFieldCreateInput {
  readonly field_key: string;
  readonly display_name: string;
  readonly data_type: ContactCustomFieldDataType;
  readonly validation_rules: Readonly<Record<string, unknown>>;
}

export interface ContactCustomField extends ContactCustomFieldCreateInput {
  readonly id: string;
  readonly status: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ImportMapping {
  readonly msisdn: number;
  readonly first_name: number;
  readonly last_name: number;
  readonly custom: Readonly<Record<string, number>>;
}

export interface ImportMetadata {
  readonly format: "csv" | "xlsx";
  readonly mapping: ImportMapping;
  readonly duplicate_policy: "skip" | "update" | "reject";
  readonly has_header: boolean;
}

export interface ImportPreviewRow {
  readonly row: number;
  readonly masked_msisdn?: string;
  readonly valid: boolean;
  readonly error_code?: string;
}

export interface ImportJob {
  readonly id: string;
  readonly source_object_id: string;
  readonly format: "csv" | "xlsx";
  readonly status: string;
  readonly mapping: Readonly<Record<string, unknown>>;
  readonly duplicate_policy: string;
  readonly total_rows: number;
  readonly accepted_rows: number;
  readonly rejected_rows: number;
  readonly duplicate_rows: number;
  readonly started_at?: string;
  readonly completed_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ImportErrorItem {
  readonly id: string;
  readonly row: number;
  readonly column?: string;
  readonly code: string;
  readonly created_at: string;
}

interface ErrorEnvelope {
  readonly error: {
    readonly code: string;
    readonly message: string;
    readonly request_id: string;
    readonly retryable: boolean;
  };
}

export class Phase2ApiError extends Error {
  readonly code: string;
  readonly requestId: string;
  readonly retryable: boolean;
  readonly status: number;

  constructor(status: number, envelope?: ErrorEnvelope) {
    super("API request could not be completed.");
    this.name = "Phase2ApiError";
    this.status = status;
    this.code = envelope?.error.code ?? "invalid_response";
    this.requestId = envelope?.error.request_id ?? "";
    this.retryable = envelope?.error.retryable ?? false;
  }
}

export interface Phase2ApiClientConfig {
  readonly baseUrl: string;
  readonly session: TenantSession;
  readonly fetcher?: typeof fetch;
  readonly newIdempotencyKey?: () => string;
}

export class Phase2ApiClient {
  readonly session: TenantSession;
  private readonly baseUrl: URL;
  private readonly fetcher: typeof fetch;
  private readonly newIdempotencyKey: () => string;

  constructor(config: Phase2ApiClientConfig) {
    const baseUrl = new URL(config.baseUrl);
    if (
      !["http:", "https:"].includes(baseUrl.protocol) ||
      baseUrl.username !== "" ||
      baseUrl.password !== "" ||
      !isUUID(config.session.tenantId)
    ) {
      throw new Error("Invalid API client configuration.");
    }
    this.baseUrl = baseUrl;
    this.session = Object.freeze({
      ...config.session,
      permissions: Object.freeze([...config.session.permissions]),
    });
    // Preserve the native Window receiver while keeping injected test/SSR
    // transports usable through the same narrow client surface.
    this.fetcher = (config.fetcher ?? globalThis.fetch).bind(globalThis);
    this.newIdempotencyKey = config.newIdempotencyKey ?? (() => globalThis.crypto.randomUUID());
  }

  hasPermission(permission: string): boolean {
    return this.session.permissions.includes(permission);
  }

  createIdempotencyKey(): string {
    const key = this.newIdempotencyKey();
    assertIdempotencyKey(key);
    return key;
  }

  listApplications(signal?: AbortSignal): Promise<CursorPage<Application>> {
    return this.get("/v1/onboarding/applications", signal);
  }

  getApplication(applicationId: string, signal?: AbortSignal): Promise<Application> {
    return this.get(
      `/v1/onboarding/applications/${encodeUUID(applicationId)}`,
      signal,
    );
  }

  listApplicationReviews(
    applicationId: string,
    signal?: AbortSignal,
  ): Promise<{ readonly items: readonly ApplicationReview[] }> {
    return this.get(
      `/v1/onboarding/applications/${encodeUUID(applicationId)}/reviews`,
      signal,
    );
  }

  createApplication(
    input: { readonly company_identifier: string; readonly requested_services: readonly string[] },
    signal?: AbortSignal,
  ): Promise<Application> {
    return this.jsonMutation("/v1/onboarding/applications", {
      company_identifier: input.company_identifier,
      requested_services: [...input.requested_services],
    }, signal);
  }

  addApplicationDocument(
    applicationId: string,
    input: { readonly object_id: string; readonly document_type: string },
    signal?: AbortSignal,
  ): Promise<ApplicationDocument> {
    return this.jsonMutation(
      `/v1/onboarding/applications/${encodeUUID(applicationId)}/documents`,
      { object_id: input.object_id, document_type: input.document_type },
      signal,
    );
  }

  submitApplication(applicationId: string, signal?: AbortSignal): Promise<Application> {
    return this.jsonMutation(
      `/v1/onboarding/applications/${encodeUUID(applicationId)}/submit`,
      {},
      signal,
    );
  }

  listHeaders(signal?: AbortSignal): Promise<CursorPage<SenderHeader>> {
    return this.get("/v1/compliance/headers", signal);
  }

  createHeader(displayValue: string, signal?: AbortSignal): Promise<SenderHeader> {
    return this.jsonMutation(
      "/v1/compliance/headers",
      { display_value: displayValue },
      signal,
    );
  }

  attachHeaderDocument(
    headerId: string,
    objectId: string,
    signal?: AbortSignal,
  ): Promise<SenderHeader> {
    return this.jsonMutation(
      `/v1/compliance/headers/${encodeUUID(headerId)}/document`,
      { object_id: objectId },
      signal,
    );
  }

  submitHeader(headerId: string, signal?: AbortSignal): Promise<SenderHeader> {
    return this.jsonMutation(
      `/v1/compliance/headers/${encodeUUID(headerId)}/submit`,
      {},
      signal,
    );
  }

  listDomains(signal?: AbortSignal): Promise<CursorPage<VerifiedDomain>> {
    return this.get("/v1/compliance/domains", signal);
  }

  createDomain(
    domain: string,
    verificationMethod: "dns_txt" | "well_known_file",
    signal?: AbortSignal,
  ): Promise<{ readonly domain: VerifiedDomain; readonly challenge: string }> {
    return this.jsonMutation(
      "/v1/compliance/domains",
      { domain, verification_method: verificationMethod },
      signal,
    );
  }

  submitDomain(domainId: string, signal?: AbortSignal): Promise<VerifiedDomain> {
    return this.jsonMutation(
      `/v1/compliance/domains/${encodeUUID(domainId)}/submit`,
      {},
      signal,
    );
  }

  listContacts(signal?: AbortSignal): Promise<CursorPage<Contact>> {
    return this.get("/v1/contacts", signal);
  }

  createContact(
    input: {
      readonly msisdn: string;
      readonly first_name: string;
      readonly last_name: string;
      readonly attributes: Readonly<Record<string, string>>;
    },
    signal?: AbortSignal,
  ): Promise<Contact> {
    return this.jsonMutation("/v1/contacts", {
      msisdn: input.msisdn,
      first_name: input.first_name,
      last_name: input.last_name,
      attributes: { ...input.attributes },
    }, signal);
  }

  listContactLists(signal?: AbortSignal): Promise<CursorPage<NamedRecord>> {
    return this.get("/v1/contact-lists", signal);
  }

  createContactList(
    input: { readonly name: string; readonly description: string },
    signal?: AbortSignal,
  ): Promise<NamedRecord> {
    return this.jsonMutation("/v1/contact-lists", {
      name: input.name,
      description: input.description,
    }, signal);
  }

  addContactListMember(
    listId: string,
    contactId: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<void> {
    return this.emptyMutation(
      "POST",
      `/v1/contact-lists/${encodeUUID(listId)}/members/${encodeUUID(contactId)}`,
      idempotencyKey,
      true,
      signal,
    );
  }

  removeContactListMember(
    listId: string,
    contactId: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<void> {
    return this.emptyMutation(
      "DELETE",
      `/v1/contact-lists/${encodeUUID(listId)}/members/${encodeUUID(contactId)}`,
      idempotencyKey,
      false,
      signal,
    );
  }

  listTags(signal?: AbortSignal): Promise<CursorPage<NamedRecord>> {
    return this.get("/v1/contact-tags", signal);
  }

  createTag(
    input: { readonly name: string; readonly color: string },
    signal?: AbortSignal,
  ): Promise<NamedRecord> {
    return this.jsonMutation("/v1/contact-tags", {
      name: input.name,
      color: input.color,
    }, signal);
  }

  addContactTag(
    contactId: string,
    tagId: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<void> {
    return this.emptyMutation(
      "POST",
      `/v1/contacts/${encodeUUID(contactId)}/tags/${encodeUUID(tagId)}`,
      idempotencyKey,
      true,
      signal,
    );
  }

  createContactCustomField(
    input: ContactCustomFieldCreateInput,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<ContactCustomField> {
    const projected = projectContactCustomFieldInput(input);
    return this.exactCreatedJSONMutation(
      "/v1/contact-custom-fields",
      projected,
      idempotencyKey,
      (value): value is ContactCustomField =>
        isContactCustomField(value, projected),
      signal,
    );
  }

  previewImport(
    sourceObjectId: string,
    metadata: ImportMetadata,
    signal?: AbortSignal,
  ): Promise<{ readonly rows: readonly ImportPreviewRow[] }> {
    try {
      this.assertMutationContext();
      const input = {
        source_object_id: encodeUUID(sourceObjectId),
        ...projectImportMetadata(metadata),
      };
      return this.request("/v1/contact-imports/preview", {
        method: "POST",
        body: JSON.stringify(input),
        ...(signal === undefined ? {} : { signal }),
        headers: { "Content-Type": "application/json" },
      });
    } catch (error: unknown) {
      return Promise.reject(error);
    }
  }

  createImport(
    sourceObjectId: string,
    format: "csv" | "xlsx",
    signal?: AbortSignal,
  ): Promise<ImportJob> {
    return this.jsonMutation(
      "/v1/contact-imports",
      { source_object_id: encodeUUID(sourceObjectId), format },
      signal,
    );
  }

  runImport(
    importId: string,
    metadata: ImportMetadata,
    signal?: AbortSignal,
  ): Promise<{
    readonly total_rows: number;
    readonly accepted_rows: number;
    readonly rejected_rows: number;
    readonly duplicate_rows: number;
  }> {
    this.assertMutationContext();
    return this.request(
      `/v1/contact-imports/${encodeUUID(importId)}/run`,
      {
        method: "POST",
        body: JSON.stringify(projectImportMetadata(metadata)),
        ...(signal === undefined ? {} : { signal }),
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": this.newIdempotencyKey(),
        },
      },
    );
  }

  getImport(importId: string, signal?: AbortSignal): Promise<ImportJob> {
    return this.get(`/v1/contact-imports/${encodeUUID(importId)}`, signal);
  }

  cancelImport(importId: string, signal?: AbortSignal): Promise<ImportJob> {
    return this.jsonMutation(
      `/v1/contact-imports/${encodeUUID(importId)}/cancel`,
      {},
      signal,
    );
  }

  listImportErrors(
    importId: string,
    signal?: AbortSignal,
  ): Promise<CursorPage<ImportErrorItem>> {
    return this.get(
      `/v1/contact-imports/${encodeUUID(importId)}/errors`,
      signal,
    );
  }

  private get<T>(path: string, signal?: AbortSignal): Promise<T> {
    return this.request(path, {
      method: "GET",
      ...(signal === undefined ? {} : { signal }),
    });
  }

  private jsonMutation<T>(
    path: string,
    input: unknown,
    signal?: AbortSignal,
  ): Promise<T> {
    try {
      this.assertMutationContext();
    } catch (error: unknown) {
      return Promise.reject(error);
    }
    return this.request(path, {
      method: "POST",
      body: JSON.stringify(input),
      ...(signal === undefined ? {} : { signal }),
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": this.newIdempotencyKey(),
      },
    });
  }

  private async emptyMutation(
    method: "POST" | "DELETE",
    path: string,
    idempotencyKey: string,
    jsonEmptyBody: boolean,
    signal?: AbortSignal,
  ): Promise<void> {
    this.assertMutationContext();
    assertIdempotencyKey(idempotencyKey);
    if (!path.startsWith("/v1/") || path.includes("://") || path.includes("..")) {
      throw new Error("Invalid API path.");
    }
    const headers = new Headers({
      Accept: "application/json",
      "Idempotency-Key": idempotencyKey,
      "X-Tenant-ID": this.session.tenantId,
    });
    if (jsonEmptyBody) {
      headers.set("Content-Type", "application/json");
    }
    if (this.session.csrfToken !== undefined) {
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method,
        ...(jsonEmptyBody ? { body: "{}" } : {}),
        ...(signal === undefined ? {} : { signal }),
        headers,
        credentials: "include",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new Phase2ApiError(0);
    }
    const declaredLengthHeader = response.headers.get("content-length");
    const declaredLength = Number(declaredLengthHeader ?? "0");
    if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
      throw new Phase2ApiError(response.status);
    }
    const raw = await response.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) {
      throw new Phase2ApiError(response.status);
    }
    if (
      response.status === 204 &&
      raw === "" &&
      (declaredLengthHeader === null || declaredLengthHeader === "0")
    ) {
      return;
    }
    if (!response.ok) {
      const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
      let parsed: unknown;
      if (contentType.includes("application/json") && raw !== "") {
        try {
          parsed = JSON.parse(raw);
        } catch {
          parsed = undefined;
        }
      }
      throw new Phase2ApiError(
        response.status,
        isErrorEnvelope(parsed) ? parsed : undefined,
      );
    }
    throw new Phase2ApiError(response.status);
  }

  private async exactCreatedJSONMutation<T>(
    path: string,
    input: unknown,
    idempotencyKey: string,
    validate: (value: unknown) => value is T,
    signal?: AbortSignal,
  ): Promise<T> {
    this.assertMutationContext();
    assertIdempotencyKey(idempotencyKey);
    if (!path.startsWith("/v1/") || path.includes("://") || path.includes("..")) {
      throw new Error("Invalid API path.");
    }
    const headers = new Headers({
      Accept: "application/json",
      "Content-Type": "application/json",
      "Idempotency-Key": idempotencyKey,
      "X-Tenant-ID": this.session.tenantId,
    });
    if (this.session.csrfToken !== undefined) {
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "POST",
        body: JSON.stringify(input),
        ...(signal === undefined ? {} : { signal }),
        headers,
        credentials: "include",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new Phase2ApiError(0);
    }
    const declaredLengthHeader = response.headers.get("content-length");
    if (
      declaredLengthHeader !== null &&
      (!/^[0-9]+$/.test(declaredLengthHeader) ||
        Number(declaredLengthHeader) > MAX_RESPONSE_BYTES)
    ) {
      throw new Phase2ApiError(response.status);
    }
    let raw: string;
    try {
      raw = await response.text();
    } catch {
      throw new Phase2ApiError(response.status);
    }
    if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) {
      throw new Phase2ApiError(response.status);
    }
    const jsonContent = exactJSONContentType(response.headers.get("content-type"));
    let parsed: unknown;
    if (jsonContent && raw !== "") {
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = undefined;
      }
    }
    if (response.status !== 201) {
      if (!response.ok) {
        throw new Phase2ApiError(
          response.status,
          isErrorEnvelope(parsed) ? parsed : undefined,
        );
      }
      throw new Phase2ApiError(response.status);
    }
    if (!jsonContent || !validate(parsed)) {
      throw new Phase2ApiError(response.status);
    }
    return parsed;
  }

  private assertMutationContext(): void {
    if (
      this.session.credential === "bff_session" &&
      (this.session.csrfToken === undefined || this.session.csrfToken === "")
    ) {
      throw new Phase2ApiError(403, {
        error: {
          code: "csrf_context_missing",
          message: "Mutation context is unavailable.",
          request_id: "",
          retryable: false,
        },
      });
    }
  }

  private async request<T>(
    path: string,
    init: RequestInit,
  ): Promise<T> {
    if (!path.startsWith("/v1/") || path.includes("://") || path.includes("..")) {
      throw new Error("Invalid API path.");
    }
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    headers.set("X-Tenant-ID", this.session.tenantId);
    if (this.session.csrfToken !== undefined) {
      headers.set("X-CSRF-Token", this.session.csrfToken);
    }
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        ...init,
        headers,
        credentials: "include",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new Phase2ApiError(0);
    }
    const declaredLength = Number(response.headers.get("content-length") ?? "0");
    if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
      throw new Phase2ApiError(response.status);
    }
    const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
    if (!contentType.includes("application/json")) {
      throw new Phase2ApiError(response.status);
    }
    const raw = await response.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_RESPONSE_BYTES) {
      throw new Phase2ApiError(response.status);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Phase2ApiError(response.status);
    }
    if (!response.ok) {
      throw new Phase2ApiError(
        response.status,
        isErrorEnvelope(parsed) ? parsed : undefined,
      );
    }
    return parsed as T;
  }
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  if (typeof value !== "object" || value === null || !("error" in value)) {
    return false;
  }
  const error = value.error;
  return typeof error === "object" && error !== null &&
    "code" in error && typeof error.code === "string" &&
    "request_id" in error && typeof error.request_id === "string" &&
    "retryable" in error && typeof error.retryable === "boolean";
}

function projectContactCustomFieldInput(
  input: ContactCustomFieldCreateInput,
): ContactCustomFieldCreateInput {
  const displayName = typeof input.display_name === "string"
    ? input.display_name.trim()
    : "";
  if (
    typeof input.field_key !== "string" ||
    !/^[a-z][a-z0-9_]{1,62}$/.test(input.field_key) ||
    displayName.length < 1 ||
    displayName.length > 200 ||
    /[\x00-\x1f\x7f]/.test(displayName) ||
    !CONTACT_CUSTOM_FIELD_DATA_TYPES.includes(input.data_type)
  ) {
    throw invalidCustomFieldInput();
  }
  return {
    field_key: input.field_key,
    display_name: displayName,
    data_type: input.data_type,
    validation_rules: projectCustomFieldRules(input.validation_rules),
  };
}

function projectCustomFieldRules(
  value: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  if (
    !isPlainRecord(value) ||
    Reflect.ownKeys(value).some((key) => typeof key !== "string") ||
    Object.keys(value).length > 64 ||
    !isJSONValue(value)
  ) {
    throw invalidCustomFieldInput();
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw invalidCustomFieldInput();
  }
  if (new TextEncoder().encode(serialized).byteLength > MAX_CUSTOM_FIELD_RULE_BYTES) {
    throw invalidCustomFieldInput();
  }
  const projected: unknown = JSON.parse(serialized);
  if (!isPlainRecord(projected) || Object.keys(projected).length > 64) {
    throw invalidCustomFieldInput();
  }
  return projected;
}

function isContactCustomField(
  value: unknown,
  expected: ContactCustomFieldCreateInput,
): value is ContactCustomField {
  if (!isPlainRecord(value)) return false;
  const keys = [
    "id",
    "field_key",
    "display_name",
    "data_type",
    "validation_rules",
    "status",
    "created_at",
    "updated_at",
  ];
  if (
    Object.keys(value).length !== keys.length ||
    !Object.keys(value).every((key) => keys.includes(key)) ||
    typeof value.id !== "string" ||
    !isUUID(value.id) ||
    value.field_key !== expected.field_key ||
    value.display_name !== expected.display_name ||
    value.data_type !== expected.data_type ||
    value.status !== "active" ||
    !validRFC3339(value.created_at) ||
    !validRFC3339(value.updated_at) ||
    Date.parse(value.updated_at) < Date.parse(value.created_at)
  ) {
    return false;
  }
  try {
    const rules = projectCustomFieldRules(
      value.validation_rules as Readonly<Record<string, unknown>>,
    );
    return equalJSONValues(rules, expected.validation_rules);
  } catch {
    return false;
  }
}

function invalidCustomFieldInput(): Phase2ApiError {
  return new Phase2ApiError(400, {
    error: {
      code: "invalid_request",
      message: "Invalid custom-field input.",
      request_id: "",
      retryable: false,
    },
  });
}

function exactJSONContentType(value: string | null): boolean {
  return value?.split(";", 1)[0]?.trim().toLowerCase() === "application/json";
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

function isJSONValue(value: unknown): boolean {
  const seen = new WeakSet<object>();
  const pending: Array<{ readonly value: unknown; readonly depth: number }> = [
    { value, depth: 0 },
  ];
  while (pending.length > 0) {
    const current = pending.pop();
    if (current === undefined) break;
    if (current.depth > 64) return false;
    if (
      current.value === null ||
      typeof current.value === "string" ||
      typeof current.value === "boolean"
    ) {
      continue;
    }
    if (typeof current.value === "number") {
      if (!Number.isFinite(current.value)) return false;
      continue;
    }
    if (typeof current.value !== "object") return false;
    if (seen.has(current.value)) return false;
    seen.add(current.value);
    if (Array.isArray(current.value)) {
      for (const item of current.value) {
        pending.push({ value: item, depth: current.depth + 1 });
      }
      continue;
    }
    if (
      !isPlainRecord(current.value) ||
      Reflect.ownKeys(current.value).some((key) => typeof key !== "string")
    ) {
      return false;
    }
    for (const item of Object.values(current.value)) {
      pending.push({ value: item, depth: current.depth + 1 });
    }
  }
  return true;
}

function equalJSONValues(left: unknown, right: unknown): boolean {
  if (Object.is(left, right)) return true;
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length &&
      left.every((item, index) => equalJSONValues(item, right[index]));
  }
  if (isPlainRecord(left) && isPlainRecord(right)) {
    const leftKeys = Object.keys(left).sort();
    const rightKeys = Object.keys(right).sort();
    return leftKeys.length === rightKeys.length &&
      leftKeys.every((key, index) =>
        key === rightKeys[index] && equalJSONValues(left[key], right[key])
      );
  }
  return false;
}

function validRFC3339(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 64) return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = match[7] === undefined ? 0 : Number(match[7]);
  const offsetMinute = match[8] === undefined ? 0 : Number(match[8]);
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month >= 1 && month <= 12 &&
    day >= 1 && day <= (daysInMonth[month - 1] ?? 0) &&
    hour <= 23 && minute <= 59 && second <= 59 &&
    offsetHour <= 23 && offsetMinute <= 59 &&
    !Number.isNaN(Date.parse(value));
}

function isUUID(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
}

function encodeUUID(value: string): string {
  if (!isUUID(value)) {
    throw new Error("Invalid resource identifier.");
  }
  return encodeURIComponent(value);
}

function assertIdempotencyKey(value: string): void {
  if (
    value.length < 16 ||
    value.length > 128 ||
    !/^[A-Za-z0-9._:-]+$/.test(value)
  ) {
    throw new Error("Invalid idempotency key.");
  }
}

function projectImportMetadata(metadata: ImportMetadata): ImportMetadata {
  return {
    format: metadata.format,
    mapping: {
      msisdn: metadata.mapping.msisdn,
      first_name: metadata.mapping.first_name,
      last_name: metadata.mapping.last_name,
      custom: { ...metadata.mapping.custom },
    },
    duplicate_policy: metadata.duplicate_policy,
    has_header: metadata.has_header,
  };
}
