import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type PropsWithChildren,
} from "react";

import { useRuntimeConfig } from "../../config/runtime-config-context";
import {
  BrowserAuthError,
  consumeExchangedSession,
  refreshBrowserSession,
} from "../auth/browser-auth";
import type { PlatformSession } from "./contract-client";

type PlatformSessionState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly code: string }
  | { readonly status: "ready"; readonly session: PlatformSession };

interface PlatformSessionContextValue {
  readonly state: PlatformSessionState;
  readonly reload: () => void;
  readonly fetcher: typeof fetch;
}

const PlatformSessionContext = createContext<PlatformSessionContextValue | undefined>(undefined);

interface AuthorizedPlatformProviderProps extends PropsWithChildren {
  readonly initialSession?: PlatformSession;
  readonly fetcher?: typeof fetch;
}

export function AuthorizedPlatformProvider({
  children,
  initialSession,
  fetcher = globalThis.fetch,
}: AuthorizedPlatformProviderProps) {
  const config = useRuntimeConfig();
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<PlatformSessionState>(
    initialSession === undefined
      ? { status: "loading" }
      : { status: "ready", session: initialSession },
  );
  const reload = useCallback(() => setRevision((current) => current + 1), []);

  useEffect(() => {
    if (initialSession !== undefined) {
      setState({ status: "ready", session: initialSession });
      return;
    }
    const controller = new AbortController();
    setState({ status: "loading" });
    loadAuthorizedPlatform(config.apiBaseUrl, fetcher, controller.signal)
      .then((session) => setState({ status: "ready", session }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setState({
            status: "error",
            code: error instanceof PlatformContextError
              ? error.code
              : "platform_context_unavailable",
          });
        }
      });
    return () => controller.abort();
  }, [config.apiBaseUrl, fetcher, initialSession, revision]);

  const value = useMemo<PlatformSessionContextValue>(
    () => ({ state, reload, fetcher }),
    [fetcher, reload, state],
  );
  return (
    <PlatformSessionContext.Provider value={value}>
      {children}
    </PlatformSessionContext.Provider>
  );
}

export function usePlatformSessionState(): PlatformSessionContextValue {
  const value = useContext(PlatformSessionContext);
  if (value === undefined) {
    throw new Error("AuthorizedPlatformProvider not found.");
  }
  return value;
}

class PlatformContextError extends Error {
  readonly code: string;

  constructor(code: string) {
    super("Failed to load authorized platform context.");
    this.name = "PlatformContextError";
    this.code = code;
  }
}

interface PlatformSessionResponse {
  readonly subject_id: string;
  readonly credential: PlatformSession["credential"];
  readonly permissions: readonly string[];
  readonly roles: readonly {
    readonly membership_id: string;
    readonly role_code: string;
    readonly permissions: readonly string[];
    readonly valid_until?: string;
  }[];
}

async function loadAuthorizedPlatform(
  baseUrl: string,
  fetcher: typeof fetch,
  signal: AbortSignal,
): Promise<PlatformSession> {
  let browserSession = consumeExchangedSession();
  if (browserSession === undefined) {
    try {
      browserSession = await refreshBrowserSession(baseUrl, fetcher, signal);
    } catch (error: unknown) {
      throw new PlatformContextError(
        error instanceof BrowserAuthError ? error.code : "platform_context_unavailable",
      );
    }
  }
  let response: Response;
  try {
    response = await fetcher(new URL("/v1/admin/ops/session", baseUrl), {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "include",
      redirect: "error",
      signal,
    });
  } catch {
    throw new PlatformContextError("platform_context_unavailable");
  }
  if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) {
    throw new PlatformContextError(
      response.status === 401
        ? "unauthorized"
        : response.status === 403
          ? "platform_permission_missing"
          : "platform_context_unavailable",
    );
  }
  const raw = await response.text();
  if (new TextEncoder().encode(raw).byteLength > 256 * 1024) {
    throw new PlatformContextError("invalid_platform_session");
  }
  let payload: unknown;
  try {
    payload = JSON.parse(raw);
  } catch {
    throw new PlatformContextError("invalid_platform_session");
  }
  if (!isPlatformSessionResponse(payload)) {
    throw new PlatformContextError("invalid_platform_session");
  }
  return Object.freeze({
    credential: payload.credential,
    permissions: Object.freeze([...payload.permissions]),
    roles: Object.freeze(payload.roles.map((role) => role.role_code)),
    csrfToken: browserSession.csrfToken,
  });
}

function isPlatformSessionResponse(value: unknown): value is PlatformSessionResponse {
  if (!isRecord(value) || !isUUID(value.subject_id) ||
    !(value.credential === "bearer" || value.credential === "bff_session") ||
    !validPermissions(value.permissions) || !Array.isArray(value.roles) ||
    value.roles.length < 1 || value.roles.length > 16) {
    return false;
  }
  return value.roles.every((role) => isRecord(role) &&
    isUUID(role.membership_id) && validRole(role.role_code) &&
    validPermissions(role.permissions) &&
    (role.valid_until === undefined || validDate(role.valid_until)));
}

function validPermissions(value: unknown): value is readonly string[] {
  return Array.isArray(value) && value.length <= 256 &&
    value.every((permission) => typeof permission === "string" &&
      /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/.test(permission));
}

function validRole(value: unknown): value is string {
  return typeof value === "string" && /^[a-z][a-z0-9_]{1,62}$/.test(value);
}

function validDate(value: unknown): value is string {
  return typeof value === "string" && value.length <= 64 && !Number.isNaN(Date.parse(value));
}

function isUUID(value: unknown): value is string {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
