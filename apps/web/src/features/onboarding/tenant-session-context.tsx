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
import { Phase2ApiClient, type TenantSession } from "./api-client";

type TenantSessionState =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly code: string }
  | { readonly status: "ready"; readonly session: TenantSession };

interface TenantSessionContextValue {
  readonly state: TenantSessionState;
  readonly reload: () => void;
  readonly fetcher: typeof fetch;
}

const TenantSessionContext = createContext<TenantSessionContextValue | undefined>(undefined);

interface AuthorizedTenantProviderProps extends PropsWithChildren {
  readonly initialSession?: TenantSession;
  readonly fetcher?: typeof fetch;
}

export function AuthorizedTenantProvider({
  children,
  initialSession,
  fetcher = globalThis.fetch,
}: AuthorizedTenantProviderProps) {
  const config = useRuntimeConfig();
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<TenantSessionState>(
    initialSession === undefined
      ? { status: "loading" }
      : { status: "ready", session: initialSession },
  );
  const reload = useCallback(() => setRevision((current) => current + 1), []);

  useEffect(() => {
    if (initialSession !== undefined) {
      setState((current) =>
        current.status === "ready" && current.session === initialSession
          ? current
          : { status: "ready", session: initialSession },
      );
      return;
    }
    const controller = new AbortController();
    setState({ status: "loading" });
    loadAuthorizedTenant(config.apiBaseUrl, fetcher, controller.signal)
      .then((session) => setState({ status: "ready", session }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setState({
            status: "error",
            code: error instanceof TenantContextError ? error.code : "tenant_context_unavailable",
          });
        }
      });
    return () => controller.abort();
  }, [config.apiBaseUrl, fetcher, initialSession, revision]);

  const value = useMemo<TenantSessionContextValue>(
    () => ({ state, reload, fetcher }),
    [fetcher, reload, state],
  );
  return (
    <TenantSessionContext.Provider value={value}>
      {children}
    </TenantSessionContext.Provider>
  );
}

export function useTenantSessionState(): TenantSessionContextValue {
  const value = useContext(TenantSessionContext);
  if (value === undefined) {
    throw new Error("AuthorizedTenantProvider not found.");
  }
  return value;
}

export function usePhase2ApiClient(): Phase2ApiClient | undefined {
  const config = useRuntimeConfig();
  const { fetcher, state } = useTenantSessionState();
  return useMemo(
    () => state.status === "ready"
      ? new Phase2ApiClient({
          baseUrl: config.apiBaseUrl,
          session: state.session,
          fetcher,
        })
      : undefined,
    [config.apiBaseUrl, fetcher, state],
  );
}

class TenantContextError extends Error {
  readonly code: string;

  constructor(code: string) {
    super("Failed to load authorized tenant context.");
    this.name = "TenantContextError";
    this.code = code;
  }
}

interface MembershipResponse {
  readonly memberships: readonly {
    readonly tenant_id: string;
    readonly permissions: readonly string[];
  }[];
}

interface MeResponse {
  readonly tenant_id: string;
  readonly credential: TenantSession["credential"];
  readonly membership?: {
    readonly permissions: readonly string[];
    readonly roles?: readonly string[];
  };
}

async function loadAuthorizedTenant(
  baseUrl: string,
  fetcher: typeof fetch,
  signal: AbortSignal,
): Promise<TenantSession> {
  let browserSession = consumeExchangedSession();
  if (browserSession === undefined) {
    try {
      browserSession = await refreshBrowserSession(baseUrl, fetcher, signal);
    } catch (error: unknown) {
      throw new TenantContextError(
        error instanceof BrowserAuthError ? error.code : "tenant_context_unavailable",
      );
    }
  }
  const memberships = await fetchJSON<MembershipResponse>(
    fetcher,
    new URL("/v1/memberships", baseUrl),
    { signal },
  );
  if (!Array.isArray(memberships.memberships) || memberships.memberships.length !== 1) {
    throw new TenantContextError(
      memberships.memberships.length === 0
        ? "active_membership_missing"
        : "tenant_selection_required",
    );
  }
  const selected = memberships.memberships[0];
  if (
    selected === undefined ||
    !isUUID(selected.tenant_id) ||
    !validPermissions(selected.permissions)
  ) {
    throw new TenantContextError("invalid_membership_response");
  }
  const me = await fetchJSON<MeResponse>(
    fetcher,
    new URL("/v1/me", baseUrl),
    {
      signal,
      headers: { "X-Tenant-ID": selected.tenant_id },
    },
  );
  if (
    me.tenant_id !== selected.tenant_id ||
    !["bearer", "api_key", "bff_session"].includes(me.credential) ||
    me.membership === undefined ||
    !validPermissions(me.membership.permissions) ||
    (me.membership.roles !== undefined && !validRoles(me.membership.roles))
  ) {
    throw new TenantContextError("invalid_identity_response");
  }
  return Object.freeze({
    tenantId: me.tenant_id,
    credential: me.credential,
    permissions: Object.freeze([...me.membership.permissions]),
    csrfToken: browserSession.csrfToken,
    ...(me.membership.roles === undefined
      ? {}
      : { roles: Object.freeze([...me.membership.roles]) }),
  });
}

async function fetchJSON<T>(
  fetcher: typeof fetch,
  url: URL,
  init: RequestInit,
): Promise<T> {
  let response: Response;
  try {
    response = await fetcher(url, {
      ...init,
      cache: "no-store",
      credentials: "include",
      redirect: "error",
      headers: { Accept: "application/json", ...init.headers },
    });
  } catch {
    throw new TenantContextError("tenant_context_unavailable");
  }
  if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) {
    throw new TenantContextError(
      response.status === 401 ? "unauthorized" : "tenant_context_unavailable",
    );
  }
  const raw = await response.text();
  if (new TextEncoder().encode(raw).byteLength > 256 * 1024) {
    throw new TenantContextError("invalid_identity_response");
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new TenantContextError("invalid_identity_response");
  }
}

function validPermissions(value: readonly string[]): boolean {
  return Array.isArray(value) && value.length <= 256 &&
    value.every((permission) =>
      typeof permission === "string" &&
      /^[a-z0-9][a-z0-9._-]{1,126}[a-z0-9]$/.test(permission),
    );
}

function validRoles(value: readonly string[]): boolean {
  return Array.isArray(value) && value.length <= 32 &&
    value.every((role) => typeof role === "string" && /^[a-z][a-z0-9_]{1,62}$/.test(role));
}

function isUUID(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
}
