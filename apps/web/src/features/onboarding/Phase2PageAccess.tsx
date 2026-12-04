import type { ReactNode } from "react";

import { useLocale } from "../../i18n";
import { Phase2ApiClient, Phase2ApiError } from "./api-client";
import {
  usePhase2ApiClient,
  useTenantSessionState,
} from "./tenant-session-context";

interface Phase2PageAccessProps {
  readonly permission: string;
  readonly children: (client: Phase2ApiClient) => ReactNode;
}

export function Phase2PageAccess({
  permission,
  children,
}: Phase2PageAccessProps) {
  const { l } = useLocale();
  const { state, reload } = useTenantSessionState();
  const client = usePhase2ApiClient();

  if (state.status === "loading") {
    return (
      <p className="phase2-state" role="status">
        {l("Loading tenant permissions...", "Firma yetkileri yükleniyor…")}
      </p>
    );
  }
  if (state.status === "error" || client === undefined) {
    return (
      <section className="phase2-state" role="alert">
        <h2>{l("Unable to load tenant context", "Firma bağlamı yüklenemedi")}</h2>
        <p>
          {l("Error code:", "Hata kodu:")}{" "}
          {state.status === "error" ? state.code : "tenant_context_unavailable"}
        </p>
        <button className="secondary-button" type="button" onClick={reload}>
          {l("Retry", "Yeniden dene")}
        </button>
      </section>
    );
  }
  if (!client.hasPermission(permission)) {
    return (
      <section className="phase2-state" role="alert">
        <h2>
          {l(
            "You do not have permission to access this screen",
            "Bu ekran için yetkiniz yok",
          )}
        </h2>
        <p>
          {l("Required permission:", "Gerekli izin:")} {permission}
        </p>
      </section>
    );
  }
  return children(client);
}

export function mutationAvailable(client: Phase2ApiClient, permission: string): boolean {
  return client.hasPermission(permission) &&
    (client.session.credential !== "bff_session" ||
      client.session.csrfToken !== undefined);
}

export function safeAPIErrorCode(error: unknown): string {
  return error instanceof Phase2ApiError ? error.code : "unexpected_error";
}
