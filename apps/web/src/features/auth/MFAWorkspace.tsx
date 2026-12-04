import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { useRuntimeConfig } from "../../config/runtime-config-context";
import { useLocale } from "../../i18n";
import { buildRoute } from "../../routes/manifest";
import {
  BrowserAuthError,
  beginPendingMFAEnrollment,
  clearPendingMFA,
  getPendingMFASummary,
  resolvePostLoginRoute,
  verifyPendingMFA,
  type PendingMFASummary,
} from "./browser-auth";

export function MFAWorkspace() {
  const config = useRuntimeConfig();
  const navigate = useNavigate();
  const { locale } = useLocale();
  const isTr = locale === "tr";
  const [summary, setSummary] = useState<PendingMFASummary | undefined>(() => getPendingMFASummary());
  const [code, setCode] = useState("");
  const [status, setStatus] = useState<"idle" | "enrolling" | "verifying" | "error">("idle");
  const [errorCode, setErrorCode] = useState("");
  const attempt = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => attempt.current?.abort(), []);

  if (summary === undefined) {
    return (
      <section className="operations-card operations-full" aria-labelledby="mfa-context-title">
        <h2 id="mfa-context-title">
          {isTr ? "Doğrulama oturumu bulunamadı" : "Verification session not found"}
        </h2>
        <p>
          {isTr
            ? "Parola adımını aynı sekmede yeniden tamamlayın. Erişim tokenı tarayıcı depolamasına yazılmadığı için sayfa yenilendiğinde güvenli bağlam silinir."
            : "Complete the password step again in the same tab. Access tokens are never persisted in browser storage, so refreshing clears the pending context."}
        </p>
        <Link className="primary-button" to={buildRoute("login", {})}>
          {isTr ? "Girişe dön" : "Back to Sign in"}
        </Link>
      </section>
    );
  }

  async function enroll() {
    if (status === "enrolling" || status === "verifying" || attempt.current !== undefined) return;
    const controller = new AbortController();
    attempt.current = controller;
    setStatus("enrolling");
    setErrorCode("");
    try {
      const next = await beginPendingMFAEnrollment({
        supabaseUrl: config.supabaseUrl,
        apiBaseUrl: config.apiBaseUrl,
        publishableKey: config.supabasePublishableKey,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      setSummary(next);
      setStatus("idle");
    } catch (error: unknown) {
      if (controller.signal.aborted) return;
      setStatus("error");
      setErrorCode(error instanceof BrowserAuthError ? error.code : "auth_unavailable");
    } finally {
      if (attempt.current === controller) attempt.current = undefined;
    }
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (status === "enrolling" || status === "verifying" || attempt.current !== undefined) return;
    const controller = new AbortController();
    attempt.current = controller;
    const submittedCode = code;
    setCode("");
    setStatus("verifying");
    setErrorCode("");
    try {
      await verifyPendingMFA(
        {
          supabaseUrl: config.supabaseUrl,
          apiBaseUrl: config.apiBaseUrl,
          publishableKey: config.supabasePublishableKey,
          signal: controller.signal,
        },
        submittedCode,
      );
      if (controller.signal.aborted) return;
      const destination = await resolvePostLoginRoute(config.apiBaseUrl, undefined, controller.signal);
      if (controller.signal.aborted) return;
      navigate(buildRoute(destination, {}), { replace: true });
    } catch (error: unknown) {
      if (controller.signal.aborted) return;
      if (error instanceof BrowserAuthError && error.code === "password_change_required") {
        navigate(buildRoute("login", {}), { replace: true });
        return;
      }
      setStatus("error");
      setErrorCode(error instanceof BrowserAuthError ? error.code : "auth_unavailable");
    } finally {
      if (attempt.current === controller) attempt.current = undefined;
    }
  }

  function cancel() {
    attempt.current?.abort();
    clearPendingMFA();
    setCode("");
    navigate(buildRoute("login", {}), { replace: true });
  }

  const enrollmentReady = summary.mode === "challenge" || summary.enrollment !== undefined;
  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="mfa-title">
        <h2 id="mfa-title">{isTr ? "TOTP doğrulaması" : "TOTP authentication"}</h2>
        <p>
          {isTr
            ? "Oturum yalnız ikinci faktör doğrulandıktan ve sunucu AAL2 tokenını doğruladıktan sonra açılır."
            : "Your session is activated only after verifying your second factor and confirming an AAL2 token server-side."}
        </p>
        {summary.mode === "enroll" && summary.enrollment === undefined ? (
          <div className="operations-actions">
            <button
              className="primary-button"
              type="button"
              onClick={() => void enroll()}
              disabled={status === "enrolling"}
            >
              {status === "enrolling"
                ? (isTr ? "TOTP faktörü hazırlanıyor…" : "Preparing TOTP factor...")
                : (isTr ? "TOTP faktörü oluştur" : "Enroll TOTP factor")}
            </button>
          </div>
        ) : null}
        {summary.enrollment !== undefined ? (
          <div className="notice" role="note">
            <p>
              {isTr
                ? "Authenticator uygulamanıza aşağıdaki tek seferlik kurulum anahtarını girin. Anahtar bu sekme kapanınca kaybolur."
                : "Enter the one-time setup secret below into your authenticator app. This secret is cleared when the tab closes."}
            </p>
            <p><code className="secret-value">{summary.enrollment.secret}</code></p>
            <p className="field-help">
              {isTr
                ? "Kurulum URI'si yalnız bu sayfanın belleğindedir; clipboard veya tarayıcı depolaması kullanılmaz."
                : "The setup URI stays in volatile tab memory only; clipboard and browser storage are never used."}
            </p>
          </div>
        ) : null}
      </section>

      <section className="operations-card operations-full" aria-labelledby="mfa-code-title">
        <h2 id="mfa-code-title">{isTr ? "Altı haneli kod" : "Six-digit code"}</h2>
        <form className="operations-form" onSubmit={(event) => void verify(event)}>
          <label htmlFor="mfa-code">
            {isTr ? "Authenticator kodu" : "Authenticator code"}
            <input
              id="mfa-code"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              minLength={6}
              maxLength={6}
              value={code}
              onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
              required
              disabled={!enrollmentReady || status === "verifying"}
            />
          </label>
          <div className="operations-actions">
            <button
              className="primary-button"
              type="submit"
              disabled={!enrollmentReady || code.length !== 6 || status === "verifying"}
            >
              {status === "verifying"
                ? (isTr ? "Doğrulanıyor…" : "Verifying...")
                : (isTr ? "Güvenli oturumu aç" : "Complete sign in")}
            </button>
            <button className="secondary-button" type="button" onClick={cancel}>
              {isTr ? "İptal et" : "Cancel"}
            </button>
          </div>
        </form>
        {status === "error" ? (
          <p className="form-error" role="alert">
            {isTr ? "Doğrulama tamamlanmadı. Hata kodu:" : "Verification failed. Error code:"}{" "}
            <code>{errorCode}</code>
          </p>
        ) : null}
      </section>
    </>
  );
}
