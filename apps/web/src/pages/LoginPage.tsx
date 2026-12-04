import { useEffect, useRef, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { useRuntimeConfig } from "../config/runtime-config-context";
import {
  BrowserAuthError,
  changePendingPassword,
  clearPendingMFA,
  hasPendingPasswordChange,
  resolvePostLoginRoute,
  signInAndExchange,
} from "../features/auth/browser-auth";
import { useLocale } from "../i18n";
import { buildRoute } from "../routes/manifest";

export function LoginPage() {
  const config = useRuntimeConfig();
  const navigate = useNavigate();
  const { locale, setLocale, t } = useLocale();
  const [status, setStatus] = useState<"idle" | "submitting" | "error">("idle");
  const [errorCode, setErrorCode] = useState("");
  const [passwordSetup, setPasswordSetup] = useState(hasPendingPasswordChange);
  const [notice, setNotice] = useState("");
  const attempt = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => attempt.current?.abort(), []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (status === "submitting" || attempt.current !== undefined) return;
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const email = form.get("email");
    const password = form.get("password");
    if (typeof email !== "string" || typeof password !== "string") {
      setStatus("error");
      setErrorCode("invalid_credentials");
      return;
    }
    setStatus("submitting");
    setErrorCode("");
    const controller = new AbortController();
    attempt.current = controller;
    try {
      await signInAndExchange({
        supabaseUrl: config.supabaseUrl,
        apiBaseUrl: config.apiBaseUrl,
        publishableKey: config.supabasePublishableKey,
        email,
        password,
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      formElement.reset();
      const destination = await resolvePostLoginRoute(config.apiBaseUrl, undefined, controller.signal);
      if (controller.signal.aborted) return;
      navigate(buildRoute(destination, {}), { replace: true });
    } catch (error: unknown) {
      if (controller.signal.aborted) return;
      if (error instanceof BrowserAuthError && error.code === "password_change_required") {
        formElement.reset();
        setStatus("idle");
        setPasswordSetup(true);
        return;
      }
      if (
        error instanceof BrowserAuthError &&
        (error.code === "mfa_required" || error.code === "mfa_enrollment_required")
      ) {
        formElement.reset();
        navigate(buildRoute("auth-mfa", {}), { replace: true });
        return;
      }
      setStatus("error");
      setErrorCode(error instanceof BrowserAuthError ? error.code : "auth_unavailable");
    } finally {
      if (attempt.current === controller) attempt.current = undefined;
    }
  }

  return (
    <main id="main-content" className="auth-page" tabIndex={-1}>
      <section className="auth-card" aria-labelledby="login-title">
        <div className="brand auth-brand">
          <span className="brand-mark" aria-hidden="true">S</span>
          <span>{t("app.name")}</span>
        </div>
        <p className="eyebrow">{t("auth.login.eyebrow")}</p>
        <h1 id="login-title">
          {passwordSetup ? t("auth.login.firstPasswordTitle") : t("auth.login.title")}
        </h1>
        <p className="page-description">
          {passwordSetup ? t("auth.login.firstPasswordDescription") : t("auth.login.description")}
        </p>

        <div className="notice" role="note">
          {t("auth.login.notice")}
        </div>

        {notice !== "" ? <p role="status" className="notice">{notice}</p> : null}
        {passwordSetup ? (
          <PasswordSetupForm
            onDone={(changed) => {
              setPasswordSetup(false);
              setStatus("idle");
              setErrorCode("");
              setNotice(changed ? t("auth.login.passwordChangedNotice") : "");
            }}
          />
        ) : (
          <form className="auth-form" onSubmit={handleSubmit}>
            <div className="field">
              <label htmlFor="email">{t("auth.login.email")}</label>
              <input id="email" name="email" type="email" autoComplete="username" required />
            </div>
            <div className="field">
              <label htmlFor="password">{t("auth.login.password")}</label>
              <input id="password" name="password" type="password" autoComplete="current-password" required />
            </div>
            <button className="primary-button" type="submit" disabled={status === "submitting"}>
              {status === "submitting" ? t("auth.login.submitting") : t("auth.login.submit")}
            </button>
          </form>
        )}

        {status === "error" ? (
          <p className="form-error" role="alert">
            {t("auth.login.errorPrefix")} <code>{errorCode}</code>
          </p>
        ) : null}

        <div className="auth-header-row" style={{ marginTop: "1rem", justifyContent: "flex-end" }}>
          <div className="locale-switch" role="group" aria-label={t("app.language")}>
            <button
              type="button"
              className={locale === "en" ? "locale-button is-active" : "locale-button"}
              aria-pressed={locale === "en"}
              onClick={() => setLocale("en")}
            >
              EN
            </button>
            <button
              type="button"
              className={locale === "tr" ? "locale-button is-active" : "locale-button"}
              aria-pressed={locale === "tr"}
              onClick={() => setLocale("tr")}
            >
              TR
            </button>
          </div>
        </div>
      </section>
    </main>
  );
}

function PasswordSetupForm({ onDone }: { readonly onDone: (changed: boolean) => void }) {
  const config = useRuntimeConfig();
  const { locale, t } = useLocale();
  const [busy, setBusy] = useState(false);
  const [errorCode, setErrorCode] = useState("");
  const attempt = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => attempt.current?.abort(), []);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (attempt.current !== undefined) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const password = data.get("new-password");
    const confirmation = data.get("password-confirmation");
    if (typeof password !== "string" || typeof confirmation !== "string") return;
    const controller = new AbortController();
    attempt.current = controller;
    setBusy(true);
    setErrorCode("");
    form.reset();
    try {
      await changePendingPassword(
        {
          supabaseUrl: config.supabaseUrl,
          apiBaseUrl: config.apiBaseUrl,
          publishableKey: config.supabasePublishableKey,
          signal: controller.signal,
        },
        password,
        confirmation,
      );
      if (!controller.signal.aborted) onDone(true);
    } catch (error: unknown) {
      if (!controller.signal.aborted) {
        setErrorCode(error instanceof BrowserAuthError ? error.code : "auth_unavailable");
      }
    } finally {
      if (attempt.current === controller) attempt.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <form className="auth-form" onSubmit={(event) => void submit(event)}>
      <div className="field">
        <label htmlFor="new-password">{t("auth.login.newPassword")}</label>
        <input
          id="new-password"
          name="new-password"
          type="password"
          autoComplete="new-password"
          minLength={12}
          maxLength={1024}
          required
          disabled={busy}
        />
      </div>
      <div className="field">
        <label htmlFor="password-confirmation">{t("auth.login.confirmPassword")}</label>
        <input
          id="password-confirmation"
          name="password-confirmation"
          type="password"
          autoComplete="new-password"
          minLength={12}
          maxLength={1024}
          required
          disabled={busy}
        />
      </div>
      <button className="primary-button" type="submit" disabled={busy}>
        {busy ? t("auth.login.changingPassword") : t("auth.login.changePassword")}
      </button>
      <button
        className="secondary-button"
        type="button"
        onClick={() => {
          attempt.current?.abort();
          clearPendingMFA();
          onDone(false);
        }}
      >
        {t("auth.login.cancel")}
      </button>
      {errorCode !== "" ? (
        <p className="form-error" role="alert">
          {locale === "tr" ? "Parola değiştirilemedi. Hata kodu:" : "Password update failed. Error code:"}{" "}
          <code>{errorCode}</code>
        </p>
      ) : null}
    </form>
  );
}
