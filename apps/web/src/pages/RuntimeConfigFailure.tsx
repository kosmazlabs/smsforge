import { RuntimeConfigError } from "../config/runtime-config";
import { useLocale } from "../i18n";

interface RuntimeConfigFailureProps {
  readonly error: unknown;
}

export function RuntimeConfigFailure({ error }: RuntimeConfigFailureProps) {
  const { t } = useLocale();
  const code = error instanceof RuntimeConfigError ? error.code : "unexpected_error";

  return (
    <main className="fatal-page" id="main-content" tabIndex={-1}>
      <section className="fatal-card" role="alert" aria-labelledby="config-error-title">
        <h1 id="config-error-title">{t("error.runtimeConfig.title")}</h1>
        <p>{t("error.runtimeConfig.description")}</p>
        <p className="error-code">
          {t("error.runtimeConfig.code")}: <code>{code}</code>
        </p>
      </section>
    </main>
  );
}
