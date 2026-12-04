import { Link } from "react-router-dom";

import { useLocale } from "../i18n";
import { buildRoute } from "../routes/manifest";

export function NotFoundPage() {
  const { t } = useLocale();
  return (
    <main className="fatal-page" id="main-content" tabIndex={-1}>
      <section className="fatal-card" aria-labelledby="not-found-title">
        <h1 id="not-found-title">{t("error.notFound.title")}</h1>
        <p>{t("error.notFound.description")}</p>
        <Link className="text-link" to={buildRoute("dashboard", {})}>
          {t("common.backToDashboard")}
        </Link>
      </section>
    </main>
  );
}
