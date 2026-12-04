import { useLocale } from "../i18n";

export function DashboardPage() {
  const { t } = useLocale();
  return (
    <section aria-labelledby="dashboard-title">
      <p className="eyebrow">{t("dashboard.eyebrow")}</p>
      <h1 id="dashboard-title">{t("dashboard.title")}</h1>
      <p className="page-description">{t("dashboard.description")}</p>

      <div className="empty-state">
        <div className="empty-state-icon" aria-hidden="true">∿</div>
        <h2>{t("dashboard.empty.title")}</h2>
        <p>{t("dashboard.empty.description")}</p>
      </div>
    </section>
  );
}
