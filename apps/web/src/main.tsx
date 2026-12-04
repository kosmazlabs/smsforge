import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router-dom";

import { loadRuntimeConfig } from "./config/runtime-config";
import { RuntimeConfigProvider } from "./config/runtime-config-context";
import { LocaleProvider } from "./i18n";
import { RuntimeConfigFailure } from "./pages/RuntimeConfigFailure";
import { createAppRouter } from "./routes/router";
import "./styles.css";

const rootElement = document.getElementById("root");
if (rootElement === null) {
  throw new Error("#root element not found.");
}

const root = createRoot(rootElement);

loadRuntimeConfig()
  .then((config) => {
    root.render(
      <StrictMode>
        <LocaleProvider>
          <RuntimeConfigProvider value={config}>
            <RouterProvider router={createAppRouter()} />
          </RuntimeConfigProvider>
        </LocaleProvider>
      </StrictMode>,
    );
  })
  .catch((error: unknown) => {
    root.render(
      <StrictMode>
        <LocaleProvider>
          <RuntimeConfigFailure error={error} />
        </LocaleProvider>
      </StrictMode>,
    );
  });
