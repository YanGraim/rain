import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { localeFor } from "./i18n";
import { followSystemTheme } from "./theme";

followSystemTheme();
document.documentElement.lang = localeFor(navigator.language);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
