import i18next from "i18next";
import en from "../../../locales/en/ui.json";
import es from "../../../locales/es/ui.json";
import ptBR from "../../../locales/pt-BR/ui.json";

const i18n = i18next.createInstance();
void i18n.init({
  lng: "en",
  fallbackLng: "en",
  initAsync: false,
  keySeparator: false,
  // React escapes markup; `escapeText` handles control characters.
  interpolation: { escapeValue: false },
  resources: {
    en: { translation: en },
    es: { translation: es },
    "pt-BR": { translation: ptBR },
  },
});

export const localeFor = (language: string) =>
  language.startsWith("pt") ? "pt-BR" : language.startsWith("es") ? "es" : "en";

export const translator = (locale: string) => i18n.getFixedT(locale);
export type T = ReturnType<typeof translator>;
