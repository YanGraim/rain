import { useEffect, useState } from "react";
import { cancelScan, scan, type AppError, type ScanResponse } from "./api";
import { escapeText } from "./format";
import { localeFor, translator } from "./i18n";
import Result from "./Result";
import "./styles/tokens.css";
import "./styles/app.css";

type State =
  | { at: "idle"; cancelled?: boolean }
  | { at: "scanning" }
  | { at: "done"; data: ScanResponse }
  | { at: "error"; message: string };

function Scanning({ t }: { t: ReturnType<typeof translator> }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return (
    <section className="state">
      <h2 aria-live="polite">{t("scan.running")}</h2>
      {/* The core reports no percentage, so the bar is indeterminate. */}
      <progress aria-label={t("scan.running")} />
      <p className="muted">{t("scan.elapsed", { seconds })}</p>
      <button type="button" className="button secondary" onClick={() => void cancelScan()}>
        {t("scan.cancel")}
      </button>
    </section>
  );
}

/** The window. No business logic: the core decides what is safe. */
export default function App() {
  const [state, setState] = useState<State>({ at: "idle" });
  const t = translator(state.at === "done" ? state.data.locale : localeFor(navigator.language));

  const start = async () => {
    setState({ at: "scanning" });
    try {
      setState({ at: "done", data: await scan() });
    } catch (e) {
      const error = e as AppError;
      setState(
        error?.kind === "cancelled"
          ? { at: "idle", cancelled: true }
          : { at: "error", message: escapeText(error?.detail ?? String(error?.kind ?? e)) },
      );
    }
  };
  const button = (label: string) => (
    <button type="button" className="button" onClick={() => void start()}>{label}</button>
  );

  return (
    <main className="shell">
      <h1>Rain</h1>
      {state.at === "idle" && (
        <section className="state">
          {state.cancelled && <p role="status">{t("scan.cancelled")}</p>}
          <p>{t("scan.intro")}</p>
          {button(t("scan.start"))}
        </section>
      )}
      {state.at === "scanning" && <Scanning t={t} />}
      {state.at === "error" && (
        <section className="state" role="alert">
          <h2>{t("error.title")}</h2>
          <p>{state.message}</p>
          {button(t("scan.retry"))}
        </section>
      )}
      {state.at === "done" && <Result data={state.data} t={t} onRetry={() => void start()} />}
    </main>
  );
}
