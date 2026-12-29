/** Follows the system's light or dark setting. */
export function followSystemTheme(query = window.matchMedia("(prefers-color-scheme: dark)")) {
  const apply = () => {
    document.documentElement.dataset.theme = query.matches ? "dark" : "light";
  };
  apply();
  query.addEventListener("change", apply);
}
