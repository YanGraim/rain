//! Which language the CLI speaks (primeiro uso, spec ponto 4).
//!
//! Order: `RAIN_LANG`, then the macOS language (`AppleLocale`, read with a
//! fixed, read-only command), then `LC_ALL`, then `LANG`, then English. The
//! first value Rain has a catalogue for wins; `C`, `POSIX` and other values
//! it does not know are passed over.

use rain_core::messages::Locale;
use std::process::Command;

/// The first recognised locale in the order of the module doc.
pub fn pick(
    rain_lang: Option<&str>,
    apple_locale: Option<&str>,
    lc_all: Option<&str>,
    lang: Option<&str>,
) -> Locale {
    [rain_lang, apple_locale, lc_all, lang]
        .into_iter()
        .flatten()
        .find_map(from_tag)
        .unwrap_or(Locale::En)
}

/// `pt_BR.UTF-8`, `pt-BR`, `es`, `en_US@euro`: the language is what comes
/// before the first `_`, `-`, `.` or `@`.
fn from_tag(tag: &str) -> Option<Locale> {
    let tag = tag.trim();
    let language = tag
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match language.as_str() {
        "pt" => Some(Locale::PtBr),
        "es" => Some(Locale::Es),
        "en" => Some(Locale::En),
        _ => None,
    }
}

/// The language the Mac is set to, from `defaults read -g AppleLocale`. A
/// fixed program with fixed arguments: nothing from the user goes into it.
// Exception to `disallowed_methods`: a read-only query of the language
// setting, not a change to any file (see the review note in the PR).
#[allow(clippy::disallowed_methods)]
fn apple_locale() -> Option<String> {
    let out = Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLocale"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// The locale for this run, from the environment and the Mac.
pub fn detect() -> Locale {
    let env = |name: &str| std::env::var(name).ok();
    let apple = if cfg!(target_os = "macos") {
        apple_locale()
    } else {
        None
    };
    pick(
        env("RAIN_LANG").as_deref(),
        apple.as_deref(),
        env("LC_ALL").as_deref(),
        env("LANG").as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rain_lang_wins_over_everything() {
        let got = pick(Some("es"), Some("pt_BR"), Some("pt_BR"), Some("pt_BR"));
        assert_eq!(got, Locale::Es);
    }

    #[test]
    fn the_mac_language_comes_before_the_shell_variables() {
        let got = pick(None, Some("pt_BR"), Some("en_US.UTF-8"), Some("en_US"));
        assert_eq!(got, Locale::PtBr);
    }

    #[test]
    fn lc_all_comes_before_lang() {
        assert_eq!(
            pick(None, None, Some("es_ES.UTF-8"), Some("pt_BR.UTF-8")),
            Locale::Es
        );
        assert_eq!(pick(None, None, None, Some("pt_BR.UTF-8")), Locale::PtBr);
    }

    #[test]
    fn c_and_other_unknown_values_are_passed_over() {
        // A shell with LC_ALL=C still gets the language from LANG.
        assert_eq!(
            pick(None, None, Some("C"), Some("pt_BR.UTF-8")),
            Locale::PtBr
        );
        assert_eq!(pick(None, Some("fr_FR"), Some("POSIX"), None), Locale::En);
    }

    #[test]
    fn nothing_known_is_english() {
        assert_eq!(pick(None, None, None, None), Locale::En);
        assert_eq!(pick(None, None, Some("C"), None), Locale::En);
    }

    #[test]
    fn tags_in_every_common_spelling_are_read() {
        assert_eq!(from_tag("pt-BR"), Some(Locale::PtBr));
        assert_eq!(from_tag("pt_BR.UTF-8"), Some(Locale::PtBr));
        assert_eq!(from_tag("es"), Some(Locale::Es));
        assert_eq!(from_tag("en_US@euro"), Some(Locale::En));
        assert_eq!(from_tag("  es_MX "), Some(Locale::Es));
        assert_eq!(from_tag("ptbr"), None);
        assert_eq!(from_tag(""), None);
    }
}
