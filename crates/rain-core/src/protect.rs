//! Protection list: built-in protected paths and path normalization.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use rain_platform::{Platform, PlatformError, Root};

use crate::fs::{Fs, Metadata};
use crate::messages::USERDATA_IDS;

use unicode_normalization::UnicodeNormalization;

/// Normalizes a path so that comparisons ignore Unicode form and letter case,
/// matching how APFS (case-insensitive, normalization-insensitive) resolves names.
///
/// Each normal component goes through NFD, full Unicode case folding
/// (CaseFolding.txt statuses C and F) and NFC. Full folding is required
/// because APFS resolves names such as `.ßh` to `.ssh`, `ſystem` to `System`,
/// `ﬁ` to `fi` and final `ς` to `σ`; plain lowercasing would miss those.
/// Folding is context-free, so a final sigma is not special. Turkic mappings
/// (status T) are not applied, so `İ` does not match `i`, and default
/// ignorable characters such as zero-width spaces are kept.
///
/// Roots, prefixes and `..` are kept: resolving them is the job of
/// canonicalization. Interior `.` components and redundant separators are
/// dropped by `Path::components`, which does not change what the path names;
/// a leading `.` is kept.
///
/// Components that are not valid UTF-8 are returned byte-for-byte. They are
/// not normalized, so callers that need fail-closed behaviour must handle
/// them explicitly.
pub fn normalize(path: &Path) -> PathBuf {
    path.components()
        .map(|component| match component {
            Component::Normal(name) => normalize_component(name),
            other => other.as_os_str().to_os_string(),
        })
        .collect()
}

fn normalize_component(name: &std::ffi::OsStr) -> OsString {
    match name.to_str() {
        Some(text) => {
            let decomposed: String = text.nfd().collect();
            caseless::default_case_fold_str(&decomposed)
                .nfc()
                .collect::<String>()
                .into()
        }
        None => name.to_os_string(),
    }
}

/// Built-in protected paths, one per line; `~` stands for the home.
const BUILTIN: &str = include_str!("protected.list");

/// Built-in user data, `<id> <path>` per line (FR-004).
const BUILTIN_USER_DATA: &str = include_str!("userdata.list");

/// Claude Code's folder, relative to the home.
const CLAUDE_HOME_REL: &str = ".claude";

/// Reported for a path that cannot be compared, so it fails closed.
const UNCOMPARABLE: &str = "unknown";

/// Why the protection list could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectError {
    /// The home could not be resolved, so home-relative entries cannot be
    /// placed and nothing may be scanned.
    Platform(PlatformError),
    /// A list entry is relative or not fully resolved.
    InvalidEntry(String),
    /// A list entry repeats an earlier one after normalization.
    DuplicateEntry(String),
}

impl fmt::Display for ProtectError {
    // Developer-facing text only; the CLI maps variants to localized messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform(e) => write!(f, "cannot build protection list: {e}"),
            Self::InvalidEntry(l) => write!(f, "invalid protection list entry: {l}"),
            Self::DuplicateEntry(l) => write!(f, "duplicate protection list entry: {l}"),
        }
    }
}

impl std::error::Error for ProtectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Platform(e) => Some(e),
            Self::InvalidEntry(_) | Self::DuplicateEntry(_) => None,
        }
    }
}

impl From<PlatformError> for ProtectError {
    fn from(e: PlatformError) -> Self {
        Self::Platform(e)
    }
}

/// A protected path in both its literal and normalized spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedPattern {
    literal: PathBuf,
    normalized: PathBuf,
}

/// Paths that must never be reported as candidates, whatever a rule or a
/// user-supplied root says.
///
/// Matching is by whole components against both the literal and the
/// normalized form, so `~/.SSH`, `~/.ßh` and an NFD spelling all hit `~/.ssh`
/// while `~/.sshx` does not. Inputs that cannot be compared reliably
/// (relative, non-UTF-8, or with `.`/`..` left over) are treated as protected.
#[derive(Debug, Clone)]
pub struct ProtectList {
    patterns: Vec<NormalizedPattern>,
    user_data: Vec<(&'static str, NormalizedPattern)>,
    identities: BTreeSet<(u64, u64)>,
    /// `(dev, ino)` of every user data entry that exists, with its id.
    user_data_identities: BTreeMap<(u64, u64), &'static str>,
    /// `~/.claude`, which rule roots may not be: only named folders inside
    /// it are. A user supplied root equal to or inside it is refused.
    claude_home: NormalizedPattern,
    claude_home_identity: Option<(u64, u64)>,
    /// #115: `(dev, ino)` of the protected files that have a second name,
    /// read once per run. `None` when the walk could not finish.
    linked: OnceLock<Option<BTreeSet<(u64, u64)>>>,
}

impl ProtectList {
    /// Builds the embedded list, placing `~` entries below the platform home.
    pub fn builtin(platform: &dyn Platform) -> Result<Self, ProtectError> {
        let home = platform.resolve(Root::Home)?;
        let literal = home.join(CLAUDE_HOME_REL);
        let normalized = comparable(&literal)
            .ok_or_else(|| ProtectError::InvalidEntry(CLAUDE_HOME_REL.to_string()))?;
        Ok(Self {
            patterns: parse_list(BUILTIN, &home)?,
            user_data: parse_user_data(BUILTIN_USER_DATA, &home)?,
            identities: BTreeSet::new(),
            user_data_identities: BTreeMap::new(),
            claude_home: NormalizedPattern {
                literal,
                normalized,
            },
            claude_home_identity: None,
            linked: OnceLock::new(),
        })
    }

    /// #115: `(dev, ino)` of the files under the protected roots that have
    /// more than one name. Read once per run, by a walk that does not follow
    /// links. `None` when the walk cannot finish (an unreadable entry, or more
    /// than `budget` entries): then no entry with a second name is cleared.
    pub fn linked_protected(&self, fs: &dyn Fs, budget: usize) -> Option<&BTreeSet<(u64, u64)>> {
        self.linked
            .get_or_init(|| self.walk_linked(fs, budget))
            .as_ref()
    }

    fn walk_linked(&self, fs: &dyn Fs, budget: usize) -> Option<BTreeSet<(u64, u64)>> {
        let mut found = BTreeSet::new();
        let mut pending: Vec<PathBuf> = self.patterns.iter().map(|p| p.literal.clone()).collect();
        let mut read = 0usize;
        while let Some(path) = pending.pop() {
            let meta = match fs.symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            if meta.is_symlink {
                continue;
            }
            if !meta.is_dir {
                if meta.nlink > 1 {
                    found.insert((meta.dev, meta.ino));
                }
                continue;
            }
            for child in fs.read_dir(&path).ok()? {
                read += 1;
                if read > budget {
                    return None;
                }
                pending.push(child.path);
            }
        }
        Some(found)
    }

    /// Records the `(dev, ino)` of every protected path that exists, so a
    /// path that reaches one of them under another name (firmlink, hard
    /// link to a directory, a spelling folding misses) is still caught.
    /// Missing or unreadable entries are skipped: the name check covers them.
    pub fn with_identities(mut self, fs: &dyn Fs) -> Self {
        for pattern in &self.patterns {
            if let Some(identity) = identity_of(fs, &pattern.literal) {
                self.identities.insert(identity);
            }
        }
        self.claude_home_identity = identity_of(fs, &self.claude_home.literal);
        // FR-004: user data is recognised by identity too.
        for (id, pattern) in &self.user_data {
            if let Some(identity) = identity_of(fs, &pattern.literal) {
                self.user_data_identities.insert(identity, id);
            }
        }
        self
    }

    /// True if `canonical` is a protected path or lies below one.
    pub fn is_protected(&self, canonical: &Path) -> bool {
        let Some(normalized) = comparable(canonical) else {
            return true;
        };
        self.patterns
            .iter()
            .any(|p| canonical.starts_with(&p.literal) || normalized.starts_with(&p.normalized))
    }

    /// True if `canonical` is an ancestor of (or equal to) a protected path,
    /// so taking it whole would take protected data with it.
    pub fn contains_protected(&self, canonical: &Path) -> bool {
        let Some(normalized) = comparable(canonical) else {
            return true;
        };
        self.patterns
            .iter()
            .any(|p| p.literal.starts_with(canonical) || p.normalized.starts_with(&normalized))
    }

    /// True if `canonical` is `~/.claude` or lies inside it, by name (case
    /// and Unicode forms as for protection) or because it or an ancestor has
    /// the identity of `~/.claude` (a firmlink spelling). Used for user
    /// supplied roots, which may not be there; named rule roots such as
    /// `~/.claude/cache` are not asked. Paths that cannot be compared, and
    /// ancestors that cannot be read, fail closed.
    pub fn in_claude_home_on(&self, fs: &dyn Fs, canonical: &Path) -> bool {
        let Some(normalized) = comparable(canonical) else {
            return true;
        };
        let home = &self.claude_home;
        if canonical.starts_with(&home.literal) || normalized.starts_with(&home.normalized) {
            return true;
        }
        let Some(identity) = self.claude_home_identity else {
            return false;
        };
        canonical
            .ancestors()
            .any(|ancestor| match fs.symlink_metadata(ancestor) {
                Ok(meta) => (meta.dev, meta.ino) == identity,
                Err(_) => true,
            })
    }

    /// FR-004: the id of the user data entry that `canonical` is, lies inside
    /// or contains, so a candidate like that is never offered. Same name
    /// matching as protection; paths that cannot be compared report a hit.
    pub fn user_data_id(&self, canonical: &Path) -> Option<&'static str> {
        let Some(normalized) = comparable(canonical) else {
            return Some(UNCOMPARABLE);
        };
        self.user_data
            .iter()
            .find(|(_, p)| {
                canonical.starts_with(&p.literal)
                    || normalized.starts_with(&p.normalized)
                    || p.literal.starts_with(canonical)
                    || p.normalized.starts_with(&normalized)
            })
            .map(|(id, _)| *id)
    }

    /// FR-004: the entry whose identity `meta` has when `canonical` is not
    /// already named as one. Names are handled by [`Self::user_data_id`]
    /// (the planner refuses those candidates); this catches another name for
    /// the same file or folder (hard link, firmlink spelling).
    pub fn user_data_alias(&self, canonical: &Path, meta: &Metadata) -> Option<&'static str> {
        let by_name = comparable(canonical).is_some_and(|n| {
            self.user_data
                .iter()
                .any(|(_, p)| canonical.starts_with(&p.literal) || n.starts_with(&p.normalized))
        });
        if by_name {
            return None;
        }
        self.user_data_identities
            .get(&(meta.dev, meta.ino))
            .copied()
    }

    /// Like [`Self::user_data_alias`] for a path and all its ancestors,
    /// read through `fs`. An ancestor that cannot be read fails closed.
    pub fn user_data_alias_on(&self, fs: &dyn Fs, canonical: &Path) -> Option<&'static str> {
        if self.user_data_identities.is_empty() {
            return None;
        }
        canonical
            .ancestors()
            .find_map(|ancestor| match fs.symlink_metadata(ancestor) {
                Ok(meta) => self
                    .user_data_identities
                    .get(&(meta.dev, meta.ino))
                    .copied(),
                Err(_) => Some(UNCOMPARABLE),
            })
    }

    /// FR-004: every user data entry as `(id, path)`, for measuring.
    pub fn user_data_entries(&self) -> impl Iterator<Item = (&'static str, &Path)> + '_ {
        self.user_data
            .iter()
            .map(|(id, p)| (*id, p.literal.as_path()))
    }

    /// FR-004: a copy for measuring user data, read only. The entries
    /// themselves (which may also be protected, like `~/.claude/projects`)
    /// can be opened and walked; everything else stays protected, and no
    /// user data skip applies to the walk. Identities are read again so the
    /// kept protected paths are still recognised under another name.
    pub fn for_measuring_user_data(&self, fs: &dyn Fs) -> Self {
        let inside_entry = |p: &NormalizedPattern| {
            self.user_data.iter().any(|(_, e)| {
                p.literal.starts_with(&e.literal) || p.normalized.starts_with(&e.normalized)
            })
        };
        let patterns: Vec<NormalizedPattern> = self
            .patterns
            .iter()
            .filter(|p| !inside_entry(p))
            .cloned()
            .collect();
        let mut identities = BTreeSet::new();
        for pattern in &patterns {
            if let Some(identity) = identity_of(fs, &pattern.literal) {
                identities.insert(identity);
            }
        }
        Self {
            patterns,
            user_data: Vec::new(),
            identities,
            user_data_identities: BTreeMap::new(),
            claude_home: self.claude_home.clone(),
            claude_home_identity: self.claude_home_identity,
            linked: OnceLock::new(),
        }
    }

    /// Ids present in the user data list, one per entry.
    pub fn user_data_ids(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.user_data.iter().map(|(id, _)| *id)
    }

    /// Test helper: no protected paths, only the given user data text.
    #[cfg(test)]
    pub(crate) fn only_user_data(text: &str, home: &str) -> Self {
        match parse_user_data(text, Path::new(home)) {
            Ok(user_data) => Self {
                patterns: Vec::new(),
                user_data,
                identities: BTreeSet::new(),
                user_data_identities: BTreeMap::new(),
                claude_home: NormalizedPattern {
                    literal: Path::new(home).join(CLAUDE_HOME_REL),
                    normalized: normalize(&Path::new(home).join(CLAUDE_HOME_REL)),
                },
                claude_home_identity: None,
                linked: OnceLock::new(),
            },
            Err(e) => panic!("bad user data text: {e}"),
        }
    }

    /// Name check plus identity check of `canonical` alone, using metadata
    /// the caller already read. Only sound when every ancestor was already
    /// cleared (the walker clears the root with [`Self::is_protected_on`]
    /// and each directory before descending), so it avoids re-reading the
    /// whole ancestor chain for every entry.
    pub fn is_protected_entry(&self, canonical: &Path, meta: &Metadata) -> bool {
        self.is_protected(canonical) || self.identities.contains(&(meta.dev, meta.ino))
    }

    /// Name check plus identity check: `canonical` or any ancestor sharing
    /// the `(dev, ino)` of a protected root makes it protected. An ancestor
    /// that cannot be read fails closed.
    pub fn is_protected_on(&self, fs: &dyn Fs, canonical: &Path) -> bool {
        if self.is_protected(canonical) {
            return true;
        }
        if self.identities.is_empty() {
            return false;
        }
        canonical
            .ancestors()
            .any(|ancestor| match fs.symlink_metadata(ancestor) {
                Ok(meta) => self.identities.contains(&(meta.dev, meta.ino)),
                Err(_) => true,
            })
    }
}

/// Parses a protection list: one path per line, `#` comments and blank
/// lines ignored, `~/` placed below `home`.
///
/// Relative entries, `~` alone, `~user`, `.`/`..` components and entries
/// that normalize to an earlier one are rejected, so a malformed list stops
/// the scan instead of silently protecting less.
fn parse_list(text: &str, home: &Path) -> Result<Vec<NormalizedPattern>, ProtectError> {
    let mut patterns: Vec<NormalizedPattern> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = || ProtectError::InvalidEntry(line.to_string());
        let literal = match line.strip_prefix("~/") {
            Some(rest) if !rest.is_empty() && Path::new(rest).is_relative() => home.join(rest),
            Some(_) => return Err(invalid()),
            None if line.starts_with('/') => PathBuf::from(line),
            None => return Err(invalid()),
        };
        let normalized = comparable(&literal).ok_or_else(invalid)?;
        if patterns.iter().any(|p| p.normalized == normalized) {
            return Err(ProtectError::DuplicateEntry(line.to_string()));
        }
        patterns.push(NormalizedPattern {
            literal,
            normalized,
        });
    }
    Ok(patterns)
}

/// `(dev, ino)` of an existing path, resolved through `fs`; `None` when it
/// is missing or unreadable (the name check covers those).
fn identity_of(fs: &dyn Fs, literal: &Path) -> Option<(u64, u64)> {
    let canonical = fs.canonicalize(literal).ok()?;
    let meta = fs.symlink_metadata(&canonical).ok()?;
    Some((meta.dev, meta.ino))
}

/// Parses the user data list: `<id> <path>` per line. The id must be one
/// of `USERDATA_IDS`; the path goes through the protection list's parser.
fn parse_user_data(
    text: &str,
    home: &Path,
) -> Result<Vec<(&'static str, NormalizedPattern)>, ProtectError> {
    let mut out: Vec<(&'static str, NormalizedPattern)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = || ProtectError::InvalidEntry(line.to_string());
        let (id, path) = line.split_once(char::is_whitespace).ok_or_else(invalid)?;
        let id = USERDATA_IDS
            .iter()
            .copied()
            .find(|known| *known == id)
            .ok_or_else(invalid)?;
        let mut parsed = parse_list(path.trim(), home)?;
        let (Some(pattern), None) = (parsed.pop(), parsed.pop()) else {
            return Err(invalid());
        };
        if out.iter().any(|(_, p)| p.normalized == pattern.normalized) {
            return Err(ProtectError::DuplicateEntry(line.to_string()));
        }
        out.push((id, pattern));
    }
    Ok(out)
}

/// Normalized form of an absolute, fully resolved, UTF-8 path; `None` when
/// the path cannot be compared safely.
fn comparable(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let clean = path.components().all(|c| match c {
        Component::Normal(name) => name.to_str().is_some(),
        Component::RootDir | Component::Prefix(_) => true,
        Component::CurDir | Component::ParentDir => false,
    });
    clean.then(|| normalize(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    use unicode_normalization::UnicodeNormalization;

    fn n(s: &str) -> PathBuf {
        normalize(Path::new(s))
    }

    fn raw(s: &str) -> OsString {
        n(s).into_os_string()
    }

    /// Groups of spellings that a case- and normalization-insensitive
    /// filesystem treats as the same text.
    pub(super) const EQUIVALENT: &[&[&str]] = &[
        &["a", "A"],
        &["x", "X"],
        &["1"],
        &["-"],
        &[
            "ss",
            "SS",
            "sS",
            "Ss",
            "\u{df}",
            "\u{1e9e}",
            "\u{17f}s",
            "\u{17f}\u{17f}",
            "S\u{17f}",
        ],
        &["s", "S", "\u{17f}"],
        &["fi", "FI", "Fi", "fI", "\u{fb01}"],
        &["k", "K", "\u{212a}"],
        &["\u{3c9}", "\u{3a9}", "\u{2126}"],
        &["\u{3c3}", "\u{3a3}", "\u{3c2}"],
        &["\u{3b1}", "\u{391}"],
        &["\u{e9}", "\u{c9}", "e\u{301}", "E\u{301}"],
        // Combining marks with different canonical classes, in both orders.
        &[
            "a\u{323}\u{301}",
            "a\u{301}\u{323}",
            "A\u{301}\u{323}",
            "\u{1ea1}\u{301}",
            "\u{1ea0}\u{301}",
        ],
        // Precomposed Hangul syllable and its conjoining jamo.
        &["\u{d55c}", "\u{1112}\u{1161}\u{11ab}"],
        &["\u{1c6}", "\u{1c5}", "\u{1c4}"],
    ];

    /// Two names built from the same groups, with an independent spelling
    /// chosen per group on each side.
    fn equivalent_names() -> impl Strategy<Value = (String, String)> {
        let group = (0..EQUIVALENT.len()).prop_flat_map(|g| {
            let len = EQUIVALENT[g].len();
            (Just(g), 0..len, 0..len)
        });
        prop::collection::vec(group, 1..8).prop_map(|parts| {
            let mut left = String::new();
            let mut right = String::new();
            for (g, i, j) in parts {
                left.push_str(EQUIVALENT[g][i]);
                right.push_str(EQUIVALENT[g][j]);
            }
            (left, right)
        })
    }

    fn any_path() -> impl Strategy<Value = String> {
        let pool: Vec<&str> = EQUIVALENT.iter().flat_map(|g| g.iter().copied()).collect();
        let piece = prop_oneof![
            any::<char>().prop_map(String::from),
            prop::sample::select(pool).prop_map(String::from),
            Just("/".to_string()),
            Just(".".to_string()),
        ];
        prop::collection::vec(piece, 0..16).prop_map(|v| v.concat().replace('\0', ""))
    }

    proptest! {
        // FR-007
        #[test]
        fn nfd_and_nfc_normalize_equal((a, b) in equivalent_names()) {
            let nfc = format!("/Users/{}/{}", a.nfc(), b.nfc());
            let nfd = format!("/Users/{}/{}", a.nfd(), b.nfd());
            prop_assert_eq!(n(&nfc), n(&nfd));
        }

        // FR-007
        #[test]
        fn case_variants_normalize_equal((a, b) in equivalent_names()) {
            prop_assert_eq!(
                raw(&format!("/Users/{a}")),
                raw(&format!("/uSERs/{b}"))
            );
        }

        // FR-007
        #[test]
        fn normalize_is_idempotent(s in any_path()) {
            let once = n(&s);
            prop_assert_eq!(normalize(&once).into_os_string(), once.into_os_string());
        }
    }

    // FR-007
    #[test]
    fn full_case_folding_matches_protected_names() {
        assert_eq!(n("~/.\u{df}h"), n("~/.ssh"));
        assert_eq!(n("/\u{17f}ystem"), n("/System"));
        assert_eq!(n("~/Library/Me\u{df}ages"), n("~/Library/Messages"));
        assert_eq!(n("~/Library/Keychain\u{17f}"), n("~/Library/Keychains"));
        assert_eq!(n("/\u{fb01}"), n("/fi"));
        assert_eq!(n("/\u{212a}"), n("/k"));
        assert_eq!(n("/\u{3a3}\u{391}\u{3a3}"), n("/\u{3c3}\u{3b1}\u{3c3}"));
    }

    // FR-007
    #[test]
    fn dotted_capital_i_does_not_match_plain_i() {
        assert_ne!(n("/\u{130}"), n("/i"));
    }

    // FR-007
    #[test]
    fn zero_width_characters_are_not_ignored() {
        assert_ne!(n("/s\u{200b}sh"), n("/ssh"));
        assert_ne!(n("/ss\u{200d}h"), n("/ssh"));
    }

    // FR-007
    #[test]
    fn decomposed_uppercase_matches_composed_lowercase() {
        assert_eq!(
            normalize(Path::new("/Users/x/RE\u{301}SUME\u{301}")),
            normalize(Path::new("/users/X/r\u{e9}sum\u{e9}"))
        );
    }

    // FR-007
    #[test]
    fn root_parent_and_empty_are_preserved() {
        assert_eq!(raw(""), "");
        assert_eq!(raw("/"), "/");
        assert_eq!(raw("/A/B/../C"), "/a/b/../c");
        assert_eq!(raw("../A"), "../a");
        assert_eq!(raw("Rel/X"), "rel/x");
    }

    // FR-007
    #[test]
    fn leading_dot_is_kept_and_interior_dots_are_dropped() {
        assert_eq!(raw("./A"), "./a");
        assert_eq!(raw("/A/./B/."), "/a/b");
    }

    // FR-007
    #[test]
    fn redundant_separators_are_collapsed() {
        assert_eq!(raw("/A//B/"), "/a/b");
    }

    // FR-007
    #[cfg(unix)]
    #[test]
    fn non_utf8_component_is_kept_verbatim() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let raw = OsStr::from_bytes(b"\xff\xfeX");
        let input = Path::new("/ABC").join(raw).join("D\u{e9}");
        let expected = Path::new("/abc").join(raw).join("d\u{e9}");
        assert_eq!(normalize(&input), expected);
    }
}

#[cfg(test)]
mod list_tests {
    use super::tests::EQUIVALENT;
    use super::*;
    use crate::fs::{FakeFs, Metadata};
    use proptest::prelude::*;
    use rain_platform::Os;
    use std::io;
    use std::time::SystemTime;
    use unicode_normalization::UnicodeNormalization;

    const HOME: &str = "/Users/Tester";

    /// Returns a fixed, already canonical home. `FakePlatform` is not used
    /// because it does not canonicalize, so it cannot stand in for a real root.
    struct HomeAt(Result<PathBuf, PlatformError>);

    impl Platform for HomeAt {
        fn resolve(&self, _: Root) -> Result<PathBuf, PlatformError> {
            self.0.clone()
        }
        fn is_root_user(&self) -> bool {
            false
        }
        fn os(&self) -> Os {
            Os::Macos
        }
    }

    fn list_for(home: &str) -> ProtectList {
        match ProtectList::builtin(&HomeAt(Ok(PathBuf::from(home)))) {
            Ok(list) => list,
            Err(e) => panic!("builtin failed: {e}"),
        }
    }

    fn list() -> ProtectList {
        list_for(HOME)
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s.replace('~', HOME))
    }

    const REQUIRED: &[&str] = &[
        "~/.ssh",
        "~/.gnupg",
        "~/Library/Keychains",
        "/private",
        "~/Documents",
        "~/Desktop",
        "~/Downloads",
        "~/Pictures/Photos Library.photoslibrary",
        "~/Library/Photos",
        "~/Library/Mail",
        "~/Library/Messages",
        "/System",
        "/usr",
        "~/Library/Mobile Documents",
        "~/Library/CloudStorage",
        "~/Library/Application Support/MobileSync",
        "~/Library/Group Containers",
        "/Applications",
        "/Library",
        "~/Applications",
        "/Volumes",
        "/opt",
        "~/Library/Safari",
        "~/Library/Cookies",
        "~/Library/Notes",
        "~/Library/Application Support/AddressBook",
        "~/Library/Application Support/Calendars",
        "~/Library/Application Support/1Password",
        "~/Library/Application Support/Bitwarden",
        "~/.aws",
        "~/.kube",
        "~/.config/gcloud",
        "~/.docker",
        "~/.password-store",
        // FR-043
        "~/Library/Caches/CloudKit",
        "~/Library/Caches/com.apple.bird",
        "~/Library/Caches/docker-secrets-engine",
        // FR-001 (6.4)
        "~/Library/Caches/pypoetry/virtualenvs",
        // ADR 0006 §5: the cleaning log is never a candidate.
        "~/Library/Logs/Rain",
    ];

    /// Splits text into tokens that each match one spelling in `EQUIVALENT`
    /// (multi-letter spellings first), or a literal character.
    fn tokens(text: &str) -> Vec<Result<usize, char>> {
        let lower = text.to_lowercase();
        let mut out = Vec::new();
        let mut rest = lower.as_str();
        while let Some(c) = rest.chars().next() {
            let single = &rest[..c.len_utf8()];
            let hit = ["ss", "fi", single]
                .into_iter()
                .filter(|t| rest.starts_with(t))
                .find_map(|t| {
                    EQUIVALENT
                        .iter()
                        .position(|g| g.contains(&t))
                        .map(|g| (g, t.len()))
                });
            match hit {
                Some((g, len)) => {
                    out.push(Ok(g));
                    rest = &rest[len..];
                }
                None => {
                    out.push(Err(c));
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        out
    }

    /// A spelling of `path` that APFS treats as the same name: every
    /// foldable token is replaced by a random equivalent (ß/ss, ſ/s, Kelvin
    /// K, ligatures, Greek, mixed case) and the result is NFC or NFD.
    fn spelling_of(path: String) -> impl Strategy<Value = String> {
        let toks = tokens(&path);
        let n = toks.len();
        (
            prop::collection::vec(any::<usize>(), n),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(move |(picks, upper_literal, nfd)| {
                let mut out = String::new();
                for (tok, pick) in toks.iter().zip(picks) {
                    match tok {
                        Ok(g) => out.push_str(EQUIVALENT[*g][pick % EQUIVALENT[*g].len()]),
                        Err(c) if upper_literal => out.extend(c.to_uppercase()),
                        Err(c) => out.push(*c),
                    }
                }
                if nfd {
                    out.nfd().collect()
                } else {
                    out.nfc().collect()
                }
            })
    }

    fn protected_variant() -> impl Strategy<Value = String> {
        let suffix = prop_oneof![
            Just(String::new()),
            Just("/id_ed25519".to_string()),
            Just("/a/b".to_string()),
        ];
        (prop::sample::select(REQUIRED), suffix)
            .prop_flat_map(|(base, suffix)| spelling_of(format!("{}{suffix}", p(base).display())))
    }

    /// Every ancestor of a required entry, as a string.
    fn required_ancestors() -> Vec<String> {
        let mut out: Vec<String> = REQUIRED
            .iter()
            .flat_map(|base| {
                p(base)
                    .ancestors()
                    .skip(1)
                    .map(|a| a.display().to_string())
                    .collect::<Vec<_>>()
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        // FR-007
        #[test]
        fn protected_under_any_case_or_normalization(path in protected_variant()) {
            prop_assert!(list().is_protected(Path::new(&path)), "{path:?}");
        }

        // FR-007: any spelling of an ancestor still contains protected data.
        #[test]
        fn ancestor_spelling_contains_protected(
            path in prop::sample::select(required_ancestors()).prop_flat_map(spelling_of)
        ) {
            prop_assert!(list().contains_protected(Path::new(&path)), "{path:?}");
        }
    }

    // FR-007
    #[test]
    fn literal_form_is_protected() {
        let list = list();
        for base in REQUIRED {
            assert!(list.is_protected(&p(base)), "{base}");
            assert!(list.is_protected(&p(base).join("child")), "{base}");
        }
        // Covered by a broader entry rather than listed on their own.
        for covered in ["/private/var", "/Library/Keychains", "/private/var/folders"] {
            assert!(list.is_protected(Path::new(covered)), "{covered}");
        }
    }

    // FR-007: a home spelling that folding does not map to itself (dotted
    // capital I) still matches literally and in other cases below it.
    #[test]
    fn literal_home_spelling_is_matched() {
        let home = "/Users/\u{130}stanbul";
        let list = list_for(home);
        assert!(list.is_protected(&Path::new(home).join(".ssh")));
        assert!(list.is_protected(&Path::new(home).join(".SSH/config")));
    }

    // FR-007
    #[test]
    fn matching_is_by_whole_components() {
        let list = list();
        for free in [
            "~/.sshx",
            "~/.ssh-old",
            "~/Documentsx",
            "/Systemx",
            "/usrlocal",
            "~/Library/Caches/com.example",
            "~/Library/Logs/x.log",
            "~/Library/MailData",
            "/Applicationsx",
            "/Volumesx",
            "~/Library/CloudStorageOld",
            "~/.config/other",
        ] {
            assert!(!list.is_protected(&p(free)), "{free}");
        }
    }

    // FR-007
    #[test]
    fn parent_of_protected_is_not_candidate() {
        let list = list();
        for parent in [
            "/",
            "/Users",
            HOME,
            "~/Library",
            "~/Pictures",
            "~/.config",
            "~/Library/Caches",
        ] {
            let parent = p(parent);
            assert!(list.contains_protected(&parent), "{}", parent.display());
            assert!(!list.is_protected(&parent), "{}", parent.display());
        }
        assert!(list.contains_protected(&p("/USERS/tester/LIBRARY")));
        assert!(!list.contains_protected(&p("~/Library/Caches/com.example")));
        assert!(!list.contains_protected(&p("~/Projects/node_modules")));
    }

    // FR-007: the M1 rules scan these, so they must stay unprotected.
    #[test]
    fn rule_roots_are_not_protected() {
        let list = list();
        for free in [
            "~/Library/Caches",
            "~/Library/Logs",
            "~/Library/Developer/Xcode/DerivedData",
            "~/Library/Developer/Xcode/DerivedData/App-abc",
        ] {
            assert!(!list.is_protected(&p(free)), "{free}");
            // ~/Library/Logs holds the cleaning log (protected), so the root
            // contains a protected folder; the rule still scans it and refuses
            // that child (ADR 0006 §5).
            if free != "~/Library/Caches" && free != "~/Library/Logs" {
                assert!(!list.contains_protected(&p(free)), "{free}");
            }
        }
    }

    // ADR 0006 §5: the cleaning log folder is refused as a candidate.
    #[test]
    fn the_cleaning_log_folder_is_protected_and_its_root_is_not() {
        let list = list();
        assert!(list.is_protected(&p("~/Library/Logs/Rain")));
        assert!(list.is_protected(&p("~/Library/Logs/Rain/clean.jsonl")));
        assert!(!list.is_protected(&p("~/Library/Logs/OtherApp")));
    }

    // FR-007
    #[test]
    fn trailing_slash_does_not_change_the_answer() {
        let list = list();
        assert!(list.is_protected(&p("~/.ssh/")));
        assert!(list.contains_protected(Path::new("/Users/")));
        assert!(!list.is_protected(Path::new("/Users/")));
    }

    // FR-007
    #[test]
    fn home_equal_to_users_protects_below_but_not_itself() {
        let list = list_for("/Users");
        assert!(list.contains_protected(Path::new("/Users")));
        assert!(!list.is_protected(Path::new("/Users")));
        assert!(list.is_protected(Path::new("/Users/.ssh")));
    }

    fn literals(text: &str) -> Result<Vec<PathBuf>, ProtectError> {
        parse_list(text, Path::new(HOME)).map(|v| v.into_iter().map(|p| p.literal).collect())
    }

    // FR-007
    #[test]
    fn builtin_entries_are_absolute_and_unique() {
        let entries = match literals(BUILTIN) {
            Ok(e) => e,
            Err(e) => panic!("builtin list is invalid: {e}"),
        };
        assert!(entries.iter().all(|e| e.is_absolute()));
        let mut normalized: Vec<_> = entries.iter().map(|e| normalize(e)).collect();
        normalized.sort();
        normalized.dedup();
        assert_eq!(normalized.len(), entries.len());
        for base in REQUIRED {
            assert!(entries.contains(&p(base)), "{base} missing from the list");
        }
    }

    // FR-007
    #[test]
    fn parse_skips_comments_and_blank_lines() {
        assert_eq!(
            literals("# c\n\n  /System  \n~/.ssh\n"),
            Ok(vec![PathBuf::from("/System"), p("~/.ssh")])
        );
    }

    // FR-007
    #[test]
    fn parse_rejects_invalid_entries() {
        for bad in [
            "System",
            "~",
            "~/",
            "~user/x",
            "./x",
            "/a/../b",
            "~/a/../../etc",
            "/a\n/A",
            "~/.SSH\n~/.ssh",
        ] {
            assert!(literals(bad).is_err(), "{bad:?}");
        }
    }

    // FR-007
    #[test]
    fn residual_dot_components_fail_closed() {
        let list = list();
        for odd in [
            "~/Library/Caches/../../.ssh",
            "~/Library/Caches/..",
            "./x",
            "x/y",
            "",
        ] {
            let path = p(odd);
            assert!(list.is_protected(&path), "{odd}");
            assert!(list.contains_protected(&path), "{odd}");
        }
    }

    // FR-007
    #[cfg(unix)]
    #[test]
    fn non_utf8_component_fails_closed() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let list = list();
        let path = p("~/Library/Caches").join(OsStr::from_bytes(b"\xffx"));
        assert!(list.is_protected(&path));
        assert!(list.contains_protected(&path));
    }

    // FR-007: the platform accepts these homes; the protection list must not.
    #[test]
    fn home_inside_system_locations_is_protected() {
        for home in [
            "/System",
            "/usr",
            "/private/var",
            "/private/var/root",
            "/usr/local/u",
        ] {
            let list = list_for(home);
            let home = Path::new(home);
            assert!(list.is_protected(home), "{}", home.display());
            assert!(list.is_protected(&home.join("Library/Caches/x")));
        }
    }

    // FR-007
    #[test]
    fn unresolvable_home_is_an_error() {
        let err = ProtectList::builtin(&HomeAt(Err(PlatformError::HomeMissing)));
        assert_eq!(
            err.map(|_| ()),
            Err(ProtectError::Platform(PlatformError::HomeMissing))
        );
    }

    fn dir(dev: u64, ino: u64) -> Metadata {
        Metadata {
            is_dir: true,
            is_symlink: false,
            dev,
            ino,
            nlink: 2,
            blocks: 0,
            len: 0,
            mtime: SystemTime::UNIX_EPOCH,
        }
    }

    /// `~/.ssh` also reachable as `/Users/Shared/Alias`, as a firmlink or a
    /// hard-linked directory would make it.
    fn aliased_fs() -> FakeFs {
        let mut fs = FakeFs::new();
        fs.insert("/", dir(1, 2))
            .insert("/Users", dir(1, 3))
            .insert(HOME, dir(1, 4))
            .insert(p("~/.ssh"), dir(1, 50))
            .insert("/Users/Shared", dir(1, 5))
            .insert("/Users/Shared/Alias", dir(1, 50))
            .insert("/Users/Shared/Alias/keys", dir(1, 51))
            .insert("/Users/Shared/Other", dir(1, 60))
            .insert("/Users/Shared/Other/f", dir(1, 61));
        fs
    }

    // FR-007
    #[test]
    fn ancestor_with_protected_identity_is_protected() {
        let fs = aliased_fs();
        let list = list().with_identities(&fs);
        let alias = Path::new("/Users/Shared/Alias/keys");
        assert!(!list.is_protected(alias), "name check alone misses it");
        assert!(list.is_protected_on(&fs, alias));
        assert!(list.is_protected_on(&fs, Path::new("/Users/Shared/Alias")));
        assert!(!list.is_protected_on(&fs, Path::new("/Users/Shared/Other/f")));
    }

    // FR-007
    #[test]
    fn identity_check_still_applies_names() {
        let fs = aliased_fs();
        let list = list().with_identities(&fs);
        assert!(list.is_protected_on(&fs, &p("~/.SSH/config")));
    }

    // FR-007
    #[test]
    fn unreadable_ancestor_fails_closed() {
        let mut fs = aliased_fs();
        fs.fail_with("/Users/Shared/Other", io::ErrorKind::PermissionDenied);
        let list = list().with_identities(&fs);
        assert!(list.is_protected_on(&fs, Path::new("/Users/Shared/Other/f")));
    }

    // FR-007: the walker checks each entry with the metadata it already has,
    // since its ancestors were checked on the way down.
    #[test]
    fn entry_check_uses_name_and_given_identity() {
        let fs = aliased_fs();
        let list = list().with_identities(&fs);
        let alias = Path::new("/Users/Shared/Alias");
        let other = Path::new("/Users/Shared/Other");
        let meta = |ino| match fs.symlink_metadata(if ino == 50 { alias } else { other }) {
            Ok(m) => m,
            Err(e) => panic!("{e}"),
        };
        assert!(list.is_protected_entry(alias, &meta(50)));
        assert!(!list.is_protected_entry(other, &meta(60)));
        assert!(list.is_protected_entry(&p("~/.ssh"), &meta(60)));
    }
}

#[cfg(test)]
mod caches_tests {
    use super::*;
    use crate::fs::{FakeFs, Metadata};
    use crate::model::{ScanReport, SkipReason};
    use crate::planner::{scan, ResolvedRoots, ScanContext};
    use crate::rule::RuleContext;
    use crate::rules;
    use rain_platform::Os;
    #[cfg(unix)]
    use std::ffi::OsStr;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, SystemTime};
    use unicode_normalization::UnicodeNormalization;

    const HOME: &str = "/Users/Tester";
    const CACHES: &str = "/Users/Tester/Library/Caches";
    const NAMES: [&str; 3] = ["CloudKit", "com.apple.bird", "docker-secrets-engine"];

    struct HomeAt(PathBuf);

    impl Platform for HomeAt {
        fn resolve(&self, _: Root) -> Result<PathBuf, PlatformError> {
            Ok(self.0.clone())
        }
        fn is_root_user(&self) -> bool {
            false
        }
        fn os(&self) -> Os {
            Os::Macos
        }
    }

    fn meta(is_dir: bool, ino: u64, blocks: u64) -> Metadata {
        Metadata {
            is_dir,
            is_symlink: false,
            dev: 1,
            ino,
            nlink: if is_dir { 2 } else { 1 },
            blocks,
            len: blocks * 512,
            mtime: SystemTime::UNIX_EPOCH,
        }
    }

    fn scan_caches(fs: &dyn Fs, home: &Path) -> ScanReport {
        let protect = match ProtectList::builtin(&HomeAt(home.to_path_buf())) {
            Ok(list) => list.with_identities(fs),
            Err(e) => panic!("builtin failed: {e}"),
        };
        let library = home.join("Library");
        let roots = ResolvedRoots {
            home: home.to_path_buf(),
            caches: library.join("Caches"),
            logs: library.join("Logs"),
        };
        let ctx = ScanContext {
            fs,
            protect: &protect,
            roots: &roots,
            rule_ctx: RuleContext {
                min_age_days: 0,
                user_paths: Vec::new(),
                now: SystemTime::UNIX_EPOCH + Duration::from_secs(86_400),
            },
            tools: &crate::tools::NoTools,
            threads: Some(1),
        };
        let selected = match rules::select(&["sys.user-caches"]) {
            Ok(selected) => selected,
            Err(e) => panic!("select failed: {e}"),
        };
        match scan(&selected, &ctx, &AtomicBool::new(false)) {
            Ok(report) => report,
            Err(e) => panic!("scan failed: {e}"),
        }
    }

    fn variants(name: &str) -> Vec<String> {
        let mut out = vec![
            name.to_string(),
            name.to_uppercase(),
            name.to_lowercase(),
            name.nfd().collect(),
            name.nfc().collect(),
        ];
        out.sort();
        out.dedup();
        out
    }

    fn assert_skipped(name: &str) {
        let caches = Path::new(CACHES);
        for spelling in variants(name) {
            let target = caches.join(&spelling);
            let mut fs = FakeFs::new();
            fs.insert("/Users", meta(true, 100, 0))
                .insert(HOME, meta(true, 101, 0))
                .insert("/Users/Tester/Library", meta(true, 102, 0))
                .insert(CACHES, meta(true, 103, 0))
                .insert(&target, meta(true, 200, 0))
                .insert(target.join("secret.db"), meta(false, 201, 64))
                .insert(caches.join("free"), meta(false, 300, 4));
            let report = scan_caches(&fs, Path::new(HOME));

            let paths: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
            assert_eq!(paths, vec![caches.join("free").as_path()], "{spelling}");
            assert_eq!(report.total_bytes, 4 * 512, "{spelling}");
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.path == target && s.reason == SkipReason::Protected),
                "{spelling} not skipped as protected"
            );
        }
    }

    /// `~/Library/Caches` with an ordinary cache and the given children; the
    /// non-UTF-8 names are built from bytes.
    #[cfg(unix)]
    fn caches_with_raw_names(raw: &[&[u8]], inside_ok: &[&[u8]]) -> FakeFs {
        use std::os::unix::ffi::OsStrExt;
        let caches = Path::new(CACHES);
        let mut fs = FakeFs::new();
        fs.insert("/Users", meta(true, 100, 0))
            .insert(HOME, meta(true, 101, 0))
            .insert("/Users/Tester/Library", meta(true, 102, 0))
            .insert(CACHES, meta(true, 103, 0))
            .insert(caches.join("free"), meta(false, 300, 4))
            .insert(caches.join("ok"), meta(true, 310, 0))
            .insert(caches.join("ok/x"), meta(false, 311, 8));
        for (i, name) in raw.iter().enumerate() {
            fs.insert(
                caches.join(OsStr::from_bytes(name)),
                meta(false, 400 + i as u64, 64),
            );
        }
        for (i, name) in inside_ok.iter().enumerate() {
            fs.insert(
                caches.join("ok").join(OsStr::from_bytes(name)),
                meta(false, 500 + i as u64, 64),
            );
        }
        fs
    }

    // #119, NFR-005: a child of a rule root whose name is not UTF-8 cannot be
    // compared with the protection list, so it fails closed: it is reported as
    // protected, never offered, and its ordinary siblings are not affected.
    #[cfg(unix)]
    #[test]
    fn non_utf8_child_of_a_rule_root_is_reported_as_protected() {
        use std::os::unix::ffi::OsStrExt;
        let raw: &[&[u8]] = &[b"\xff", b"bad\xfe\xfdname", b"\xc3("];
        let fs = caches_with_raw_names(raw, &[]);
        let report = scan_caches(&fs, Path::new(HOME));
        let caches = Path::new(CACHES);
        for name in raw {
            let path = caches.join(OsStr::from_bytes(name));
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.path == path && s.reason == SkipReason::Protected),
                "{name:?} not reported as protected: {:?}",
                report.skipped
            );
            assert!(
                report.items.iter().all(|i| i.path != path),
                "{name:?} offered"
            );
        }
        let offered: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
        assert_eq!(
            offered,
            vec![caches.join("free").as_path(), caches.join("ok").as_path()]
        );
        assert_eq!(report.total_bytes, (4 + 8) * 512);
    }

    // #119: a non-UTF-8 name inside a candidate makes the whole candidate
    // refused (it could hold something the list would have protected).
    #[cfg(unix)]
    #[test]
    fn non_utf8_name_inside_a_candidate_refuses_the_candidate() {
        let fs = caches_with_raw_names(&[], &[b"inner\xff"]);
        let report = scan_caches(&fs, Path::new(HOME));
        let caches = Path::new(CACHES);
        let offered: Vec<&Path> = report.items.iter().map(|i| i.path.as_path()).collect();
        assert_eq!(offered, vec![caches.join("free").as_path()]);
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.path == caches.join("ok") && s.reason == SkipReason::Protected),
            "{:?}",
            report.skipped
        );
        assert_eq!(report.total_bytes, 4 * 512);
    }

    // FR-043
    #[test]
    fn user_caches_skips_cloudkit() {
        assert_skipped("CloudKit");
    }

    // FR-043
    #[test]
    fn user_caches_skips_com_apple_bird() {
        assert_skipped("com.apple.bird");
    }

    // FR-043
    #[test]
    fn user_caches_skips_docker_secrets_engine() {
        assert_skipped("docker-secrets-engine");
    }

    // FR-043
    #[test]
    fn decomposed_accented_spelling_matches_composed_entry() {
        let list = match ProtectList::builtin(&HomeAt(PathBuf::from(HOME))) {
            Ok(list) => list,
            Err(e) => panic!("builtin failed: {e}"),
        };
        for name in NAMES {
            for spelling in variants(name) {
                let path = Path::new(CACHES).join(&spelling);
                assert!(list.is_protected(&path), "{spelling}");
                assert!(list.is_protected(&path.join("child")), "{spelling}");
            }
        }
        let nfd_home: String = "/Users/Tést".nfd().collect();
        let list = match ProtectList::builtin(&HomeAt(PathBuf::from("/Users/Tést"))) {
            Ok(list) => list,
            Err(e) => panic!("builtin failed: {e}"),
        };
        for name in NAMES {
            let path = Path::new(&nfd_home).join("Library/Caches").join(name);
            assert!(list.is_protected(&path), "{name}");
        }
    }
}

#[cfg(test)]
mod engines_tests {
    use super::*;
    use crate::fs::{FakeFs, Metadata};
    use crate::model::{ScanReport, SkipReason};
    use crate::planner::{scan, ResolvedRoots, ScanContext};
    use crate::rule::RuleContext;
    use crate::rules;
    use rain_platform::Os;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, SystemTime};
    use unicode_normalization::UnicodeNormalization;

    const HOME: &str = "/Users/Tester";

    struct HomeAt(PathBuf);

    impl Platform for HomeAt {
        fn resolve(&self, _: Root) -> Result<PathBuf, PlatformError> {
            Ok(self.0.clone())
        }
        fn is_root_user(&self) -> bool {
            false
        }
        fn os(&self) -> Os {
            Os::Macos
        }
    }

    fn meta(is_dir: bool, ino: u64, blocks: u64) -> Metadata {
        Metadata {
            is_dir,
            is_symlink: false,
            dev: 1,
            ino,
            nlink: if is_dir { 2 } else { 1 },
            blocks,
            len: blocks * 512,
            mtime: SystemTime::UNIX_EPOCH,
        }
    }

    fn builtin() -> ProtectList {
        match ProtectList::builtin(&HomeAt(PathBuf::from(HOME))) {
            Ok(list) => list,
            Err(e) => panic!("builtin failed: {e}"),
        }
    }

    /// Case and Unicode spellings of a home-relative path.
    fn variants(rel: &str) -> Vec<String> {
        let mut out = vec![
            rel.to_string(),
            rel.to_uppercase(),
            rel.to_lowercase(),
            rel.nfd().collect(),
            rel.nfc().collect(),
        ];
        out.sort();
        out.dedup();
        out
    }

    /// Scans `--path <target>` with the generic `proj.node-modules` rule
    /// over a stale project that would otherwise be a candidate.
    fn scan_engine_dir(target: &Path) -> ScanReport {
        let mut fs = FakeFs::new();
        let mut dir = PathBuf::new();
        for (ino, c) in (100..).zip(target.components()) {
            dir.push(c);
            fs.insert(&dir, meta(true, ino, 0));
        }
        let project = target.join("proj");
        fs.insert(&project, meta(true, 200, 0))
            .insert(project.join("package.json"), meta(false, 201, 1))
            .insert(project.join("node_modules"), meta(true, 202, 0))
            .insert(project.join("node_modules/a.js"), meta(false, 203, 64));
        let home = Path::new(HOME);
        let protect = builtin().with_identities(&fs);
        let library = home.join("Library");
        let roots = ResolvedRoots {
            home: home.to_path_buf(),
            caches: library.join("Caches"),
            logs: library.join("Logs"),
        };
        let ctx = ScanContext {
            fs: &fs,
            protect: &protect,
            roots: &roots,
            rule_ctx: RuleContext {
                min_age_days: 0,
                user_paths: vec![target.to_path_buf()],
                now: SystemTime::UNIX_EPOCH + Duration::from_secs(86_400),
            },
            tools: &crate::tools::NoTools,
            threads: Some(1),
        };
        let selected = match rules::select(&["proj.node-modules"]) {
            Ok(selected) => selected,
            Err(e) => panic!("select failed: {e}"),
        };
        match scan(&selected, &ctx, &AtomicBool::new(false)) {
            Ok(report) => report,
            Err(e) => panic!("scan failed: {e}"),
        }
    }

    fn assert_engine_protected(rel: &str) {
        let list = builtin();
        for spelling in variants(rel) {
            let target = Path::new(HOME).join(&spelling);
            assert!(list.is_protected(&target), "{spelling}");
            assert!(
                list.is_protected(&target.join("Data/disk.raw")),
                "{spelling}"
            );
            let report = scan_engine_dir(&target);
            assert!(report.items.is_empty(), "{spelling} listed");
            assert_eq!(report.total_bytes, 0, "{spelling}");
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|s| s.reason == SkipReason::Protected
                        && (target.starts_with(&s.path) || s.path.starts_with(&target))),
                "{spelling} not skipped as protected: {:?}",
                report.skipped
            );
        }
    }

    // FR-020
    #[test]
    fn docker_desktop_container_is_protected() {
        assert_engine_protected("Library/Containers/com.docker.docker");
    }

    // FR-020
    #[test]
    fn docker_group_container_is_protected() {
        assert_engine_protected("Library/Group Containers/group.com.docker");
    }

    // FR-020
    #[test]
    fn orbstack_data_is_protected() {
        assert_engine_protected(".orbstack");
    }

    // FR-020
    #[test]
    fn colima_data_is_protected() {
        assert_engine_protected(".colima");
    }

    // FR-020
    #[test]
    fn lima_data_and_ssh_key_are_protected() {
        assert_engine_protected(".lima/_config/user");
    }

    // FR-020
    #[test]
    fn podman_config_and_auth_are_protected() {
        assert_engine_protected(".config/containers/auth.json");
    }

    // FR-020
    #[test]
    fn rancher_desktop_data_is_protected() {
        assert_engine_protected("Library/Application Support/rancher-desktop");
    }

    // FR-020
    #[test]
    fn rd_folder_is_protected() {
        assert_engine_protected(".rd");
    }

    // FR-020
    #[test]
    fn podman_data_is_protected() {
        assert_engine_protected(".local/share/containers");
    }

    // FR-007
    #[test]
    fn claude_json_is_protected() {
        assert_engine_protected(".claude.json");
    }

    // FR-007
    #[test]
    fn claude_credentials_is_protected() {
        assert_engine_protected(".claude/.credentials.json");
    }

    // FR-007
    #[test]
    fn claude_settings_is_protected() {
        assert_engine_protected(".claude/settings.json");
    }

    // FR-007
    #[test]
    fn claude_local_settings_is_protected() {
        assert_engine_protected(".claude/settings.local.json");
    }

    // FR-007
    #[test]
    fn claude_projects_is_protected() {
        assert_engine_protected(".claude/projects");
    }

    // FR-007
    #[test]
    fn claude_history_is_protected() {
        assert_engine_protected(".claude/history.jsonl");
    }

    // FR-007
    #[test]
    fn claude_todos_is_protected() {
        assert_engine_protected(".claude/todos");
    }

    // FR-007
    #[test]
    fn claude_file_history_is_protected() {
        assert_engine_protected(".claude/file-history");
    }

    // FR-007
    #[test]
    fn claude_sessions_is_protected() {
        assert_engine_protected(".claude/sessions");
    }

    // FR-007
    #[test]
    fn claude_plans_is_protected() {
        assert_engine_protected(".claude/plans");
    }

    // FR-007
    #[test]
    fn claude_backups_is_protected() {
        assert_engine_protected(".claude/backups");
    }

    // FR-007
    #[test]
    fn claude_md_is_protected() {
        assert_engine_protected(".claude/CLAUDE.md");
    }

    // FR-007
    #[test]
    fn claude_agents_is_protected() {
        assert_engine_protected(".claude/agents");
    }

    // FR-007
    #[test]
    fn claude_commands_is_protected() {
        assert_engine_protected(".claude/commands");
    }

    // FR-007
    #[test]
    fn claude_skills_is_protected() {
        assert_engine_protected(".claude/skills");
    }

    // FR-007
    #[test]
    fn claude_plugins_is_protected() {
        assert_engine_protected(".claude/plugins");
    }

    // FR-007
    #[test]
    fn claude_hooks_is_protected() {
        assert_engine_protected(".claude/hooks");
    }

    // FR-007
    #[test]
    fn claude_output_styles_is_protected() {
        assert_engine_protected(".claude/output-styles");
    }

    // FR-007
    #[test]
    fn claude_session_env_is_protected() {
        assert_engine_protected(".claude/session-env");
    }

    // FR-007
    #[test]
    fn claude_json_backup_is_protected() {
        assert_engine_protected(".claude.json.backup");
    }

    // FR-007, FR-044
    #[test]
    fn onepassword8_cache_is_protected() {
        assert_engine_protected("Library/Caches/com.1password.1password");
    }

    // FR-007, FR-044
    #[test]
    fn onepassword7_cache_is_protected() {
        assert_engine_protected("Library/Caches/com.agilebits.onepassword7");
    }

    // FR-007, FR-044
    #[test]
    fn onepassword_team_cache_is_protected() {
        assert_engine_protected("Library/Caches/2BUA8C4S2C.com.1password");
    }

    // FR-007, FR-044
    #[test]
    fn bitwarden_cache_is_protected() {
        assert_engine_protected("Library/Caches/com.bitwarden.desktop");
    }

    // FR-007, FR-044
    #[test]
    fn lastpass_cache_is_protected() {
        assert_engine_protected("Library/Caches/com.lastpass.LastPass");
    }

    // FR-007, FR-044
    #[test]
    fn dashlane_cache_is_protected() {
        assert_engine_protected("Library/Caches/com.dashlane.Dashlane");
    }

    // FR-007, FR-044
    #[test]
    fn enpass_cache_is_protected() {
        assert_engine_protected("Library/Caches/in.sinew.Enpass-Desktop");
    }

    // FR-007, FR-044
    #[test]
    fn keepassxc_cache_is_protected() {
        assert_engine_protected("Library/Caches/org.keepassxc.keepassxc");
    }

    // FR-007, FR-044
    #[test]
    fn copilot_hosts_is_protected() {
        assert_engine_protected(".config/github-copilot/hosts.json");
    }

    // FR-007, FR-044
    #[test]
    fn copilot_apps_is_protected() {
        assert_engine_protected(".config/github-copilot/apps.json");
    }

    // FR-007, FR-044
    #[test]
    fn codex_auth_is_protected() {
        assert_engine_protected(".codex/auth.json");
    }

    // FR-004, FR-007: Cursor chat history.
    #[test]
    fn cursor_state_vscdb_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Cursor/User/globalStorage/state.vscdb",
        );
    }

    // FR-007: protecting state.vscdb must not cover its backup siblings.
    #[test]
    fn cursor_state_backup_is_not_protected() {
        let g = Path::new(HOME).join("Library/Application Support/Cursor/User/globalStorage");
        assert!(!builtin().is_protected(&g.join("state.vscdb.backup")));
        assert!(!builtin().is_protected(&g.join("state.vscdb.bak-1")));
    }

    // #131: the live database of Cursor and VS Code (chat history, editor
    // state) and its WAL and SHM files are protected: they hold the data
    // that has not reached the main file yet.
    #[test]
    fn cursor_state_wal_and_shm_are_protected() {
        for name in ["state.vscdb-wal", "state.vscdb-shm"] {
            assert_engine_protected(&format!(
                "Library/Application Support/Cursor/User/globalStorage/{name}"
            ));
        }
    }

    #[test]
    fn vscode_state_vscdb_wal_and_shm_are_protected() {
        for name in ["state.vscdb", "state.vscdb-wal", "state.vscdb-shm"] {
            assert_engine_protected(&format!(
                "Library/Application Support/Code/User/globalStorage/{name}"
            ));
        }
    }

    // #131: a folder that holds those files is never a candidate either, and
    // the backup siblings stay unprotected for both editors.
    #[test]
    fn folder_holding_state_files_is_refused_and_backups_are_not_protected() {
        for editor in ["Cursor", "Code"] {
            let g = Path::new(HOME)
                .join("Library/Application Support")
                .join(editor)
                .join("User/globalStorage");
            for spelling in variants(&g.to_string_lossy()) {
                assert!(
                    builtin().contains_protected(Path::new(&spelling)),
                    "{spelling}"
                );
            }
            assert!(!builtin().is_protected(&g.join("state.vscdb.backup")));
            assert!(!builtin().is_protected(&g.join("state.vscdb.bak-1")));
            assert!(!builtin().is_protected(&g.join("storage.json")));
        }
    }

    // #60: what a developer tool keeps next to its caches and that is not
    // cache: the Cargo binaries, configuration and credentials, and the Maven
    // settings (which can hold server passwords).
    #[test]
    fn developer_tool_binaries_configuration_and_credentials_are_protected() {
        for rel in [
            ".cargo/bin",
            ".cargo/config",
            ".cargo/config.toml",
            ".cargo/credentials",
            ".cargo/credentials.toml",
            ".m2/settings.xml",
        ] {
            assert_engine_protected(rel);
        }
    }

    // ADR 0006: what is in the Trash is already out of the user's way, and an
    // item that is, holds or sits inside `~/.Trash` would be moved into itself
    // (or trashed again). No rule lists it and the executor never moves it.
    #[test]
    fn the_trash_folder_is_protected() {
        assert_engine_protected(".Trash");
        let list = builtin();
        assert!(list.is_protected(Path::new(HOME).join(".Trash/old file.txt").as_path()));
        // Only the Trash itself: the home and its other folders are not.
        assert!(!list.is_protected(Path::new(HOME).join(".Trashes-not").as_path()));
    }

    /// The state files of the Cursor and VS Code global storage that the
    /// protection list names, by file name. The audit below ties this table
    /// to `protected.list` in both directions.
    const EDITOR_STATE_FILES: &[&str] = &[
        "state.vscdb",
        "state.vscdb-wal",
        "state.vscdb-shm",
        "state.vscdb-journal",
        "agent-host.db",
        "conversation-search.db",
    ];

    // #172: the journal of the state database and the agent and search
    // databases next to it are state, in both editors, and are never listed.
    #[test]
    fn editor_state_files_are_protected_in_both_editors() {
        for editor in ["Cursor", "Code"] {
            for name in EDITOR_STATE_FILES {
                assert_engine_protected(&format!(
                    "Library/Application Support/{editor}/User/globalStorage/{name}"
                ));
            }
        }
    }

    // #172: the table and the list say the same, so a state file added to
    // either without the other fails here; ordinary neighbours and the backups
    // stay unprotected.
    #[test]
    fn editor_state_table_matches_the_protection_list() {
        use std::collections::BTreeSet;
        let table: BTreeSet<&str> = EDITOR_STATE_FILES.iter().copied().collect();
        for editor in ["Cursor", "Code"] {
            let prefix = format!("~/Library/Application Support/{editor}/User/globalStorage/");
            let listed: BTreeSet<&str> = include_str!("protected.list")
                .lines()
                .map(str::trim)
                .filter_map(|l| l.strip_prefix(prefix.as_str()))
                .collect();
            assert_eq!(listed, table, "{editor}");
            let g = Path::new(HOME)
                .join("Library/Application Support")
                .join(editor)
                .join("User/globalStorage");
            for neighbour in ["storage.json", "state.vscdb.backup", "state.vscdb.bak-1"] {
                assert!(
                    !builtin().is_protected(&g.join(neighbour)),
                    "{editor}/{neighbour}"
                );
            }
        }
    }

    // FR-004, FR-007: the whole Claude app VM folder (sessions, identity).
    #[test]
    fn claude_vm_bundles_is_protected() {
        assert_engine_protected("Library/Application Support/Claude/vm_bundles");
    }

    // FR-004, FR-007: Claude app VM session data and identity.
    #[test]
    fn claude_vm_sessiondata_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Claude/vm_bundles/claudevm.bundle/sessiondata.img",
        );
    }

    // FR-004, FR-007: Claude app VM session data and identity.
    #[test]
    fn claude_vm_machine_identifier_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Claude/vm_bundles/claudevm.bundle/machineIdentifier",
        );
    }

    // FR-004, FR-007: Claude app VM session data and identity.
    #[test]
    fn claude_vm_gvisor_mac_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Claude/vm_bundles/claudevm.bundle/gvisorMacAddress",
        );
    }

    // FR-004, FR-007: Claude app VM session data and identity.
    #[test]
    fn claude_vm_ip_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Claude/vm_bundles/claudevm.bundle/vmIP",
        );
    }

    // FR-004, FR-007: Claude app VM session data and identity.
    #[test]
    fn claude_vm_cowork_adopted_is_protected() {
        assert_engine_protected(
            "Library/Application Support/Claude/vm_bundles/claudevm.bundle/.cowork-adopted",
        );
    }

    // FR-007: the user data entries must not shadow the cache rules.
    #[test]
    fn claude_root_is_not_protected_and_cache_rules_still_find_items() {
        let list = builtin();
        let home = Path::new(HOME);
        assert!(!list.is_protected(&home.join(".claude")));
        let mut fs = FakeFs::new();
        fs.insert("/", meta(true, 1, 0))
            .insert("/Users", meta(true, 2, 0));
        let mut ino = 100;
        let mut add = |fs: &mut FakeFs, rel: &str, is_dir: bool| {
            ino += 1;
            fs.insert(
                home.join(rel),
                meta(is_dir, ino, if is_dir { 0 } else { 8 }),
            );
        };
        for d in [
            "",
            ".claude",
            ".claude/cache",
            ".claude/paste-cache",
            ".claude/shell-snapshots",
            ".claude/debug",
            ".claude/projects",
            ".claude/todos",
            ".claude/agents",
            ".claude/commands",
            "Library",
            "Library/Caches",
            "Library/Logs",
        ] {
            add(&mut fs, d, true);
        }
        for f in [
            ".claude/cache/c.md",
            ".claude/paste-cache/p.txt",
            ".claude/shell-snapshots/s.sh",
            ".claude/debug/d.txt",
            ".claude/projects/p.jsonl",
            ".claude/todos/t.json",
            ".claude/history.jsonl",
            ".claude/settings.json",
            ".claude.json",
            ".claude/CLAUDE.md",
            ".claude/agents/a.md",
            ".claude/commands/c.md",
        ] {
            add(&mut fs, f, false);
        }
        let protect = builtin().with_identities(&fs);
        let library = home.join("Library");
        let roots = ResolvedRoots {
            home: home.to_path_buf(),
            caches: library.join("Caches"),
            logs: library.join("Logs"),
        };
        let ctx = ScanContext {
            fs: &fs,
            protect: &protect,
            roots: &roots,
            rule_ctx: RuleContext {
                min_age_days: 0,
                user_paths: vec![],
                now: SystemTime::UNIX_EPOCH + Duration::from_secs(86_400),
            },
            tools: &crate::tools::NoTools,
            threads: Some(1),
        };
        let selected = match rules::select(&["ai.claude-code.cache", "ai.claude-code.logs"]) {
            Ok(selected) => selected,
            Err(e) => panic!("select failed: {e}"),
        };
        let report = match scan(&selected, &ctx, &AtomicBool::new(false)) {
            Ok(report) => report,
            Err(e) => panic!("scan failed: {e}"),
        };
        let mut paths: Vec<_> = report.items.iter().map(|i| i.path.clone()).collect();
        paths.sort();
        let mut want: Vec<_> = [
            ".claude/cache/c.md",
            ".claude/debug/d.txt",
            ".claude/paste-cache/p.txt",
            ".claude/shell-snapshots/s.sh",
        ]
        .iter()
        .map(|r| home.join(r))
        .collect();
        want.sort();
        assert_eq!(paths, want, "{:?}", report.skipped);
        for bait in [".claude/CLAUDE.md", ".claude/agents", ".claude/commands"] {
            let bait = home.join(bait);
            assert!(
                !report.items.iter().any(|i| i.path.starts_with(&bait)),
                "{} became an item",
                bait.display()
            );
        }
    }
}

#[cfg(test)]
mod userdata_tests {
    use super::*;
    use crate::messages::USERDATA_IDS;
    use rain_platform::Os;

    const HOME: &str = "/Users/Tester";

    struct HomeAt;

    impl Platform for HomeAt {
        fn resolve(&self, _: Root) -> Result<PathBuf, PlatformError> {
            Ok(PathBuf::from(HOME))
        }
        fn is_root_user(&self) -> bool {
            false
        }
        fn os(&self) -> Os {
            Os::Macos
        }
    }

    fn list() -> ProtectList {
        match ProtectList::builtin(&HomeAt) {
            Ok(list) => list,
            Err(e) => panic!("builtin failed: {e}"),
        }
    }

    fn hit(rel: &str) -> Option<&'static str> {
        list().user_data_id(&Path::new(HOME).join(rel))
    }

    // FR-004: equal, inside and containing all hit, with the entry's id.
    #[test]
    fn equal_inside_and_containing_hit_the_entry() {
        assert_eq!(hit(".codex/sessions"), Some("codex.sessions"));
        assert_eq!(hit(".codex/sessions/2026/a.jsonl"), Some("codex.sessions"));
        assert_eq!(hit(".codex"), Some("codex.sessions"));
        assert_eq!(hit(".codeium/x/y"), Some("codeium.conversations"));
        assert_eq!(hit(".aider.chat.history.md"), Some("aider.chat-history"));
        assert_eq!(hit(".claude/projects/p"), Some("claude-code.history"));
        assert_eq!(hit(".claude/history.jsonl"), Some("claude-code.history"));
        assert_eq!(hit(".claude"), Some("claude-code.history"));
    }

    // FR-004: whole components; unrelated siblings do not hit.
    #[test]
    fn neighbours_do_not_hit() {
        for rel in [
            ".codexx",
            ".codex/cache",
            ".codeium-other",
            ".aider.chat.history.mdx",
            ".claude/cache",
            ".claude/projectsx",
            "Library/Caches",
        ] {
            assert_eq!(hit(rel), None, "{rel}");
        }
    }

    // FR-004: case and NFC/NFD spellings hit like the protection list does.
    #[test]
    fn spelling_variants_hit() {
        for rel in [
            ".CODEX/Sessions",
            ".Codeium/X",
            ".AIDER.CHAT.HISTORY.MD",
            ".claude/PROJECTS",
        ] {
            assert!(hit(rel).is_some(), "{rel}");
        }
        // Decomposed spelling of an accented sibling is not user data.
        assert_eq!(hit(".codex\u{301}"), None);
    }

    // FR-004: a path that cannot be compared reliably fails closed.
    #[test]
    fn incomparable_paths_fail_closed() {
        assert!(list().user_data_id(Path::new("relative/path")).is_some());
        assert!(list()
            .user_data_id(&Path::new(HOME).join("a/../b"))
            .is_some());
    }

    // The ids in the embedded list and `USERDATA_IDS` are the same set.
    #[test]
    fn ids_match_userdata_ids() {
        let mut in_list: Vec<&str> = list().user_data_ids().collect();
        in_list.sort_unstable();
        in_list.dedup();
        let mut known: Vec<&str> = USERDATA_IDS.to_vec();
        known.sort_unstable();
        assert_eq!(in_list, known);
    }

    // The measuring copy relaxes exactly the protected paths that lie
    // inside a user data entry and nothing else.
    #[test]
    fn measuring_copy_relaxes_only_what_lies_inside_an_entry() {
        let full = list();
        let copy = full.for_measuring_user_data(&crate::fs::FakeFs::new());
        let literals = |l: &ProtectList| -> BTreeSet<PathBuf> {
            l.patterns.iter().map(|p| p.literal.clone()).collect()
        };
        let removed: BTreeSet<PathBuf> = literals(&full)
            .difference(&literals(&copy))
            .cloned()
            .collect();
        let home = Path::new(HOME);
        let expected: BTreeSet<PathBuf> = [".claude/projects", ".claude/history.jsonl"]
            .iter()
            .map(|rel| home.join(rel))
            .collect();
        assert_eq!(removed, expected);
        for rel in [
            ".claude/.credentials.json",
            ".claude/settings.json",
            ".codex/auth.json",
            ".ssh",
            ".gnupg",
        ] {
            assert!(copy.is_protected(&home.join(rel)), "{rel}");
        }
        // The copy carries no user data rule of its own.
        assert_eq!(copy.user_data_id(&home.join(".codeium")), None);
        // Relaxed, but only for the entry itself and below.
        assert!(!copy.is_protected(&home.join(".claude/projects/p1")));
        assert!(copy.is_protected(&home.join(".claude/todos")));
    }

    // #159: a `--path` root equal to or inside ~/.claude is recognised by
    // name (case and Unicode forms as the protection list) and by identity.
    #[test]
    fn claude_home_roots_are_recognised() {
        let list = list();
        let fs = crate::fs::FakeFs::new();
        let home = Path::new(HOME);
        for rel in [
            ".claude",
            ".claude/futuro",
            ".claude/x/y",
            ".CLAUDE",
            ".Claude/Futuro",
        ] {
            assert!(list.in_claude_home_on(&fs, &home.join(rel)), "{rel}");
        }
        // Another folder with a similar name, the home itself and the
        // protected neighbours' parents are not "inside ~/.claude".
        for rel in [".claudex", ".claude.json", "claude", ".config/claude", ""] {
            assert!(!list.in_claude_home_on(&fs, &home.join(rel)), "{rel}");
        }
        // Paths that cannot be compared fail closed.
        assert!(list.in_claude_home_on(&fs, Path::new("relative")));
    }

    #[test]
    fn malformed_user_data_list_is_rejected() {
        for text in ["codex.sessions", "~/.codex", "x ~/.a\nx ~/.a", "x relative"] {
            assert!(parse_user_data(text, Path::new(HOME)).is_err(), "{text}");
        }
    }
}
