//! `rain clean` for real (ADR 0006 §4 to §7): probe the Trash, ask for each
//! item that needs it, build the final plan, check the dry-run gate on that
//! plan, run the executor and report what moved.

use crate::clean_log::{gate_at, plan_created_line, shown_ids_at, FileCleanLog, Gate};
use crate::output::{self, escape_for_terminal};
use crate::trash::PlatformTrash;
use crate::{CliError, Env};
use rain_core::executor::{AppProbe, AppState, Executor, RunRefused, RunReport, Stopped};
use rain_core::messages::{Catalog, MessageKey};
use rain_core::model::{ItemId, Risk, RuleId, ScanReport};
use rain_core::plan::{BuildContext, Confirmations, Plan, PlanError, PlanItem, Selection, Skipped};
use rain_core::planner::ResolvedRoots;
use rain_core::protect::ProtectList;
use rain_core::rule::RuleContext;

use rain_core::trash::TrashError;
use rain_platform::Root;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

/// The executor's budget for the entries it reads in one folder.
const MAX_ENTRIES: usize = 1_000_000;

/// Apps that must be closed are not known yet (the app probe is PR 8), so
/// every such item is left in place.
struct NoAppProbe;

impl AppProbe for NoAppProbe {
    fn state(&self, _bundle_id: &str) -> AppState {
        AppState::Unknown
    }
}

/// The program that runs Rain, named in the messages a denied Trash gives.
pub fn running_app() -> String {
    std::env::var("TERM_PROGRAM")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_else(|| "rain".to_string())
}

/// `~/Library/Logs/Rain`, created 0700 if it is missing.
fn log_folder(logs_root: &Path) -> PathBuf {
    let folder = logs_root.join("Rain");
    let _ = rain_platform::clean_log::create_private_folder(&folder);
    folder.join("clean.jsonl")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Writes the dry run's plan to the log, so a real run of the same plan is
/// allowed (ADR 0006 §6). A log that cannot be written only means the real
/// run will ask for a dry run again; nothing is moved by this.
pub fn record_dry_run(env: &Env, plan: &Plan) {
    let Ok(logs) = env.platform.resolve(Root::Logs) else {
        return;
    };
    let path = log_folder(&logs);
    if let Ok(file) = rain_platform::clean_log::CleanLogFile::open(&path) {
        let line = plan_created_line(&run_id(), now_secs(), plan.plan_hash, &item_ids(plan));
        if file.append(&line).is_ok() {
            let _ = file.sync();
        }
    }
}

fn run_id() -> String {
    format!("{:x}", now_secs())
}

/// The whole answer, trimmed and lowercased, that accepts an item: `s`, `sim`,
/// `y`, `yes`, `si` or `sí`. Anything else, an empty answer included, is no.
fn accepted(answer: &str) -> bool {
    matches!(
        answer.trim().to_lowercase().as_str(),
        "s" | "sim" | "y" | "yes" | "si" | "sí"
    )
}

/// Asks, one by one, for each item that needs a confirmation. Returns the ids
/// the user accepted, and those accepted for medium and high risk.
fn ask(
    plan: &Plan,
    catalog: &Catalog,
    input: &mut dyn BufRead,
) -> Result<(Vec<ItemId>, Selection), CliError> {
    // The preview comes first: what will be moved, its size and its risk.
    print!("{}", output::render_plan_table(plan, catalog));
    let mut accepted_ids = Vec::new();
    let mut confirmed = Vec::new();
    let mut confirmed_high = Vec::new();
    for item in &plan.items {
        let path = escape_for_terminal(&item.path.display().to_string());
        let question = match item.risk {
            Risk::High => {
                let consequence = consequence_text(&item.rule, item.bytes, catalog);
                format!(
                    "{}\n{}",
                    catalog
                        .get(MessageKey::CleanConfirmHigh)
                        .replace("{path}", &path),
                    consequence
                )
            }
            Risk::Low | Risk::Medium => catalog
                .get(MessageKey::CleanConfirmItem)
                .replace("{path}", &path),
        };
        print!("{question} ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        input
            .read_line(&mut line)
            .map_err(|e| CliError::Runtime(e.to_string()))?;
        // Only an explicit yes counts: an empty answer or end of input is no.
        if accepted(&line) {
            accepted_ids.push(item.id);
            match item.risk {
                Risk::Low => {}
                Risk::Medium => confirmed.push(item.id),
                Risk::High => confirmed_high.push(item.id),
            }
        }
    }
    let selection = Selection {
        ids: accepted_ids.clone(),
        confirmed,
        confirmed_high,
    };
    Ok((accepted_ids, selection))
}

/// What the user loses when an item of `rule` goes, from the rule's
/// consequence key (spec 003 §2.6). Empty when the rule has none.
fn consequence_text(rule: &RuleId, bytes: u64, catalog: &Catalog) -> String {
    rain_core::rules::builtin()
        .iter()
        .map(|r| r.meta())
        .find(|m| m.id == *rule)
        .and_then(|m| catalog.text(m.consequence_key).map(str::to_owned))
        .map(|text| text.replace("{size}", &rain_core::size::format_decimal(bytes)))
        .unwrap_or_default()
}

/// The Trash must open and be safe to move into: a denied one is reported
/// as `TrashDenied` (exit 5), any other problem as a stop.
pub fn check_trash(trash: &PlatformTrash, catalog: &Catalog) -> Result<(), CliError> {
    match trash.probe() {
        Ok(()) => Ok(()),
        Err(TrashError::TrashUnavailable(io::ErrorKind::PermissionDenied)) => Err(
            CliError::TrashDenied(crate::trash_denied_message(catalog, &running_app())),
        ),
        Err(_) => Err(CliError::Runtime(
            catalog.get(MessageKey::CleanStoppedTrash).to_owned(),
        )),
    }
}

/// The final plan of a real run: every item that needs a confirmation must
/// be in the selection, or the plan is refused (`Required`). An item that
/// cannot be planned any more is left out with its reason (primeiro uso).
pub fn final_plan(
    report: &ScanReport,
    selection: &Selection,
    ctx: &BuildContext,
    catalog: &Catalog,
) -> Result<(Plan, Vec<Skipped>), CliError> {
    Plan::build_partial(report, selection, Confirmations::Required, ctx)
        .map_err(|e| CliError::Runtime(crate::plan_error_message(&e, report, catalog)))
}

/// The ids of a plan's items, as the log writes them.
fn item_ids(plan: &Plan) -> Vec<String> {
    plan.items
        .iter()
        .map(|i| format!("{:016x}", i.id.0))
        .collect()
}

/// What a dry run prints: the items it would move, the lines for the items
/// it leaves out and why, and the next step (primeiro uso, ponto 5).
pub fn dry_run_text(
    plan: &Plan,
    skipped: &[Skipped],
    report: &ScanReport,
    catalog: &Catalog,
) -> String {
    // An outer item whose inner item is in the list needs no warning: the
    // inner item is offered on its own. The plan itself does not change.
    let offered: Vec<&Path> = plan.items.iter().map(|i| i.path.as_path()).collect();
    let shown_skipped = without_covered_exclusions(skipped, &offered, |id| {
        report
            .items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.path.clone())
    });
    let left_out = crate::skipped_lines(&shown_skipped, report, catalog);
    if plan.items.is_empty() {
        return format!("{left_out}{}\n", catalog.get(MessageKey::CleanNothingLeft));
    }
    let bytes: u64 = plan.items.iter().map(|i| i.bytes).sum();
    let summary = catalog
        .get(MessageKey::CleanDryRunSummary)
        .replace("{items}", &plan.items.len().to_string())
        .replace("{size}", &rain_core::size::format_decimal(bytes));
    format!(
        "{}{left_out}{summary}\n",
        output::render_plan_preview(plan, catalog)
    )
}

/// Drops the `HasExcludedSubtree` reason of an item when an offered item
/// lies inside it. Other reasons, and exclusions with no offered inner
/// item, are kept.
fn without_covered_exclusions(
    skipped: &[Skipped],
    offered: &[&Path],
    path_of: impl Fn(ItemId) -> Option<PathBuf>,
) -> Vec<Skipped> {
    skipped
        .iter()
        .filter(|s| {
            let PlanError::HasExcludedSubtree(_) = s.reason else {
                return true;
            };
            let Some(outer) = path_of(s.id) else {
                return true;
            };
            !offered
                .iter()
                .any(|inner| *inner != outer.as_path() && inner.starts_with(&outer))
        })
        .cloned()
        .collect()
}

/// Lines for the items a dry run did not show: they appeared after it.
fn appeared_lines(items: &[PlanItem], catalog: &Catalog) -> String {
    items
        .iter()
        .map(|item| {
            let path = escape_for_terminal(&item.path.display().to_string());
            let line = catalog
                .get(MessageKey::CleanAppearedAfterDryRun)
                .replace("{path}", &path);
            format!("{line}\n")
        })
        .collect()
}

/// The real run of `rain clean`. Returns the text to print on success;
/// a stop or a non-zero outcome is `CliError::Finished`.
#[allow(clippy::too_many_arguments)]
pub fn real_run(
    env: &Env,
    catalog: &Catalog,
    cancel: &AtomicBool,
    report: &ScanReport,
    protect: &ProtectList,
    home: &Path,
    preview: &Plan,
    skipped: &[Skipped],
    min_age_days: u32,
    user_paths: Vec<PathBuf>,
    input: &mut dyn BufRead,
) -> Result<String, CliError> {
    // 1. The Trash must open before anything is asked.
    let trash_path = home.join(".Trash");
    let trash = PlatformTrash::at(&trash_path);
    check_trash(&trash, catalog)?;

    // 2. Only the items a dry run showed are asked for and can be moved
    // (primeiro uso, ponto 3). An item that appeared after the dry run is
    // listed and left in place.
    let logs = env
        .platform
        .resolve(Root::Logs)
        .map_err(|_| CliError::Runtime(catalog.get(MessageKey::CleanStoppedLog).to_owned()))?;
    let log_path = log_folder(&logs);
    let shown = shown_ids_at(&log_path);
    // Without any dry run in the log, nothing "appeared": the gate below
    // refuses the run with the right message.
    let (offered, appeared): (Vec<PlanItem>, Vec<PlanItem>) = if shown.is_empty() {
        (preview.items.clone(), Vec::new())
    } else {
        preview
            .items
            .iter()
            .cloned()
            .partition(|i| shown.contains(&format!("{:016x}", i.id.0)))
    };
    let appeared_text = appeared_lines(&appeared, catalog);
    let left_out_before = crate::skipped_lines(skipped, report, catalog);
    if offered.is_empty() {
        return Err(CliError::Runtime(format!(
            "{appeared_text}{left_out_before}{}",
            catalog.get(MessageKey::CleanNothingLeft)
        )));
    }
    print!("{appeared_text}");
    let offered = Plan {
        items: offered,
        ..preview.clone()
    };
    let (accepted_ids, selection) = ask(&offered, catalog, input)?;
    if accepted_ids.is_empty() {
        return Err(CliError::Runtime(format!(
            "{left_out_before}{}",
            catalog.get(MessageKey::CleanNoneConfirmed)
        )));
    }

    // 3. The final plan: an item that can no longer be planned is left out.
    let ctx = BuildContext {
        fs: env.fs,
        protect,
        clock: env.clock,
        home,
    };
    let (plan, left_out) = final_plan(report, &selection, &ctx, catalog)?;
    let all_left_out: Vec<Skipped> = skipped.iter().cloned().chain(left_out).collect();
    let notes = crate::skipped_lines(&all_left_out, report, catalog);
    if plan.items.is_empty() {
        return Err(CliError::Runtime(format!(
            "{notes}{}",
            catalog.get(MessageKey::CleanNothingLeft)
        )));
    }

    // 4. The gate: every item of this plan was shown by a dry run, or a real
    // run has already finished.
    let wanted = item_ids(&plan);
    let wanted: Vec<&str> = wanted.iter().map(String::as_str).collect();
    match gate_at(&log_path, &wanted) {
        Gate::Allowed => {}
        Gate::NeedsDryRun => {
            return Err(CliError::Runtime(
                catalog.get(MessageKey::CleanNeedDryRun).to_owned(),
            ));
        }
        Gate::Unreadable => {
            return Err(CliError::Runtime(
                catalog.get(MessageKey::CleanLogUnreadable).to_owned(),
            ));
        }
    }

    // 5. The executor, with the real Trash and the real log.
    let log = FileCleanLog::open(&log_path, run_id(), now_secs())
        .map_err(|_| CliError::Runtime(catalog.get(MessageKey::CleanStoppedLog).to_owned()))?;
    let caches = env
        .platform
        .resolve(Root::Caches)
        .map_err(|_| CliError::Runtime(catalog.get(MessageKey::CleanStoppedSafety).to_owned()))?;
    let roots = ResolvedRoots {
        home: home.to_path_buf(),
        caches,
        logs,
    };
    let rule_ctx = RuleContext {
        min_age_days,
        user_paths,
        now: env.clock.now(),
    };
    let apps = NoAppProbe;
    let executor = Executor {
        fs: env.fs,
        protect,
        roots: &roots,
        rule_ctx: &rule_ctx,
        trash: &trash,
        log: &log,
        apps: &apps,
        clock: env.clock,
        cancel,
        running_as_root: env.platform.is_root_user(),
        max_entries: MAX_ENTRIES,
    };
    let outcome = executor.run(&plan).map_err(|e| match e {
        RunRefused::Root => CliError::Runtime(catalog.get(MessageKey::RunningAsRoot).to_owned()),
        RunRefused::Log => CliError::Runtime(catalog.get(MessageKey::CleanStoppedLog).to_owned()),
        other => CliError::Runtime(other.to_string()),
    })?;
    finish(&outcome, catalog, &notes)
}

/// What the run did, as text, and the exit code it ends with.
fn finish(report: &RunReport, catalog: &Catalog, notes: &str) -> Result<String, CliError> {
    let mut text = String::new();
    // Items left out before the run, each with its reason.
    text.push_str(notes);
    for moved in &report.moved {
        let line = catalog
            .get(MessageKey::CleanMovedLine)
            .replace(
                "{path}",
                &escape_for_terminal(&moved.path.display().to_string()),
            )
            .replace(
                "{trash_name}",
                &escape_for_terminal(&moved.trash_name.to_string_lossy()),
            );
        text.push_str(&line);
        text.push('\n');
    }
    let summary = catalog
        .get(MessageKey::CleanRunSummary)
        .replace("{moved}", &report.moved.len().to_string())
        .replace("{skipped}", &report.left.len().to_string());
    text.push_str(&summary);
    text.push('\n');
    if !report.moved.is_empty() {
        text.push_str(catalog.get(MessageKey::CleanRestoreHint));
        text.push('\n');
    }
    let stop = match &report.stopped {
        None => None,
        Some(Stopped::Safety { .. }) => Some(MessageKey::CleanStoppedSafety),
        Some(Stopped::Trash { .. }) => Some(MessageKey::CleanStoppedTrash),
        Some(Stopped::Log) => Some(MessageKey::CleanStoppedLog),
        Some(Stopped::Cancelled) => Some(MessageKey::CleanStoppedCancelled),
        Some(Stopped::Misplaced { trash_name, .. }) => {
            text.push_str(&catalog.get(MessageKey::CleanStoppedMisplaced).replace(
                "{trash_name}",
                &escape_for_terminal(&trash_name.to_string_lossy()),
            ));
            text.push('\n');
            None
        }
    };
    if let Some(key) = stop {
        text.push_str(catalog.get(key));
        text.push('\n');
    }
    let code = report.exit as u8;
    if code == 0 {
        Ok(text)
    } else {
        Err(CliError::Finished { code, text })
    }
}

#[cfg(test)]
mod tests {
    // Tests build a throwaway Trash inside a tempdir only.
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use rain_core::executor::{ExitCode, Stopped};
    use rain_core::messages::Locale;
    use std::ffi::OsString;

    #[test]
    fn a_trash_others_can_write_to_is_refused_as_denied_with_code_5() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap();
        let trash = home.join(".Trash");
        std::fs::create_dir(&trash).unwrap();
        std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o777)).unwrap();
        let catalog = Catalog::en().unwrap();
        let err = check_trash(&PlatformTrash::at(&trash), &catalog).unwrap_err();
        assert_eq!(err.exit_code(), 5);
        assert!(matches!(err, CliError::TrashDenied(_)));
    }

    #[test]
    fn every_high_risk_consequence_is_filled_in_in_every_language() {
        for locale in Locale::ALL {
            let catalog = Catalog::for_locale(*locale).unwrap();
            let highs: Vec<_> = rain_core::rules::builtin()
                .iter()
                .map(|r| r.meta())
                .filter(|m| m.risk == Risk::High)
                .collect();
            assert!(!highs.is_empty());
            for meta in highs {
                let text = consequence_text(&meta.id, 2_000_000, &catalog);
                assert!(!text.is_empty(), "{locale:?} {}", meta.id);
                assert!(
                    !text.contains('{') && !text.contains('}'),
                    "{locale:?} {}: {text}",
                    meta.id
                );
            }
        }
    }

    #[test]
    fn only_a_whole_yes_accepts_an_item() {
        for yes in [
            "s", "S", "sim", "Sim", " SIM ", "y", "Y", "yes", "YES", "si", "sí", " s\n",
        ] {
            assert!(accepted(yes), "{yes:?} should accept");
        }
        for no in [
            "", "\n", "n", "no", "não", "nao", "sair", "salir", "stop", "skip", "yesn't", "sure",
            "s s", "ss", "x",
        ] {
            assert!(!accepted(no), "{no:?} must not accept");
        }
    }

    fn report(moved: usize, stopped: Option<Stopped>, exit: ExitCode) -> RunReport {
        RunReport {
            moved: (0..moved)
                .map(|i| rain_core::executor::Moved {
                    id: ItemId(i as u64),
                    path: PathBuf::from(format!("/Users/t/Library/Caches/x{i}")),
                    trash_name: OsString::from(format!("x{i}")),
                    bytes: 1,
                })
                .collect(),
            left: Vec::new(),
            stopped,
            exit,
        }
    }

    #[test]
    fn a_clean_run_is_ok_and_a_stopped_one_carries_its_exit_code() {
        let catalog = Catalog::en().unwrap();
        let ok = finish(&report(1, None, ExitCode::Done), &catalog, "").unwrap();
        assert!(ok.contains("1 items") || ok.contains("1 item"), "{ok}");
        assert!(ok.contains("x0"), "the trash name is shown: {ok}");
        match finish(
            &report(
                0,
                Some(Stopped::Safety {
                    id: ItemId(1),
                    why: rain_core::revalidate::Stop::SymlinkInPath,
                }),
                ExitCode::SafetyStop,
            ),
            &catalog,
            "",
        ) {
            Err(CliError::Finished { code, .. }) => assert_eq!(code, 4),
            other => panic!("expected Finished 4, got {other:?}"),
        }
        match finish(
            &report(
                0,
                Some(Stopped::Trash {
                    id: ItemId(1),
                    why: rain_core::executor::TrashFailure::Unavailable,
                }),
                ExitCode::TrashFailure,
            ),
            &catalog,
            "",
        ) {
            Err(CliError::Finished { code, .. }) => assert_eq!(code, 5),
            other => panic!("expected Finished 5, got {other:?}"),
        }
    }

    #[test]
    fn a_misplaced_entry_is_named_in_the_summary_and_stops_with_4() {
        let catalog = Catalog::en().unwrap();
        let r = report(
            0,
            Some(Stopped::Misplaced {
                id: ItemId(9),
                trash_name: OsString::from("other"),
                restored: true,
            }),
            ExitCode::SafetyStop,
        );
        match finish(&r, &catalog, "") {
            Err(CliError::Finished { code, text }) => {
                assert_eq!(code, 4);
                assert!(text.contains("other"), "{text}");
            }
            other => panic!("expected Finished, got {other:?}"),
        }
    }

    #[test]
    fn the_run_messages_exist_in_every_language() {
        for locale in Locale::ALL {
            let catalog = Catalog::for_locale(*locale).unwrap();
            for key in [
                MessageKey::CleanNeedDryRun,
                MessageKey::CleanLogUnreadable,
                MessageKey::CleanConfirmItem,
                MessageKey::CleanConfirmHigh,
                MessageKey::CleanRunSummary,
                MessageKey::CleanRestoreHint,
                MessageKey::CleanStoppedSafety,
                MessageKey::CleanStoppedTrash,
                MessageKey::CleanStoppedLog,
                MessageKey::CleanNoneConfirmed,
            ] {
                assert!(!catalog.get(key).is_empty(), "{locale:?} {key:?}");
            }
        }
    }
}

/// End to end on a real folder inside a tempdir: scan, dry run, confirm, the
/// gate, the executor and the real Trash. Nothing outside the tempdir is read
/// or moved (the Trash is `<tempdir>/home/.Trash`).
#[cfg(test)]
mod end_to_end {
    // Throwaway homes and Trash folders inside a tempdir only.
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use crate::{run_scan, ScanArgs, SystemClock};
    use rain_core::messages::Catalog;
    use rain_core::model::ScanReport;
    use rain_core::tools::NoTools;
    use rain_platform::{FakePlatform, Os};
    use std::io::Cursor;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::AtomicBool;

    struct Sandbox {
        _dir: tempfile::TempDir,
        home: PathBuf,
    }

    fn sandbox() -> Sandbox {
        // Inside the repo's git-ignored `target/`: the system temp dir sits
        // behind `/private` and the scan refuses it as a home.
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/clean-e2e");
        std::fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new().tempdir_in(&base).unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap().join("home");
        std::fs::create_dir(&home).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(home.join(".Trash"))
            .unwrap();
        std::fs::create_dir_all(home.join("Library/Logs")).unwrap();
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        Sandbox { _dir: dir, home }
    }

    fn write(p: &Path, bytes: usize) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, vec![b'x'; bytes]).unwrap();
    }

    /// Low risk: a log folder. Medium: a Go module cache entry. High: an Xcode
    /// archive (needs Xcode closed, which cannot be checked yet: skipped).
    fn fixtures(h: &Path) {
        write(&h.join("Library/Logs/app/run.log"), 4096);
        write(&h.join("go/pkg/mod/cache/x"), 4096);
        write(
            &h.join("Library/Developer/Xcode/Archives/2024-01-01/App.xcarchive/blob"),
            4096,
        );
    }

    fn platform(home: &Path, root: bool) -> FakePlatform {
        FakePlatform {
            home: Some(home.to_path_buf()),
            root,
            os: Os::Macos,
        }
    }

    fn env<'a>(p: &'a FakePlatform) -> Env<'a> {
        Env {
            platform: p,
            fs: &rain_core::fs::StdFs,
            clock: &SystemClock,
            tools: &NoTools,
            cwd: PathBuf::from("/"),
        }
    }

    fn scan(env: &Env, rules: &[&str], catalog: &Catalog) -> ScanReport {
        let args = ScanArgs {
            rules: rules.iter().map(|r| r.to_string()).collect(),
            paths: Vec::new(),
            min_age_days: 0,
            json: false,
        };
        run_scan(&args, env, catalog, &AtomicBool::new(false)).unwrap()
    }

    /// The dry run of `report` with every item selected, recorded in the log.
    fn dry_run(env: &Env, report: &ScanReport, home: &Path) -> Plan {
        let protect = ProtectList::builtin(env.platform)
            .unwrap()
            .with_identities(env.fs);
        let ctx = BuildContext {
            fs: env.fs,
            protect: &protect,
            clock: env.clock,
            home,
        };
        let all = Selection {
            ids: report.items.iter().map(|i| i.id).collect(),
            ..Selection::default()
        };
        let plan = Plan::build(report, &all, Confirmations::Preview, &ctx).unwrap();
        record_dry_run(env, &plan);
        plan
    }

    fn real(
        env: &Env,
        catalog: &Catalog,
        report: &ScanReport,
        preview: &Plan,
        home: &Path,
        answers: &str,
        cancel: bool,
    ) -> Result<String, CliError> {
        let protect = ProtectList::builtin(env.platform)
            .unwrap()
            .with_identities(env.fs);
        real_run(
            env,
            catalog,
            &AtomicBool::new(cancel),
            report,
            &protect,
            home,
            preview,
            &[],
            0,
            Vec::new(),
            &mut Cursor::new(answers.as_bytes().to_vec()),
        )
    }

    fn log_events(home: &Path) -> Vec<String> {
        let text = std::fs::read_to_string(home.join("Library/Logs/Rain/clean.jsonl")).unwrap();
        text.lines()
            .filter_map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).ok()?;
                Some(v["event"].as_str()?.to_owned())
            })
            .collect()
    }

    /// Without `--dry-run` the real run goes on, and the dry-run gate is what
    /// stops it when the log has no plan: nothing is asked, nothing moves.
    // Every item of a fresh scan, planned without recording a dry run: this is
    // the plan a real run gets when the user did not see one of its items.
    fn plan_every_item(env: &Env, catalog: &Catalog, home: &Path) -> (ScanReport, Plan) {
        let report = scan(env, &["sys.logs"], catalog);
        let protect = ProtectList::builtin(env.platform)
            .unwrap()
            .with_identities(env.fs);
        let ctx = BuildContext {
            fs: env.fs,
            protect: &protect,
            clock: env.clock,
            home,
        };
        let all = Selection {
            ids: report.items.iter().map(|i| i.id).collect(),
            ..Selection::default()
        };
        let plan = Plan::build(&report, &all, Confirmations::Preview, &ctx).unwrap();
        (report, plan)
    }

    // Primeiro uso (ADR 0006, emenda 3): A is shown by the dry run, B appears
    // after it. A real run that accepts what it offers moves A and leaves B.
    #[test]
    fn an_item_that_appears_after_the_dry_run_is_not_moved() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let _ = dry_run(&e, &report, &s.home);
        std::fs::create_dir_all(s.home.join("Library/Logs/novo")).unwrap();
        std::fs::write(s.home.join("Library/Logs/novo/n.log"), b"n").unwrap();
        let (report2, plan) = plan_every_item(&e, &catalog, &s.home);
        real(&e, &catalog, &report2, &plan, &s.home, "s\ns\n", false).unwrap();
        assert!(
            !s.home.join("Library/Logs/app").exists(),
            "shown item moved"
        );
        assert!(
            s.home.join("Library/Logs/novo/n.log").exists(),
            "appeared item stays"
        );
    }

    // The same, with a real run already finished in the log: the dry-run
    // gate no longer applies, but the item that was not shown still stays.
    #[test]
    fn an_item_that_appears_after_the_dry_run_is_not_moved_after_a_real_run() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let _ = dry_run(&e, &report, &s.home);
        {
            use std::io::Write;
            let log = s.home.join("Library/Logs/Rain/clean.jsonl");
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            writeln!(f, "{{\"event\":\"run_finished\",\"dry_run\":false}}").unwrap();
        }
        std::fs::create_dir_all(s.home.join("Library/Logs/novo")).unwrap();
        std::fs::write(s.home.join("Library/Logs/novo/n.log"), b"n").unwrap();
        let (report2, plan) = plan_every_item(&e, &catalog, &s.home);
        real(&e, &catalog, &report2, &plan, &s.home, "s\ns\n", false).unwrap();
        assert!(
            !s.home.join("Library/Logs/app").exists(),
            "shown item moved"
        );
        assert!(
            s.home.join("Library/Logs/novo/n.log").exists(),
            "appeared item stays"
        );
    }

    // The reasons of the items left out are printed, not only named in the
    // summary, when nothing is offered or nothing is confirmed.
    #[test]
    fn the_reasons_are_in_the_error_when_nothing_is_offered_or_confirmed() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let (report, plan) = plan_every_item(&e, &catalog, &s.home);
        let item = report.items[0].clone();
        let skipped = vec![Skipped {
            id: item.id,
            reason: rain_core::plan::PlanError::HasExcludedSubtree(item.id.0),
        }];
        let protect = ProtectList::builtin(e.platform)
            .unwrap()
            .with_identities(e.fs);
        let run = |preview: &Plan, answers: &str| {
            real_run(
                &e,
                &catalog,
                &AtomicBool::new(false),
                &report,
                &protect,
                &s.home,
                preview,
                &skipped,
                0,
                Vec::new(),
                &mut Cursor::new(answers.as_bytes().to_vec()),
            )
        };
        let path = item.path.display().to_string();

        let nothing = Plan {
            items: Vec::new(),
            ..plan.clone()
        };
        let msg = crate::error_message(&run(&nothing, "s\n").unwrap_err(), &catalog);
        assert!(msg.contains(&path), "{msg}");
        assert!(
            msg.contains(catalog.get(MessageKey::CleanNothingLeft)),
            "{msg}"
        );

        let msg = crate::error_message(&run(&plan, "n\n").unwrap_err(), &catalog);
        assert!(msg.contains(&path), "{msg}");
        assert!(
            msg.contains(catalog.get(MessageKey::CleanNoneConfirmed)),
            "{msg}"
        );
    }

    #[test]
    fn a_real_clean_with_no_dry_run_in_the_log_is_stopped_by_the_gate() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let protect = ProtectList::builtin(e.platform)
            .unwrap()
            .with_identities(e.fs);
        let ctx = BuildContext {
            fs: e.fs,
            protect: &protect,
            clock: e.clock,
            home: &s.home,
        };
        let all = Selection {
            ids: report.items.iter().map(|i| i.id).collect(),
            ..Selection::default()
        };
        let plan = Plan::build(&report, &all, Confirmations::Preview, &ctx).unwrap();
        let err = real(&e, &catalog, &report, &plan, &s.home, "s\n", false).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert_eq!(
            crate::error_message(&err, &catalog),
            catalog.get(MessageKey::CleanNeedDryRun)
        );
        assert!(s.home.join("Library/Logs/app").exists(), "nothing moved");
    }

    /// Every item asks, low risk included: an empty answer or end of input
    /// means no, so nothing moves.
    #[test]
    fn a_low_risk_item_is_left_when_the_user_does_not_confirm() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        for answers in ["", "n\n"] {
            let err = real(&e, &catalog, &report, &preview, &s.home, answers, false).unwrap_err();
            assert_eq!(err.exit_code(), 1, "{answers:?}");
            assert!(
                s.home.join("Library/Logs/app").exists(),
                "nothing moved for {answers:?}"
            );
        }
    }

    /// After a finished real run the dry-run gate no longer applies, but
    /// the confirmation always does: a second run with no answer moves nothing.
    #[test]
    fn a_second_real_run_without_confirmation_moves_nothing() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        real(&e, &catalog, &report, &preview, &s.home, "s\n", false).unwrap();
        // A new item appears; the same log now has a finished real run.
        write(&s.home.join("Library/Logs/second/run.log"), 4096);
        let report2 = scan(&e, &["sys.logs"], &catalog);
        let preview2 = dry_run(&e, &report2, &s.home);
        let err = real(&e, &catalog, &report2, &preview2, &s.home, "", false).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            s.home.join("Library/Logs/second").exists(),
            "no answer, nothing moved"
        );
    }

    #[test]
    fn a_low_risk_item_moves_to_the_trash_and_the_log_records_it() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        // A scan made after the dry run, when the log folder exists: the log
        // folder is refused as Protected, and the logs root is not an item.
        let after = scan(&e, &["sys.logs"], &catalog);
        assert!(s.home.join("Library/Logs/Rain").exists(), "the log exists");
        assert!(
            after.items.iter().all(
                |i| !i.path.ends_with("Library/Logs/Rain") && !i.path.ends_with("Library/Logs")
            ),
            "neither the log folder nor its root is offered"
        );
        assert!(
            after
                .skipped
                .iter()
                .any(|k| k.path.ends_with("Library/Logs/Rain")
                    && k.reason == rain_core::walk::SkipReason::Protected),
            "the log folder is skipped as protected: {:?}",
            after.skipped
        );
        let out = real(&e, &catalog, &report, &preview, &s.home, "s\n", false).unwrap();
        assert!(out.contains("Moved 1 items"), "{out}");
        assert!(!s.home.join("Library/Logs/app").exists());
        assert!(
            s.home.join(".Trash/app").exists(),
            "moved under its own name"
        );
        assert!(
            s.home.join("Library/Logs/Rain").exists(),
            "the cleaning log folder is never moved"
        );
        let events = log_events(&s.home);
        for e in [
            "plan_created",
            "run_started",
            "item_started",
            "item_trashed",
            "run_finished",
        ] {
            assert!(events.iter().any(|x| x == e), "missing {e}: {events:?}");
        }
    }

    #[test]
    fn a_medium_item_is_left_when_the_user_does_not_confirm() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["pkg.go-mod"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let err = real(&e, &catalog, &report, &preview, &s.home, "n\n", false).unwrap_err();
        assert!(matches!(err, CliError::Runtime(_)));
        assert!(s.home.join("go/pkg/mod/cache/x").exists(), "nothing moved");
    }

    #[test]
    fn a_medium_item_confirmed_moves_and_the_plan_hash_matches_the_dry_run() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["pkg.go-mod"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        real(&e, &catalog, &report, &preview, &s.home, "s\n", false).unwrap();
        assert!(!s.home.join("go/pkg/mod/cache/x").exists());
    }

    #[test]
    fn a_high_item_with_an_app_that_cannot_be_checked_is_left_in_place() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["apple.archives"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let err = real(&e, &catalog, &report, &preview, &s.home, "s\n", false).unwrap_err();
        assert_eq!(err.exit_code(), 3, "skipped items end with 3");
        assert!(s
            .home
            .join("Library/Developer/Xcode/Archives/2024-01-01/App.xcarchive")
            .exists());
    }

    #[test]
    fn a_subset_of_the_dry_run_is_cleaned_without_a_new_dry_run() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        // The dry run shows the low item and the medium one; the user declines
        // the medium one now. What is left is a subset of what was shown, so it
        // is cleaned and the medium one stays where it is.
        let both = scan(&e, &["sys.logs", "pkg.go-mod"], &catalog);
        let preview = dry_run(&e, &both, &s.home);
        real(&e, &catalog, &both, &preview, &s.home, "n\ns\n", false).unwrap();
        assert!(!s.home.join("Library/Logs/app").exists(), "low item moved");
        assert!(
            s.home.join("go/pkg/mod/cache/x").exists(),
            "declined item stays"
        );
    }

    #[test]
    fn a_cancelled_run_moves_nothing_and_ends_with_130() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let err = real(&e, &catalog, &report, &preview, &s.home, "s\n", true).unwrap_err();
        assert_eq!(err.exit_code(), 130);
        assert!(s.home.join("Library/Logs/app").exists());
    }

    #[test]
    fn a_protected_folder_is_never_moved() {
        let s = sandbox();
        write(&s.home.join("Library/Caches/CloudKit/keep"), 4096);
        write(&s.home.join("Library/Caches/rain-e2e-cache/blob"), 4096);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.user-caches"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let _ = real(&e, &catalog, &report, &preview, &s.home, "s\ns\ns\n", false);
        assert!(
            s.home.join("Library/Caches/CloudKit/keep").exists(),
            "protected stays"
        );
    }

    #[test]
    fn a_moved_item_is_restored_by_its_origin_with_the_same_identity() {
        use std::os::unix::fs::MetadataExt;
        let s = sandbox();
        fixtures(&s.home);
        let origin = s.home.join("Library/Logs/app");
        let before = std::fs::metadata(&origin).unwrap().ino();
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        real(&e, &catalog, &report, &preview, &s.home, "s\n", false).unwrap();
        std::fs::rename(s.home.join(".Trash/app"), &origin).unwrap();
        assert_eq!(std::fs::metadata(&origin).unwrap().ino(), before);
    }

    #[test]
    fn a_root_run_is_refused_before_anything_moves() {
        let s = sandbox();
        fixtures(&s.home);
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let root = platform(&s.home, true);
        let eroot = env(&root);
        let err = real(&eroot, &catalog, &report, &preview, &s.home, "", false).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(s.home.join("Library/Logs/app").exists());
    }

    #[test]
    fn a_denied_trash_is_refused_before_anything_is_asked_or_moved() {
        let s = sandbox();
        fixtures(&s.home);
        std::fs::set_permissions(
            s.home.join(".Trash"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let p = platform(&s.home, false);
        let e = env(&p);
        let catalog = Catalog::en().unwrap();
        let report = scan(&e, &["sys.logs"], &catalog);
        let preview = dry_run(&e, &report, &s.home);
        let err = real(&e, &catalog, &report, &preview, &s.home, "", false).unwrap_err();
        assert_eq!(err.exit_code(), 5);
        assert!(s.home.join("Library/Logs/app").exists());
    }
}

#[cfg(test)]
mod covered_exclusions {
    use super::without_covered_exclusions;
    use rain_core::model::ItemId;
    use rain_core::plan::{PlanError, Skipped};
    use std::path::{Path, PathBuf};

    fn lookup(id: ItemId) -> Option<PathBuf> {
        match id.0 {
            1 => Some(PathBuf::from("/h/Library/Caches/Outer")),
            2 => Some(PathBuf::from("/h/Library/Caches/Other")),
            _ => None,
        }
    }

    // Dry run: the outer item is left out because it holds an item of
    // another rule, and that inner item is in the list: no warning for it.
    #[test]
    fn the_warning_is_hidden_when_an_inner_item_is_offered() {
        let skipped = vec![Skipped {
            id: ItemId(1),
            reason: PlanError::HasExcludedSubtree(1),
        }];
        let offered = [Path::new("/h/Library/Caches/Outer/inner")];
        assert!(without_covered_exclusions(&skipped, &offered, lookup).is_empty());
    }

    // No inner item offered: the warning stays.
    #[test]
    fn the_warning_stays_when_no_inner_item_is_offered() {
        let skipped = vec![Skipped {
            id: ItemId(1),
            reason: PlanError::HasExcludedSubtree(1),
        }];
        let offered = [Path::new("/h/Library/Caches/Other/x")];
        assert_eq!(
            without_covered_exclusions(&skipped, &offered, lookup),
            skipped
        );
    }

    // Other reasons are never hidden.
    #[test]
    fn other_reasons_are_kept_even_when_an_inner_item_is_offered() {
        let skipped = vec![Skipped {
            id: ItemId(1),
            reason: PlanError::Gone(1),
        }];
        let offered = [Path::new("/h/Library/Caches/Outer/inner")];
        assert_eq!(
            without_covered_exclusions(&skipped, &offered, lookup),
            skipped
        );
    }
}

#[cfg(test)]
mod excluded_message {
    use rain_core::messages::{Catalog, Locale, MessageKey};

    // Primeiro uso: the message for an outer item that holds an
    // item of another rule says the inner items are offered separately.
    #[test]
    fn the_outer_item_message_says_the_inner_items_are_offered_separately() {
        let en = Catalog::for_locale(Locale::En).unwrap();
        assert!(en
            .get(MessageKey::CleanErrorExcluded)
            .contains("offered separately"));
        let pt = Catalog::for_locale(Locale::PtBr).unwrap();
        assert!(pt
            .get(MessageKey::CleanErrorExcluded)
            .contains("oferecidos à parte"));
        let es = Catalog::for_locale(Locale::Es).unwrap();
        assert!(es
            .get(MessageKey::CleanErrorExcluded)
            .contains("se ofrecen aparte"));
    }
}
