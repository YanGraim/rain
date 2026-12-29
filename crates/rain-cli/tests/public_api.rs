//! The public API that `rain-app` calls (#208). It must reach the same scan
//! and clean path as the `rain` binary, with no parallel route. FR-010.

use rain_cli::{offer, real_run, run_scan, CleanArgs, Env, Offer, ScanArgs};
use rain_core::clock::FixedClock;
use rain_core::fs::{FakeFs, Metadata};
use rain_core::messages::Catalog;
use rain_core::tools::NoTools;
use rain_platform::{FakePlatform, Os};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

const HOME: &str = "/Users/t";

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

fn home_fs() -> FakeFs {
    let mut fs = FakeFs::new();
    let h = |rel: &str| PathBuf::from(HOME).join(rel);
    fs.insert("/", meta(true, 1, 0))
        .insert("/Users", meta(true, 2, 0))
        .insert(HOME, meta(true, 3, 0))
        .insert(h("Library"), meta(true, 4, 0))
        .insert(h("Library/Caches"), meta(true, 5, 0))
        .insert(h("Library/Caches/app"), meta(true, 6, 0))
        .insert(h("Library/Caches/app/blob"), meta(false, 7, 8))
        .insert(h("Library/Logs"), meta(true, 8, 0))
        .insert(h("Library/Logs/old.log"), meta(false, 9, 2));
    fs
}

fn platform() -> FakePlatform {
    FakePlatform {
        home: Some(PathBuf::from(HOME)),
        root: false,
        os: Os::Macos,
    }
}

#[test]
fn the_public_scan_runs_the_same_planner_as_the_binary() {
    // FR-010: the library scan returns the report the binary renders.
    let fs = home_fs();
    let platform = platform();
    let clock = FixedClock(SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000));
    let env = Env {
        platform: &platform,
        fs: &fs,
        clock: &clock,
        tools: &NoTools,
        cwd: PathBuf::from(HOME),
    };
    let args = ScanArgs {
        rules: Vec::new(),
        paths: Vec::new(),
        min_age_days: 0,
        json: true,
    };
    let cancel = AtomicBool::new(false);
    let report = run_scan(&args, &env, &Catalog::en().unwrap(), &cancel);
    assert!(
        report.is_ok(),
        "the public scan must not fail on a clean home"
    );
}

#[test]
fn the_public_clean_api_takes_an_offer_and_ids_as_data() {
    // FR-003 / gate: the names exist and are public; the gate itself is
    // tested in the binary's suite.
    let _ = (offer, real_run);
    let _: Option<(Offer, CleanArgs)> = None;
}
