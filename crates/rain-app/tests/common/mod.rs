//! A throwaway home inside `target/`: nothing outside it is read or moved.
#![allow(clippy::disallowed_methods, dead_code)]

use rain_cli::Env;
use rain_core::clock::FixedClock;
use rain_core::messages::Catalog;
use rain_core::tools::NoTools;
use rain_platform::{FakePlatform, Os};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub struct Sandbox {
    _dir: tempfile::TempDir,
    pub home: PathBuf,
    platform: FakePlatform,
    /// Past the minimum age of every rule.
    clock: FixedClock,
    pub catalog: Catalog,
}

pub fn write(p: &Path) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, vec![b'x'; 4096]).unwrap();
}

/// Low risk: a log folder. Medium: the Go module cache. High: an Xcode archive.
/// Protected: `~/.ssh`.
pub fn sandbox() -> Sandbox {
    // The system temp dir sits behind `/private` and is refused as a home.
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/app-e2e");
    std::fs::create_dir_all(&base).unwrap();
    let dir = tempfile::Builder::new().tempdir_in(&base).unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap().join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(home.join(".Trash"))
        .unwrap();
    std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
    write(&home.join("Library/Logs/app/run.log"));
    write(&home.join("go/pkg/mod/cache/x"));
    write(&home.join(".ssh/id_ed25519"));
    write(&home.join("Library/Developer/Xcode/Archives/2024-01-01/App.xcarchive/blob"));
    Sandbox {
        platform: FakePlatform {
            home: Some(home.clone()),
            root: false,
            os: Os::Macos,
        },
        clock: FixedClock(SystemTime::now() + Duration::from_secs(60 * 24 * 3600)),
        catalog: Catalog::en().unwrap(),
        home,
        _dir: dir,
    }
}

impl Sandbox {
    pub fn env(&self) -> Env<'_> {
        Env {
            platform: &self.platform,
            fs: &rain_core::fs::StdFs,
            clock: &self.clock,
            tools: &NoTools,
            cwd: PathBuf::from("/"),
        }
    }

    pub fn become_root(&mut self) {
        self.platform.root = true;
    }
}

/// The id of the first scanned item whose path contains `part`.
pub fn id_of(report: &serde_json::Value, part: &str) -> String {
    report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["path"].as_str().unwrap().contains(part))
        .unwrap_or_else(|| panic!("no item at {part}: {report}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}
