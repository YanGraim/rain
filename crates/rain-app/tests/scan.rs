//! U2: `scan` is the CLI's scan and returns the CLI's JSON v2.

mod common;

use common::sandbox;
use rain_app::{scan, Session};
use std::sync::atomic::AtomicBool;

#[test]
fn scan_returns_the_cli_json_v2_and_the_names_to_group_by() {
    let s = sandbox();
    let env = s.env();
    let mut session = Session::default();
    let out = scan(&mut session, &env, &s.catalog, &AtomicBool::new(false)).unwrap();

    let report = rain_cli::run_scan(
        &rain_app::scan_args(),
        &env,
        &s.catalog,
        &AtomicBool::new(false),
    )
    .unwrap();
    let cli: serde_json::Value =
        serde_json::from_str(&rain_cli::render_json(&report).unwrap()).unwrap();
    assert_eq!(out.report, cli);
    assert_eq!(out.report["schema_version"], 2);

    for rule in out.report["rules"].as_array().unwrap() {
        let key = rule["name_key"].as_str().unwrap();
        assert!(!out.names[key].is_empty(), "{key} has no friendly name");
    }
}

#[test]
fn scan_as_root_is_refused() {
    let mut s = sandbox();
    s.become_root();
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false));
    assert!(matches!(out, Err(rain_app::AppError::Failed(_))));
}

#[test]
fn a_cancelled_scan_says_so_and_leaves_nothing_to_plan() {
    let s = sandbox();
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(true));
    assert!(matches!(out, Err(rain_app::AppError::Cancelled)));
    let request = rain_app::PlanRequest {
        ids: vec!["0000000000000000".into()],
    };
    let plan = rain_app::plan(&mut session, &s.env(), &s.catalog, &request);
    assert!(matches!(plan, Err(rain_app::AppError::NoScan)));
}

#[test]
fn scan_returns_the_texts_the_screen_shows() {
    let s = sandbox();
    // Claude Code history is user data: measured and only informed.
    std::fs::create_dir_all(s.home.join(".claude/projects")).unwrap();
    std::fs::write(s.home.join(".claude/projects/p.jsonl"), b"x").unwrap();
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false)).unwrap();

    for rule in out.report["rules"].as_array().unwrap() {
        let key = rule["consequence_key"].as_str().unwrap();
        let text = &out.consequences[key];
        assert!(
            !text.is_empty() && !text.contains("{size}"),
            "{key}: {text}"
        );
    }
    let unmanaged = out.report["unmanaged"].as_array().unwrap();
    assert!(!unmanaged.is_empty());
    for entry in unmanaged {
        let key = entry["key"].as_str().unwrap();
        assert!(!out.user_data[key].is_empty(), "{key} has no label");
    }
}
