//! U2: `clean` takes only ids of the shown plan, and only to the Trash.

mod common;

use common::{id_of, sandbox, Sandbox};
use rain_app::{clean, plan, scan, AppError, CleanRequest, CleanResponse, PlanRequest, Session};
use std::sync::atomic::AtomicBool;

/// Scan, then a plan of the items at `parts`; returns their ids.
fn shown(s: &Sandbox, parts: &[&str]) -> (Session, Vec<String>) {
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false)).unwrap();
    let ids: Vec<String> = parts.iter().map(|p| id_of(&out.report, p)).collect();
    let request = PlanRequest { ids: ids.clone() };
    plan(&mut session, &s.env(), &s.catalog, &request).unwrap();
    (session, ids)
}

fn run(
    s: &Sandbox,
    session: &mut Session,
    accepted: &[&String],
    confirmed: &[&String],
) -> Result<CleanResponse, AppError> {
    let request = CleanRequest {
        accepted_ids: accepted.iter().map(|i| i.to_string()).collect(),
        confirmed_ids: confirmed.iter().map(|i| i.to_string()).collect(),
    };
    clean(
        session,
        &s.env(),
        &s.catalog,
        &AtomicBool::new(false),
        &request,
    )
}

fn module_cache(s: &Sandbox) -> std::path::PathBuf {
    s.home.join("go/pkg/mod/cache/x")
}

#[test]
fn clean_request_takes_only_ids() {
    let ok: CleanRequest =
        serde_json::from_str(r#"{"accepted_ids":["00000000000000ff"]}"#).unwrap();
    assert_eq!(ok.accepted_ids, ["00000000000000ff"]);
    assert!(ok.confirmed_ids.is_empty());
}

#[test]
fn clean_request_refuses_any_path_from_the_front() {
    let bad = serde_json::from_str::<CleanRequest>(r#"{"accepted_ids":[],"path":"/Users/x"}"#);
    assert!(bad.is_err(), "o front não pode mandar caminho");
}

#[test]
fn a_confirmed_item_of_the_shown_plan_goes_to_the_trash() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod"]);
    let out = run(&s, &mut session, &[&ids[0]], &[&ids[0]]).unwrap();
    assert_eq!(out.code, 0, "{}", out.text);
    assert!(!module_cache(&s).exists());
    assert!(
        std::fs::read_dir(s.home.join(".Trash")).unwrap().count() == 1,
        "moved to the Trash, not deleted"
    );
}

#[test]
fn a_medium_item_without_its_own_confirmation_stops_the_run() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod", "Logs/app"]);
    let out = run(&s, &mut session, &[&ids[0], &ids[1]], &[&ids[1]]);
    assert_eq!(
        out.unwrap_err(),
        AppError::NeedsConfirmation(ids[0].clone())
    );
    assert!(module_cache(&s).exists());
    assert!(s.home.join("Library/Logs/app/run.log").exists());
}

#[test]
fn a_high_item_without_its_own_confirmation_stops_the_run() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["xcarchive"]);
    let out = run(&s, &mut session, &[&ids[0]], &[]);
    assert_eq!(
        out.unwrap_err(),
        AppError::NeedsConfirmation(ids[0].clone())
    );
}

#[test]
fn nothing_is_cleaned_without_a_shown_plan() {
    let s = sandbox();
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false)).unwrap();
    let id = id_of(&out.report, "go/pkg/mod");
    let refused = run(&s, &mut session, &[&id], &[&id]);
    assert_eq!(refused.unwrap_err(), AppError::NoPlanShown);
    assert!(module_cache(&s).exists());
}

#[test]
fn an_id_outside_the_shown_plan_stops_the_run() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod"]);
    for bad in ["0000000000000001", "/Users/x/.ssh"] {
        let bad = bad.to_string();
        let out = run(&s, &mut session, &[&ids[0], &bad], &[&ids[0]]);
        assert_eq!(out.unwrap_err(), AppError::NotInPlan(bad.clone()));
    }
    assert!(module_cache(&s).exists());
}

#[test]
fn clean_with_no_id_is_refused() {
    let s = sandbox();
    let (mut session, _) = shown(&s, &["go/pkg/mod"]);
    let out = run(&s, &mut session, &[], &[]);
    assert_eq!(out.unwrap_err(), AppError::NothingSelected);
}

#[test]
fn a_shown_plan_is_used_once() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod"]);
    run(&s, &mut session, &[&ids[0]], &[&ids[0]]).unwrap();
    common::write(&module_cache(&s));
    let again = run(&s, &mut session, &[&ids[0]], &[&ids[0]]);
    assert_eq!(again.unwrap_err(), AppError::NoPlanShown);
    assert!(module_cache(&s).exists());
}

#[test]
fn a_new_scan_forgets_the_shown_plan() {
    let s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod"]);
    scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false)).unwrap();
    let out = run(&s, &mut session, &[&ids[0]], &[&ids[0]]);
    assert_eq!(out.unwrap_err(), AppError::NoPlanShown);
}

#[test]
fn clean_as_root_is_refused() {
    let mut s = sandbox();
    let (mut session, ids) = shown(&s, &["go/pkg/mod"]);
    s.become_root();
    let out = run(&s, &mut session, &[&ids[0]], &[&ids[0]]);
    assert!(matches!(out, Err(AppError::Failed(_))), "{out:?}");
    assert!(module_cache(&s).exists());
}
