//! U2: `plan` takes only ids of the last scan; protected and user data have
//! no action.

mod common;

use common::{sandbox, Sandbox};
use rain_app::{plan, scan, AppError, PlanRequest, Session};
use std::sync::atomic::AtomicBool;

fn scanned(s: &Sandbox) -> (Session, serde_json::Value) {
    let mut session = Session::default();
    let out = scan(&mut session, &s.env(), &s.catalog, &AtomicBool::new(false)).unwrap();
    (session, out.report)
}

fn request(ids: &[&str]) -> PlanRequest {
    PlanRequest {
        ids: ids.iter().map(|i| i.to_string()).collect(),
    }
}

#[test]
fn plan_shows_only_the_requested_items_of_the_last_scan() {
    let s = sandbox();
    let (mut session, report) = scanned(&s);
    let id = common::id_of(&report, "go/pkg/mod");
    let out = plan(&mut session, &s.env(), &s.catalog, &request(&[&id])).unwrap();
    let items = out.plan["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], id.as_str());
}

#[test]
fn plan_without_a_scan_is_refused() {
    let s = sandbox();
    let out = plan(
        &mut Session::default(),
        &s.env(),
        &s.catalog,
        &request(&["0000000000000001"]),
    );
    assert_eq!(out.unwrap_err(), AppError::NoScan);
}

#[test]
fn plan_refuses_an_unknown_id_and_anything_that_is_not_an_id() {
    let s = sandbox();
    let (mut session, report) = scanned(&s);
    let known = common::id_of(&report, "go/pkg/mod");
    for bad in [
        "0000000000000001",
        "/Users/x/.ssh",
        "../..",
        "",
        "+000000000000001",
    ] {
        let out = plan(&mut session, &s.env(), &s.catalog, &request(&[&known, bad]));
        assert_eq!(out.unwrap_err(), AppError::UnknownId(bad.to_string()));
    }
}

#[test]
fn plan_with_no_id_is_refused() {
    let s = sandbox();
    let (mut session, _) = scanned(&s);
    let out = plan(&mut session, &s.env(), &s.catalog, &request(&[]));
    assert_eq!(out.unwrap_err(), AppError::NothingSelected);
}

#[test]
fn protected_paths_have_no_id_to_act_on() {
    let s = sandbox();
    let (_, report) = scanned(&s);
    let actionable = report["items"].as_array().unwrap();
    assert!(!actionable.is_empty());
    for item in actionable {
        assert!(!item["path"].as_str().unwrap().contains(".ssh"));
    }
    for data in report["unmanaged"].as_array().unwrap() {
        assert!(data.get("id").is_none(), "user data has no action: {data}");
    }
}

#[test]
fn plan_request_refuses_a_path_field() {
    let bad = serde_json::from_str::<PlanRequest>(r#"{"ids":[],"path":"/Users/x"}"#);
    assert!(bad.is_err());
}
