//! U2: the window gets the three commands and nothing else, under a closed CSP.

use std::path::Path;

fn shell_json(file: &str) -> serde_json::Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/desktop/src-tauri")
        .join(file);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_window_may_only_call_scan_plan_clean_and_cancel() {
    let capability = shell_json("capabilities/default.json");
    assert_eq!(
        capability["permissions"],
        serde_json::json!([
            "allow-scan",
            "allow-plan",
            "allow-clean",
            "allow-cancel-scan"
        ])
    );
}

#[test]
fn the_csp_is_closed() {
    let csp = shell_json("tauri.conf.json")["app"]["security"]["csp"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(csp.starts_with("default-src 'self';"), "{csp}");
    assert!(
        csp.contains("connect-src ipc: http://ipc.localhost;"),
        "{csp}"
    );
    for open in ["*", "unsafe-eval", "https:", "ws:"] {
        assert!(!csp.contains(open), "{open} in {csp}");
    }
}
