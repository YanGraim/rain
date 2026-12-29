use rain_app::CleanRequest;

#[test]
fn clean_request_takes_only_ids() {
    let ok: CleanRequest = serde_json::from_str(r#"{"accepted_ids":[1,2]}"#).unwrap();
    assert_eq!(ok.accepted_ids, vec![1, 2]);
}

#[test]
fn clean_request_refuses_any_path_from_the_front() {
    let bad = serde_json::from_str::<CleanRequest>(r#"{"accepted_ids":[1],"path":"/Users/x"}"#);
    assert!(bad.is_err(), "o front não pode mandar caminho");
}
