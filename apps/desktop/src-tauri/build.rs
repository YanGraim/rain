fn main() {
    // The app's own commands need a permission each (capabilities/default.json).
    let commands =
        tauri_build::AppManifest::new().commands(&["scan", "plan", "clean", "cancel_scan"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))
        .expect("tauri build script failed");
}
