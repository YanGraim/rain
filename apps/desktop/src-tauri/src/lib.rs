//! Desktop shell. No business logic: the core decides what is safe.

/// Starts the window. The app exposes no commands yet.
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running the Rain window");
}
