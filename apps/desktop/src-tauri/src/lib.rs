//! Desktop shell. No business logic: `rain-app` and the core decide what is
//! safe. The window sends ids, never paths.

use rain_app::{AppError, CleanRequest, CleanResponse, PlanRequest, PlanResponse, ScanResponse};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use tauri::State;

#[derive(Default)]
struct Session(Mutex<rain_app::Session>);

impl Session {
    /// One command at a time: a scan cannot change what a clean is moving.
    fn lock(&self) -> MutexGuard<'_, rain_app::Session> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Outside the session lock, so it can be set while a scan holds it.
#[derive(Default)]
struct CancelScan(AtomicBool);

#[tauri::command]
fn cancel_scan(cancel: State<'_, CancelScan>) {
    cancel.0.store(true, Ordering::SeqCst);
}

#[tauri::command(async)]
fn scan(
    session: State<'_, Session>,
    cancel: State<'_, CancelScan>,
) -> Result<ScanResponse, AppError> {
    cancel.0.store(false, Ordering::SeqCst);
    let mut session = session.lock();
    rain_app::with_env(|env, catalog| rain_app::scan(&mut session, env, catalog, &cancel.0))
}

#[tauri::command(async)]
fn plan(session: State<'_, Session>, request: PlanRequest) -> Result<PlanResponse, AppError> {
    let mut session = session.lock();
    rain_app::with_env(|env, catalog| rain_app::plan(&mut session, env, catalog, &request))
}

#[tauri::command(async)]
fn clean(session: State<'_, Session>, request: CleanRequest) -> Result<CleanResponse, AppError> {
    let mut session = session.lock();
    rain_app::with_env(|env, catalog| {
        rain_app::clean(
            &mut session,
            env,
            catalog,
            &AtomicBool::new(false),
            &request,
        )
    })
}

/// Starts the window with its four commands.
pub fn run() {
    tauri::Builder::default()
        .manage(Session::default())
        .manage(CancelScan::default())
        .invoke_handler(tauri::generate_handler![scan, plan, clean, cancel_scan])
        .run(tauri::generate_context!())
        .expect("error while running the Rain window");
}
