// Prevents an extra console window on Windows in release; Rain ships on macOS.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    rain_desktop_lib::run()
}
