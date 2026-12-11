//! The `rain` command. The logic lives in the library (`rain_cli`), which the
//! desktop app also uses.

fn main() -> anyhow::Result<std::process::ExitCode> {
    rain_cli::main_entry()
}
