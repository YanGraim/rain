//! Ponte entre a tela (front) e o core. O front só manda IDs: nunca caminho.
//!
//! Nada de regra mora aqui: cada comando chama o mesmo caminho da CLI
//! (`rain_cli`).

use rain_cli::{CliError, Env, ScanArgs, DEFAULT_MIN_AGE_DAYS};
use rain_core::messages::Catalog;
use rain_core::model::ScanReport;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

/// Pedido do comando `clean`: só os IDs aceitos pelo usuário.
/// `deny_unknown_fields` recusa qualquer campo extra, como `path`.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CleanRequest {
    pub accepted_ids: Vec<u64>,
}

/// Por que um comando foi recusado. A tela recebe o tipo e o detalhe.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum AppError {
    /// O core parou; a mensagem já vem localizada e escapada.
    Failed(String),
}

/// O que a tela já viu nesta janela.
#[derive(Default)]
pub struct Session {
    last_scan: Option<ScanReport>,
}

/// A resposta de `scan`: o JSON v2 da CLI, sem mudança, e o nome amigável de
/// cada `name_key` para a tela agrupar.
#[derive(Debug, Serialize)]
pub struct ScanResponse {
    pub report: Value,
    pub names: BTreeMap<String, String>,
}

/// O scan da tela: todas as regras, sem caminho do usuário.
pub fn scan_args() -> ScanArgs {
    ScanArgs {
        rules: Vec::new(),
        paths: Vec::new(),
        min_age_days: DEFAULT_MIN_AGE_DAYS,
        json: true,
    }
}

pub fn scan(
    session: &mut Session,
    env: &Env,
    catalog: &Catalog,
    cancel: &AtomicBool,
) -> Result<ScanResponse, AppError> {
    session.last_scan = None;
    let report =
        rain_cli::run_scan(&scan_args(), env, catalog, cancel).map_err(|e| failed(&e, catalog))?;
    let json = rain_cli::render_json(&report).map_err(|e| AppError::Failed(e.to_string()))?;
    let response = ScanResponse {
        report: serde_json::from_str(&json).map_err(|e| AppError::Failed(e.to_string()))?,
        names: report
            .rules
            .iter()
            .map(|r| {
                let name = catalog.text(r.name_key).unwrap_or(r.rule.as_str());
                (r.name_key.to_owned(), name.to_owned())
            })
            .collect(),
    };
    session.last_scan = Some(report);
    Ok(response)
}

fn failed(e: &CliError, catalog: &Catalog) -> AppError {
    AppError::Failed(rain_cli::error_message(e, catalog))
}
