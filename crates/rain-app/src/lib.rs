//! Ponte entre a tela (front) e o core. O front só manda IDs: nunca caminho.
//!
//! Nada de regra mora aqui: cada comando chama o mesmo caminho da CLI
//! (`rain_cli`).

use rain_cli::{CliError, Env, Preview, ScanArgs, DEFAULT_MIN_AGE_DAYS};
use rain_core::messages::Catalog;
use rain_core::model::{ItemId, ScanReport};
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
    /// Não houve scan nesta janela (ou ele já foi usado).
    NoScan,
    /// Não é o ID de um item do último scan.
    UnknownId(String),
    NothingSelected,
}

/// O que a tela já viu nesta janela.
#[derive(Default)]
pub struct Session {
    last_scan: Option<ScanReport>,
    /// O plano que a tela mostrou: a única coisa que `clean` pode mover.
    shown: Option<Preview>,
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
    session.shown = None;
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

/// Pedido do comando `plan`: IDs do último scan, como o JSON v2 os escreve.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    pub ids: Vec<String>,
}

/// O que a tela de revisão mostra: o plano e o que ficou de fora, com o motivo.
#[derive(Debug, Serialize)]
pub struct PlanResponse {
    pub plan: Value,
    pub skipped: Vec<String>,
}

pub fn plan(
    session: &mut Session,
    env: &Env,
    catalog: &Catalog,
    request: &PlanRequest,
) -> Result<PlanResponse, AppError> {
    session.shown = None;
    let report = session.last_scan.as_ref().ok_or(AppError::NoScan)?;
    if request.ids.is_empty() {
        return Err(AppError::NothingSelected);
    }
    // Um ID que não é de um item do scan recusa o pedido inteiro.
    let ids = request
        .ids
        .iter()
        .map(|raw| {
            rain_cli::parse_item_id(raw, catalog)
                .ok()
                .filter(|id| report.items.iter().any(|i| i.id == *id))
                .ok_or_else(|| AppError::UnknownId(raw.clone()))
        })
        .collect::<Result<Vec<ItemId>, _>>()?;
    let preview =
        rain_cli::preview_plan(env, catalog, report, ids).map_err(|e| failed(&e, catalog))?;
    // A tela de revisão vale como simulação: fica no log (ADR 0006 §6).
    rain_cli::clean_run::record_dry_run(env, &preview.plan);
    let response = PlanResponse {
        plan: serde_json::from_str(&preview.plan.to_json())
            .map_err(|e| AppError::Failed(e.to_string()))?,
        skipped: rain_cli::skipped_lines(&preview.skipped, report, catalog)
            .lines()
            .map(str::to_owned)
            .collect(),
    };
    if !preview.plan.items.is_empty() {
        session.shown = Some(preview);
    }
    Ok(response)
}

fn failed(e: &CliError, catalog: &Catalog) -> AppError {
    AppError::Failed(rain_cli::error_message(e, catalog))
}
