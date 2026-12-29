//! Ponte entre a tela (front) e o core. O front só manda IDs: nunca caminho.
//!
//! Nada de regra mora aqui: cada comando chama o mesmo caminho da CLI
//! (`rain_cli`).

use rain_cli::{CliError, Env, Preview, ScanArgs, DEFAULT_MIN_AGE_DAYS};
use rain_core::messages::{Catalog, MessageKey};
use rain_core::model::{ItemId, Risk, ScanReport};
use rain_core::size::format_decimal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// Pedido do comando `clean`: só os IDs aceitos pelo usuário.
/// `deny_unknown_fields` recusa qualquer campo extra, como `path`.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CleanRequest {
    pub accepted_ids: Vec<String>,
    /// Os itens `medium` e `high` que o usuário confirmou, um a um.
    #[serde(default)]
    pub confirmed_ids: Vec<String>,
}

/// Por que um comando foi recusado. A tela recebe o tipo e o detalhe.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum AppError {
    /// O core parou; a mensagem já vem localizada e escapada.
    Failed(String),
    /// O usuário cancelou o scan.
    Cancelled,
    /// Não houve scan nesta janela (ou ele já foi usado).
    NoScan,
    /// Não é o ID de um item do último scan.
    UnknownId(String),
    NothingSelected,
    /// Nenhum plano foi mostrado (ou ele já foi usado).
    NoPlanShown,
    /// Não é o ID de um item do plano mostrado.
    NotInPlan(String),
    /// Item `medium` ou `high` sem a própria confirmação.
    NeedsConfirmation(String),
}

/// O que a tela já viu nesta janela.
#[derive(Default)]
pub struct Session {
    last_scan: Option<ScanReport>,
    /// O plano que a tela mostrou: a única coisa que `clean` pode mover.
    shown: Option<Preview>,
}

/// A resposta de `scan`: o JSON v2 da CLI, sem mudança, e os textos do
/// catálogo que a tela mostra, cada um pela chave que o JSON usa.
#[derive(Debug, Serialize)]
pub struct ScanResponse {
    pub report: Value,
    pub names: BTreeMap<String, String>,
    /// Por `consequence_key`.
    pub consequences: BTreeMap<String, String>,
    /// Por `unmanaged[].key`: o que é cada dado do usuário.
    pub user_data: BTreeMap<String, String>,
    /// `en`, `es` ou `pt-BR`: o idioma desses textos.
    pub locale: &'static str,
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
    let report = rain_cli::run_scan(&scan_args(), env, catalog, cancel).map_err(|e| match e {
        CliError::Cancelled => AppError::Cancelled,
        e => failed(&e, catalog),
    })?;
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
        consequences: report
            .rules
            .iter()
            .map(|r| {
                let text = catalog
                    .text(r.consequence_key)
                    .unwrap_or(r.consequence_key)
                    .replace("{size}", &format_decimal(r.allocated_bytes));
                (r.consequence_key.to_owned(), text)
            })
            .collect(),
        user_data: report
            .unmanaged
            .iter()
            .map(|u| {
                let key = format!("userdata.{}", u.id);
                let label = catalog.text(&key).unwrap_or(u.id);
                (u.id.to_owned(), label.to_owned())
            })
            .collect(),
        locale: rain_cli::detect_locale().tag(),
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

/// O resumo da limpeza; `code` é o mesmo código de saída da CLI (0 é ok).
#[derive(Debug, Serialize)]
pub struct CleanResponse {
    pub code: u8,
    pub text: String,
}

/// Move para a Lixeira os itens aceitos do plano mostrado. Qualquer ID fora
/// dele, ou `medium`/`high` sem confirmação, recusa o pedido inteiro.
pub fn clean(
    session: &mut Session,
    env: &Env,
    catalog: &Catalog,
    cancel: &AtomicBool,
    request: &CleanRequest,
) -> Result<CleanResponse, AppError> {
    // `real_run` não é chamado como root: o sudo é recusado antes de tudo.
    if env.platform.is_root_user() {
        return Err(AppError::Failed(
            catalog.get(MessageKey::RunningAsRoot).to_owned(),
        ));
    }
    let shown = session.shown.as_ref().ok_or(AppError::NoPlanShown)?;
    if request.accepted_ids.is_empty() {
        return Err(AppError::NothingSelected);
    }
    let mut accepted = Vec::with_capacity(request.accepted_ids.len());
    for raw in &request.accepted_ids {
        let item = rain_cli::parse_item_id(raw, catalog)
            .ok()
            .and_then(|id| shown.plan.items.iter().find(|i| i.id == id))
            .ok_or_else(|| AppError::NotInPlan(raw.clone()))?;
        let confirmed = request
            .confirmed_ids
            .iter()
            .any(|c| rain_cli::parse_item_id(c, catalog).is_ok_and(|c| c == item.id));
        if item.risk != Risk::Low && !confirmed {
            return Err(AppError::NeedsConfirmation(raw.clone()));
        }
        accepted.push(item.id);
    }

    // O plano vale uma vez: depois disto é preciso um novo scan.
    let (Some(shown), Some(report)) = (session.shown.take(), session.last_scan.take()) else {
        return Err(AppError::NoPlanShown);
    };
    let offer = rain_cli::offer(
        env,
        catalog,
        &report,
        &shown.skipped,
        &shown.plan,
        &shown.home,
    )
    .map_err(|e| failed(&e, catalog))?;
    let outcome = rain_cli::real_run(
        env,
        catalog,
        cancel,
        &report,
        &shown.protect,
        &shown.home,
        &offer,
        &shown.skipped,
        DEFAULT_MIN_AGE_DAYS,
        Vec::new(),
        &accepted,
    );
    let (code, text) = match outcome {
        Ok(text) => (0, text),
        Err(CliError::Finished { code, text }) => (code, text),
        Err(e) => return Err(failed(&e, catalog)),
    };
    Ok(CleanResponse {
        code,
        text: format!("{}{text}", offer.appeared_text()),
    })
}

/// Roda `f` contra a máquina de verdade, no idioma do sistema.
pub fn with_env<T>(f: impl FnOnce(&Env, &Catalog) -> Result<T, AppError>) -> Result<T, AppError> {
    let catalog = Catalog::for_locale(rain_cli::detect_locale())
        .map_err(|e| AppError::Failed(e.to_string()))?;
    rain_cli::with_real_env(&catalog, PathBuf::from("/"), |env| f(env, &catalog))
        .map_err(|e| failed(&e, &catalog))?
}

fn failed(e: &CliError, catalog: &Catalog) -> AppError {
    AppError::Failed(rain_cli::error_message(e, catalog))
}
