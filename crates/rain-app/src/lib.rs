//! Ponte entre a tela (front) e o core. O front só manda IDs: nunca caminho.

use serde::Deserialize;

/// Pedido do comando `clean`: só os IDs aceitos pelo usuário.
/// `deny_unknown_fields` recusa qualquer campo extra, como `path`.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CleanRequest {
    pub accepted_ids: Vec<u64>,
}
