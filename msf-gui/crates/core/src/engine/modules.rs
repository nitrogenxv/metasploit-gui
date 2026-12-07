//! Module listing, search, detail loading, run and check.

use super::{Connector, Inner};
use crate::modules::{ModuleType, PayloadChoice, bare_name, merged_options, rank_suggestions};
use crate::protocol::{
    Event, ModuleDetail, ModuleList, ModuleSuggestion, ModuleSuggestions, RunResult, RunSpec,
};
use msf_rpc::{ModuleOpts, ModuleType as RpcKind, OptValue};

/// Context of errors raised by run / check; the reducer clears the "running" flag on them.
pub const CTX_RUN: &str = "Run module";
pub const CTX_CHECK: &str = "Check module";
/// Context of errors raised while collecting suggestions.
pub const CTX_SUGGEST: &str = "Suggest modules";
const MAX_SUGGEST_TERMS: usize = 6;
const MAX_TERM_LEN: usize = 64;

fn rpc_kind(k: ModuleType) -> RpcKind {
    match k {
        ModuleType::Exploit => RpcKind::Exploit,
        ModuleType::Auxiliary => RpcKind::Auxiliary,
        ModuleType::Post => RpcKind::Post,
        ModuleType::Payload => RpcKind::Payload,
        ModuleType::Encoder => RpcKind::Encoder,
        ModuleType::Nop => RpcKind::Nop,
        ModuleType::Evasion => RpcKind::Evasion,
    }
}

fn prefixed(kind: ModuleType, name: &str) -> String {
    format!("{}/{}", kind.as_str(), bare_name(kind, name))
}

/// Option map for `module.execute`: module + payload options merged (so LHOST/LPORT are
/// sent), `PAYLOAD` set from the payload name.
fn build_opts(spec: &RunSpec) -> ModuleOpts {
    let choice = spec.payload.as_ref().map(|p| PayloadChoice {
        name: &p.name,
        options: &p.options,
    });
    let mut opts: ModuleOpts = merged_options(spec.kind, &spec.options, choice)
        .into_iter()
        .map(|(k, v)| (k, OptValue::Str(v)))
        .collect();
    if let (Some(p), true) = (&spec.payload, spec.kind.takes_payload()) {
        let name = p.name.strip_prefix("payload/").unwrap_or(&p.name);
        opts.insert("PAYLOAD".into(), OptValue::Str(name.to_owned()));
    }
    opts
}

impl<C: Connector> Inner<C> {
    pub(super) fn list_modules(&self, kind: ModuleType) {
        self.spawn_rpc("List modules", move |conn, out| async move {
            let names = conn.client.module_list(rpc_kind(kind)).await?;
            out.emit(Event::Modules(ModuleList {
                kind: Some(kind),
                query: None,
                names: names.iter().map(|n| prefixed(kind, n)).collect(),
            }));
            Ok(())
        });
    }

    pub(super) fn search_modules(&self, query: String) {
        self.spawn_rpc("Search modules", move |conn, out| async move {
            let hits = conn.client.module_search(&query).await?;
            let names = hits
                .into_iter()
                .map(|h| {
                    if h.fullname.is_empty() {
                        format!("{}/{}", h.kind, h.name)
                    } else {
                        h.fullname
                    }
                })
                .collect();
            out.emit(Event::Modules(ModuleList {
                kind: None,
                query: Some(query),
                names,
            }));
            Ok(())
        });
    }

    /// Exploits matching any of `terms`, answered as one `ModuleSuggestions`. It never
    /// touches the Modules list.
    pub(super) fn suggest_modules(&self, key: String, terms: Vec<String>) {
        self.spawn_rpc(CTX_SUGGEST, move |conn, out| async move {
            let mut hits = Vec::new();
            let terms = terms
                .iter()
                .map(|t| t.trim())
                .filter(|t| !t.is_empty() && t.len() <= MAX_TERM_LEN);
            for term in terms.take(MAX_SUGGEST_TERMS) {
                for h in conn.client.module_search(term).await? {
                    if h.kind == "exploit" {
                        let name = if h.fullname.is_empty() {
                            format!("{}/{}", h.kind, h.name)
                        } else {
                            h.fullname
                        };
                        hits.push((name, h.rank));
                    }
                }
            }
            let modules = rank_suggestions(hits)
                .into_iter()
                .map(|(name, rank)| ModuleSuggestion { name, rank })
                .collect();
            out.emit(Event::ModuleSuggestions(ModuleSuggestions { key, modules }));
            Ok(())
        });
    }

    pub(super) fn load_module(&self, kind: ModuleType, name: String) {
        self.spawn_rpc("Load module", move |conn, out| async move {
            let bare = bare_name(kind, &name).to_owned();
            let rk = rpc_kind(kind);
            let payloads = async {
                if kind == ModuleType::Exploit {
                    conn.client.module_compatible_payloads(&bare).await
                } else {
                    Ok(Vec::new())
                }
            };
            let (info, options, payloads) = tokio::try_join!(
                conn.client.module_info(rk, &bare),
                conn.client.module_options(rk, &bare),
                payloads,
            )?;
            out.emit(Event::ModuleDetail(Box::new(ModuleDetail {
                kind,
                name: prefixed(kind, &bare),
                info,
                options,
                payloads,
            })));
            Ok(())
        });
    }

    pub(super) fn run_module(&self, spec: RunSpec, check: bool) {
        let ctx = if check { CTX_CHECK } else { CTX_RUN };
        if bare_name(spec.kind, &spec.name).trim().is_empty() {
            self.out.error(ctx, "no module selected");
            return;
        }
        self.spawn_rpc(ctx, move |conn, out| async move {
            let kind = spec.kind;
            let name = prefixed(kind, &spec.name);
            let opts = build_opts(&spec);
            out.emit(Event::RunStarted {
                kind,
                name: name.clone(),
                check,
            });
            let bare = bare_name(kind, &name);
            let r = if check {
                conn.client
                    .module_check(rpc_kind(kind), bare, &opts)
                    .await?
            } else {
                conn.client
                    .module_execute(rpc_kind(kind), bare, &opts)
                    .await?
            };
            out.emit(Event::RunResult(RunResult {
                kind,
                name,
                check,
                job_id: r.job_id,
                uuid: r.uuid,
            }));
            Ok(())
        });
    }
}
