//! Loot tab: sortable / filterable loot table plus a detail pane (hashdump-aware).

use super::TabCtx;
use crate::theme;
use egui::{RichText, ScrollArea, TextEdit, Ui};
use msf_core::parse::hashdump::parse_hashdump;
use msf_core::protocol::Command;
use msf_rpc::Loot;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Bytes of loot data rendered unless "show all" is on.
const PREVIEW_BYTES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Col {
    #[default]
    Host,
    Kind,
    Name,
    Info,
}

impl Col {
    const ALL: [(Col, &'static str); 4] = [
        (Col::Host, "Host"),
        (Col::Kind, "Type"),
        (Col::Name, "Name"),
        (Col::Info, "Info"),
    ];

    fn key(self, l: &Loot) -> String {
        match self {
            Col::Host => &l.host,
            Col::Kind => &l.ltype,
            Col::Name => &l.name,
            Col::Info => &l.info,
        }
        .to_lowercase()
    }
}

#[derive(Default)]
pub struct LootUi {
    /// `RefreshLoot` was sent once for this connection.
    requested: bool,
    filter: String,
    sort: Col,
    descending: bool,
    /// Identity of the selected item (not an index: the list is replaced on every refresh).
    selected: Option<LootKey>,
    show_all: bool,
}

/// What identifies a loot item across refreshes (the RPC gives no id).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LootKey {
    host: String,
    ltype: String,
    name: String,
    info: String,
    data_hash: u64,
}

impl LootKey {
    fn of(l: &Loot) -> Self {
        let mut h = DefaultHasher::new();
        l.data.hash(&mut h);
        Self {
            host: l.host.clone(),
            ltype: l.ltype.clone(),
            name: l.name.clone(),
            info: l.info.clone(),
            data_hash: h.finish(),
        }
    }

    /// Position of the first item with this identity; `None` if it vanished.
    fn find(&self, loot: &[Loot]) -> Option<usize> {
        loot.iter().position(|l| {
            l.host == self.host
                && l.ltype == self.ltype
                && l.name == self.name
                && l.info == self.info
                && Self::of(l).data_hash == self.data_hash
        })
    }
}

/// Indices into `loot` matching `filter` (case-insensitive, any column), ordered by `col`.
fn visible(loot: &[Loot], filter: &str, col: Col, descending: bool) -> Vec<usize> {
    let f = filter.trim().to_lowercase();
    let mut idx: Vec<usize> = (0..loot.len())
        .filter(|&i| f.is_empty() || Col::ALL.iter().any(|(c, _)| c.key(&loot[i]).contains(&f)))
        .collect();
    idx.sort_by_cached_key(|&i| col.key(&loot[i]));
    if descending {
        idx.reverse();
    }
    idx
}

/// `text` cut to at most `max` bytes on a char boundary; the flag tells whether it was cut.
fn truncate(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut LootUi) {
    if !s.requested {
        s.requested = true;
        cx.engine.send(Command::RefreshLoot);
    }
    let loot = &cx.state.loot;
    let mut selected = s.selected.as_ref().and_then(|k| k.find(loot));
    if selected.is_none() {
        s.selected = None;
    }

    ui.horizontal(|ui| {
        if ui.button("Refresh").clicked() {
            cx.engine.send(Command::RefreshLoot);
        }
        ui.label("Filter");
        ui.add(TextEdit::singleline(&mut s.filter).desired_width(220.0));
        ui.label(RichText::new(format!("{} items", loot.len())).color(theme::MUTED));
    });
    if let Some(e) = cx.state.toasts.iter().rev().find(|t| t.context == "Loot") {
        ui.label(RichText::new(format!("{}: {}", e.context, e.message)).color(theme::NEON_RED));
    }
    ui.separator();

    let rows = visible(loot, &s.filter, s.sort, s.descending);
    egui::Panel::top("loot_table")
        .resizable(true)
        .default_size(200.0)
        .show(ui, |ui| {
            if rows.is_empty() {
                let msg = if loot.is_empty() {
                    "No loot."
                } else {
                    "No loot matches the filter."
                };
                ui.label(RichText::new(msg).color(theme::MUTED));
                return;
            }
            ScrollArea::both()
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    egui::Grid::new("loot_grid")
                        .striped(true)
                        .num_columns(4)
                        .show(ui, |ui| {
                            for (col, title) in Col::ALL {
                                let arrow = match (s.sort == col, s.descending) {
                                    (true, true) => " v",
                                    (true, false) => " ^",
                                    _ => "",
                                };
                                if ui
                                    .button(RichText::new(format!("{title}{arrow}")).strong())
                                    .clicked()
                                {
                                    if s.sort == col {
                                        s.descending = !s.descending;
                                    } else {
                                        (s.sort, s.descending) = (col, false);
                                    }
                                }
                            }
                            ui.end_row();
                            for &i in &rows {
                                let l = &loot[i];
                                if ui.selectable_label(selected == Some(i), &l.host).clicked() {
                                    s.selected = Some(LootKey::of(l));
                                    selected = Some(i);
                                    s.show_all = false;
                                }
                                ui.label(&l.ltype);
                                ui.label(&l.name);
                                ui.label(&l.info);
                                ui.end_row();
                            }
                        });
                });
        });

    let Some(item) = selected.and_then(|i| loot.get(i)) else {
        ui.label(RichText::new("Select a loot item to see its data.").color(theme::MUTED));
        return;
    };
    detail(ui, item, &mut s.show_all);
}

fn detail(ui: &mut Ui, item: &Loot, show_all: &mut bool) {
    let data = item.data.as_deref().unwrap_or("");
    let (shown, cut) = if *show_all {
        (data, false)
    } else {
        truncate(data, PREVIEW_BYTES)
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} / {}", item.host, item.name)).strong());
        if ui.button("Copy").clicked() {
            ui.ctx().copy_text(data.to_owned());
        }
        if cut || *show_all {
            ui.checkbox(show_all, "Show all");
        }
        if cut {
            ui.label(
                RichText::new(format!("showing {} of {} bytes", shown.len(), data.len()))
                    .color(theme::WARN),
            );
        }
    });
    if data.is_empty() {
        ui.label(RichText::new("No data stored for this item.").color(theme::MUTED));
        return;
    }
    // ponytail: re-parsed every frame; cache by selection if "show all" on huge dumps gets slow.
    let creds = parse_hashdump(shown);
    ScrollArea::both()
        .id_salt("loot_detail")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if !creds.is_empty() {
                egui::Grid::new("loot_creds")
                    .striped(true)
                    .num_columns(4)
                    .show(ui, |ui| {
                        for h in ["User", "RID", "LM", "NTLM"] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for c in &creds {
                            ui.label(&c.user);
                            ui.label(RichText::new(&c.rid).monospace());
                            ui.label(RichText::new(&c.lm).monospace());
                            ui.label(RichText::new(&c.ntlm).monospace());
                            ui.end_row();
                        }
                    });
                ui.separator();
            }
            let mut text = shown;
            ui.add(
                TextEdit::multiline(&mut text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(host: &str, kind: &str, name: &str) -> Loot {
        Loot {
            host: host.into(),
            ltype: kind.into(),
            name: name.into(),
            ..Loot::default()
        }
    }

    #[test]
    fn filter_and_sort() {
        let v = [l("b", "x", "one"), l("a", "y", "two"), l("c", "x", "ONE2")];
        assert_eq!(visible(&v, "", Col::Host, false), [1, 0, 2]);
        assert_eq!(visible(&v, "", Col::Host, true), [2, 0, 1]);
        assert_eq!(visible(&v, "one", Col::Host, false), [0, 2]);
        assert_eq!(visible(&v, "zzz", Col::Host, false), Vec::<usize>::new());
    }

    #[test]
    fn selection_follows_the_item_across_a_refresh() {
        let mut a = l("a", "x", "one");
        a.data = Some("AAA".into());
        let mut b = l("b", "x", "two");
        b.data = Some("BBB".into());
        let key = LootKey::of(&b);
        assert_eq!(key.find(&[a.clone(), b.clone()]), Some(1));
        // A new item is listed first: the index shifts, the selection must not.
        assert_eq!(
            key.find(&[l("c", "y", "new"), a.clone(), b.clone()]),
            Some(2)
        );
        // The item vanished: no selection, not whatever sits at the old index.
        assert_eq!(key.find(&[a.clone(), l("z", "x", "two")]), None);
        // Same labels but different data is a different item.
        let mut b2 = b.clone();
        b2.data = Some("CCC".into());
        assert_eq!(key.find(&[a, b2]), None);
    }

    #[test]
    fn truncate_respects_char_boundary() {
        assert_eq!(truncate("abc", 5), ("abc", false));
        assert_eq!(truncate("abcdef", 3), ("abc", true));
        assert_eq!(truncate("aéb", 2), ("a", true));
    }
}
