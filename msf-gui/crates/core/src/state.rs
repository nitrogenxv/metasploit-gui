//! The single store a UI renders from. Mutated only by [`crate::reducer::reduce`].

use crate::console::ansi::Span;
use crate::jobs::JobOutcome;
use crate::modules::{ModuleType, filter_modules};
use crate::protocol::{
    HostInfo, MAX_TEXT_BYTES, ModuleDetail, ModuleSuggestions, RunResult, ScanBackendKind,
    ScanOutcome, UserError, cap_text,
};
use msf_rpc::{JobEntry, Loot, Session};
use std::collections::VecDeque;

/// Characters kept per console / session output.
pub const SCROLLBACK_CHARS: usize = 200_000;
/// Toasts (errors) kept.
pub const MAX_TOASTS: usize = 50;
pub const MAX_LOG_LINES: usize = 500;
pub const MAX_JOB_HISTORY: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ConnStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected {
        version: String,
        has_db: bool,
    },
    Failed(UserError),
}

/// Styled output text capped at [`SCROLLBACK_CHARS`]; the oldest text is dropped first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrollback {
    spans: VecDeque<Span>,
    chars: usize,
    cap: usize,
}

impl Default for Scrollback {
    fn default() -> Self {
        Self::new()
    }
}

impl Scrollback {
    pub fn new() -> Self {
        Self::with_cap(SCROLLBACK_CHARS)
    }

    pub fn with_cap(cap: usize) -> Self {
        Self {
            spans: VecDeque::new(),
            chars: 0,
            cap,
        }
    }

    pub fn push(&mut self, new: Vec<Span>) {
        for s in new {
            self.chars += s.text.chars().count();
            self.spans.push_back(s);
        }
        while self.chars > self.cap {
            let excess = self.chars - self.cap;
            let Some(front) = self.spans.front_mut() else {
                self.chars = 0;
                break;
            };
            let n = front.text.chars().count();
            if n <= excess {
                self.chars -= n;
                self.spans.pop_front();
            } else {
                let cut = front
                    .text
                    .char_indices()
                    .nth(excess)
                    .map_or(front.text.len(), |(i, _)| i);
                front.text.drain(..cut);
                self.chars -= excess;
            }
        }
    }

    pub fn spans(&self) -> impl Iterator<Item = &Span> {
        self.spans.iter()
    }

    /// Plain text without styling.
    pub fn text(&self) -> String {
        self.spans.iter().map(|s| s.text.as_str()).collect()
    }

    pub fn chars(&self) -> usize {
        self.chars
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleState {
    pub id: String,
    pub output: Scrollback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedJob {
    pub id: u32,
    pub name: String,
    pub outcome: JobOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ScanState {
    #[default]
    Idle,
    Running {
        backend: ScanBackendKind,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedPayload {
    pub payload: String,
    pub bytes: Vec<u8>,
}

/// The listener job most recently started by the Listener tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerStatus {
    pub job_id: Option<i64>,
    pub uuid: String,
}

#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub conn: ConnStatus,

    /// Last listing / search result (type-prefixed full names).
    pub module_names: Vec<String>,
    pub module_kind: Option<ModuleType>,
    pub module_query: Option<String>,
    /// Text filter applied on top of `module_names`; owned by the UI.
    pub module_filter: String,
    /// Latest `SuggestModules` answer; separate from `module_names`.
    pub module_suggestions: Option<ModuleSuggestions>,
    pub selected_module: Option<ModuleDetail>,
    /// Detail of the payload picked for `selected_module` (its LHOST/LPORT options).
    pub payload_detail: Option<ModuleDetail>,
    pub running: Option<(ModuleType, String, bool)>,
    pub last_run: Option<RunResult>,

    pub consoles: Vec<ConsoleState>,
    pub sessions: Vec<Session>,
    pub session_output: std::collections::BTreeMap<u32, Scrollback>,
    pub jobs: Vec<JobEntry>,
    pub job_history: VecDeque<FinishedJob>,

    pub hosts: Vec<HostInfo>,
    pub loot: Vec<Loot>,
    pub scan: ScanState,
    /// The last scan's terminal result, whatever its status.
    pub scan_result: Option<ScanOutcome>,
    pub generated_payload: Option<GeneratedPayload>,
    /// Payload names for the Listener / Payload pickers; separate from `module_names`.
    /// Empty until loaded; cleared on disconnect.
    pub payload_names: Vec<String>,
    /// Independent of `running`, which belongs to the Modules tab.
    pub listener_status: Option<ListenerStatus>,

    /// Most recent errors, oldest first.
    pub toasts: VecDeque<UserError>,
    pub log: VecDeque<String>,
}

impl AppState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Call when sending `Command::Connect`, so the UI can show progress.
    pub fn mark_connecting(&mut self) {
        self.conn = ConnStatus::Connecting;
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.conn, ConnStatus::Connected { .. })
    }

    /// `module_names` narrowed by `module_filter` (capped, see `modules::MAX_RESULTS`).
    pub fn filtered_modules(&self) -> Vec<&str> {
        filter_modules(&self.module_names, &self.module_filter)
    }

    pub fn console(&self, id: &str) -> Option<&ConsoleState> {
        self.consoles.iter().find(|c| c.id == id)
    }

    pub(crate) fn push_toast(&mut self, e: UserError) {
        push_capped(&mut self.toasts, e.capped(), MAX_TOASTS);
    }

    pub(crate) fn push_log(&mut self, line: String) {
        push_capped(&mut self.log, cap_text(line, MAX_TEXT_BYTES), MAX_LOG_LINES);
    }

    pub(crate) fn push_history(&mut self, j: FinishedJob) {
        push_capped(&mut self.job_history, j, MAX_JOB_HISTORY);
    }
}

fn push_capped<T>(q: &mut VecDeque<T>, item: T, cap: usize) {
    q.push_back(item);
    while q.len() > cap {
        q.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(t: &str) -> Span {
        Span {
            text: t.into(),
            fg: None,
            bold: false,
        }
    }

    #[test]
    fn scrollback_trims_oldest_first() {
        let mut s = Scrollback::with_cap(10);
        s.push(vec![sp("hello"), sp("world")]);
        assert_eq!(s.text(), "helloworld");
        s.push(vec![sp("!!!")]);
        assert_eq!(s.text(), "loworld!!!");
        assert_eq!(s.chars(), 10);
        s.push(vec![sp("0123456789abc")]);
        assert_eq!(s.text(), "3456789abc");
    }

    #[test]
    fn scrollback_counts_chars_not_bytes() {
        let mut s = Scrollback::with_cap(3);
        s.push(vec![sp("αβγδε")]);
        assert_eq!(s.text(), "γδε");
        assert_eq!(s.chars(), 3);
    }

    #[test]
    fn rings_are_capped() {
        let mut st = AppState::new();
        for i in 0..(MAX_TOASTS + 5) {
            st.push_toast(UserError::new("c", i.to_string()));
        }
        assert_eq!(st.toasts.len(), MAX_TOASTS);
        assert_eq!(st.toasts[0].message, "5");
        for i in 0..(MAX_LOG_LINES + 1) {
            st.push_log(i.to_string());
        }
        assert_eq!(st.log.len(), MAX_LOG_LINES);
    }

    #[test]
    fn toasts_and_log_lines_are_capped_in_length() {
        let mut st = AppState::new();
        st.push_toast(UserError {
            context: "c".into(),
            message: "m".repeat(100_000),
        });
        st.push_log("l".repeat(100_000));
        assert!(st.toasts[0].message.len() <= MAX_TEXT_BYTES);
        assert!(st.toasts[0].message.ends_with('…'));
        assert!(st.log[0].len() <= MAX_TEXT_BYTES && st.log[0].ends_with('…'));
    }

    #[test]
    fn filter_uses_module_filter() {
        let mut st = AppState::new();
        st.module_names = vec!["exploit/a/b".into(), "exploit/c/d".into()];
        st.module_filter = "C/".into();
        assert_eq!(st.filtered_modules(), ["exploit/c/d"]);
    }
}
