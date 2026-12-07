//! Pure state transitions: `reduce(&mut AppState, Event)`.

use crate::engine::{CTX_CHECK, CTX_RUN, CTX_SCAN};
use crate::modules::ModuleType;
use crate::protocol::{Event, ScanStatus, UserError};
use crate::state::{
    AppState, ConnStatus, ConsoleState, FinishedJob, ListenerStatus, ScanState, Scrollback,
};

pub fn reduce(state: &mut AppState, event: Event) {
    match event {
        Event::Connected { version, has_db } => {
            state.conn = ConnStatus::Connected { version, has_db };
        }
        Event::ConnectFailed(e) => {
            let e = e.capped();
            state.conn = ConnStatus::Failed(e.clone());
            state.push_toast(e);
        }
        Event::Disconnected { reason } => {
            state.conn = ConnStatus::Disconnected;
            state.consoles.clear();
            state.sessions.clear();
            state.session_output.clear();
            state.jobs.clear();
            state.running = None;
            state.payload_names.clear();
            state.scan = ScanState::Idle;
            state.push_log(format!("disconnected: {reason}"));
        }

        Event::Modules(list) => {
            state.module_names = list.names;
            state.module_kind = list.kind;
            state.module_query = list.query;
        }
        Event::ModuleSuggestions(s) => state.module_suggestions = Some(s),
        Event::ModuleDetail(detail) => {
            let for_selected_exploit = detail.kind == ModuleType::Payload
                && state
                    .selected_module
                    .as_ref()
                    .is_some_and(|m| m.kind != ModuleType::Payload);
            if for_selected_exploit {
                state.payload_detail = Some(*detail);
            } else {
                state.selected_module = Some(*detail);
                state.payload_detail = None;
            }
        }
        Event::RunStarted { kind, name, check } => state.running = Some((kind, name, check)),
        Event::RunResult(r) => {
            state.running = None;
            state.last_run = Some(r);
        }

        Event::ConsoleCreated { id } => {
            if state.console(&id).is_none() {
                state.consoles.push(ConsoleState {
                    id,
                    output: Scrollback::new(),
                });
            }
        }
        Event::ConsoleData { id, spans } => {
            // Data for a console already closed is dropped on purpose.
            if let Some(c) = state.consoles.iter_mut().find(|c| c.id == id) {
                c.output.push(spans);
            }
        }
        Event::ConsoleClosed { id } => state.consoles.retain(|c| c.id != id),

        Event::Sessions(list) => {
            state
                .session_output
                .retain(|id, _| list.iter().any(|s| s.id == *id));
            state.sessions = list;
        }
        Event::SessionOutput { id, spans } => {
            state.session_output.entry(id).or_default().push(spans);
        }
        Event::Jobs(list) => state.jobs = list,
        Event::JobFinished { id, name, outcome } => {
            state.push_history(FinishedJob { id, name, outcome });
        }

        Event::Hosts(h) => state.hosts = h,
        Event::Loot(l) => state.loot = l,
        Event::ScanProgress { backend, message } => {
            state.scan = ScanState::Running { backend, message };
        }
        Event::ScanResult(o) => {
            state.scan = ScanState::Idle;
            if let ScanStatus::Failed(reason) = &o.status {
                state.push_toast(UserError::new(CTX_SCAN, reason.clone()));
            }
            state.scan_result = Some(o);
        }
        Event::PayloadGenerated { payload, bytes } => {
            state.generated_payload = Some(crate::state::GeneratedPayload { payload, bytes });
        }
        Event::PayloadNames(names) => state.payload_names = names,
        Event::ListenerStarted { job_id, uuid } => {
            state.listener_status = Some(ListenerStatus { job_id, uuid });
        }

        Event::Error(e) => {
            if e.context == CTX_RUN || e.context == CTX_CHECK {
                state.running = None;
            }
            state.push_toast(e);
        }
        Event::Log(line) => state.push_log(line),
        Event::LoggedOut => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::ansi::Span;
    use crate::jobs::JobOutcome;
    use crate::parse::nmap::Host as ScanHost;
    use crate::parse::os::OsKind;
    use crate::protocol::{
        HostInfo, ModuleDetail, ModuleList, RunResult, ScanBackendKind, ScanOutcome, ServiceInfo,
    };
    use msf_rpc::{JobEntry, Loot, ModuleInfo, Session};

    fn host(address: &str) -> HostInfo {
        HostInfo {
            address: address.into(),
            name: String::new(),
            os_name: String::new(),
            os: OsKind::Unknown,
            state: "alive".into(),
            owned: false,
            services: vec![ServiceInfo {
                port: 22,
                proto: "tcp".into(),
                name: "ssh".into(),
                info: String::new(),
            }],
            vulns: vec![],
        }
    }

    fn sp(t: &str) -> Span {
        Span {
            text: t.into(),
            fg: None,
            bold: false,
        }
    }

    fn detail(kind: ModuleType, name: &str) -> ModuleDetail {
        ModuleDetail {
            kind,
            name: name.into(),
            info: ModuleInfo::default(),
            options: vec![],
            payloads: vec![],
        }
    }

    fn sess(id: u32) -> Session {
        Session {
            id,
            ..Session::default()
        }
    }

    fn with_console(id: &str) -> AppState {
        let mut st = AppState::new();
        reduce(&mut st, Event::ConsoleCreated { id: id.into() });
        st
    }

    #[test]
    fn connect_lifecycle() {
        let mut st = AppState::new();
        st.mark_connecting();
        assert_eq!(st.conn, ConnStatus::Connecting);
        reduce(
            &mut st,
            Event::Connected {
                version: "6.4".into(),
                has_db: true,
            },
        );
        assert!(st.is_connected());
        reduce(
            &mut st,
            Event::ConnectFailed(UserError::new("Connect", "no")),
        );
        assert_eq!(st.conn, ConnStatus::Failed(UserError::new("Connect", "no")));
        assert_eq!(st.toasts.len(), 1);
    }

    #[test]
    fn disconnect_clears_live_state_keeps_caches() {
        let mut st = with_console("1");
        st.module_names = vec!["exploit/x".into()];
        reduce(&mut st, Event::Sessions(vec![sess(1)]));
        reduce(
            &mut st,
            Event::Jobs(vec![JobEntry {
                id: 1,
                name: "j".into(),
            }]),
        );
        reduce(
            &mut st,
            Event::SessionOutput {
                id: 1,
                spans: vec![sp("x")],
            },
        );
        reduce(&mut st, Event::Hosts(vec![host("10.0.0.1")]));
        reduce(
            &mut st,
            Event::Disconnected {
                reason: "bye".into(),
            },
        );
        assert_eq!(st.conn, ConnStatus::Disconnected);
        assert!(st.consoles.is_empty() && st.sessions.is_empty() && st.jobs.is_empty());
        assert!(st.session_output.is_empty());
        assert_eq!(st.module_names.len(), 1);
        assert_eq!(st.hosts.len(), 1);
        assert_eq!(st.log.back().map(String::as_str), Some("disconnected: bye"));
    }

    #[test]
    fn modules_listing() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::Modules(ModuleList {
                kind: Some(ModuleType::Exploit),
                query: None,
                names: vec!["exploit/a".into(), "exploit/b".into()],
            }),
        );
        assert_eq!(st.module_names.len(), 2);
        assert_eq!(st.module_kind, Some(ModuleType::Exploit));
        st.module_filter = "b".into();
        assert_eq!(st.filtered_modules(), ["exploit/b"]);
    }

    #[test]
    fn module_detail_routes_payload_detail() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::ModuleDetail(Box::new(detail(ModuleType::Exploit, "exploit/a"))),
        );
        assert_eq!(
            st.selected_module.as_ref().map(|d| d.name.as_str()),
            Some("exploit/a")
        );
        reduce(
            &mut st,
            Event::ModuleDetail(Box::new(detail(ModuleType::Payload, "payload/p"))),
        );
        assert_eq!(
            st.payload_detail.as_ref().map(|d| d.name.as_str()),
            Some("payload/p")
        );
        assert_eq!(
            st.selected_module.as_ref().map(|d| d.name.as_str()),
            Some("exploit/a")
        );
        // Selecting another exploit drops the old payload detail.
        reduce(
            &mut st,
            Event::ModuleDetail(Box::new(detail(ModuleType::Exploit, "exploit/b"))),
        );
        assert!(st.payload_detail.is_none());
    }

    #[test]
    fn payload_detail_without_selection_becomes_selection() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::ModuleDetail(Box::new(detail(ModuleType::Payload, "payload/p"))),
        );
        assert!(st.selected_module.is_some() && st.payload_detail.is_none());
    }

    #[test]
    fn run_started_and_result() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::RunStarted {
                kind: ModuleType::Exploit,
                name: "exploit/a".into(),
                check: true,
            },
        );
        assert_eq!(
            st.running,
            Some((ModuleType::Exploit, "exploit/a".into(), true))
        );
        let r = RunResult {
            kind: ModuleType::Exploit,
            name: "exploit/a".into(),
            check: true,
            job_id: Some(3),
            uuid: "u".into(),
        };
        reduce(&mut st, Event::RunResult(r.clone()));
        assert!(st.running.is_none());
        assert_eq!(st.last_run, Some(r));
    }

    #[test]
    fn console_lifecycle() {
        let mut st = with_console("1");
        reduce(&mut st, Event::ConsoleCreated { id: "1".into() });
        assert_eq!(st.consoles.len(), 1, "duplicate create is ignored");
        reduce(
            &mut st,
            Event::ConsoleData {
                id: "1".into(),
                spans: vec![sp("ab")],
            },
        );
        reduce(
            &mut st,
            Event::ConsoleData {
                id: "1".into(),
                spans: vec![sp("cd")],
            },
        );
        reduce(
            &mut st,
            Event::ConsoleData {
                id: "9".into(),
                spans: vec![sp("zz")],
            },
        );
        assert_eq!(
            st.console("1").map(|c| c.output.text()).as_deref(),
            Some("abcd")
        );
        assert!(st.console("9").is_none());
        reduce(&mut st, Event::ConsoleClosed { id: "1".into() });
        assert!(st.consoles.is_empty());
    }

    #[test]
    fn console_scrollback_is_capped() {
        let mut st = with_console("1");
        let big = "x".repeat(crate::state::SCROLLBACK_CHARS);
        reduce(
            &mut st,
            Event::ConsoleData {
                id: "1".into(),
                spans: vec![sp(&big), sp("tail")],
            },
        );
        let c = st.console("1");
        assert_eq!(
            c.map(|c| c.output.chars()),
            Some(crate::state::SCROLLBACK_CHARS)
        );
        assert!(c.is_some_and(|c| c.output.text().ends_with("xtail")));
    }

    #[test]
    fn sessions_and_output() {
        let mut st = AppState::new();
        reduce(&mut st, Event::Sessions(vec![sess(1), sess(2)]));
        reduce(
            &mut st,
            Event::SessionOutput {
                id: 1,
                spans: vec![sp("a")],
            },
        );
        reduce(
            &mut st,
            Event::SessionOutput {
                id: 2,
                spans: vec![sp("b")],
            },
        );
        reduce(&mut st, Event::Sessions(vec![sess(2)]));
        assert_eq!(st.sessions.len(), 1);
        assert!(!st.session_output.contains_key(&1));
        assert_eq!(
            st.session_output.get(&2).map(Scrollback::text).as_deref(),
            Some("b")
        );
    }

    #[test]
    fn jobs_and_history() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::Jobs(vec![JobEntry {
                id: 7,
                name: "h".into(),
            }]),
        );
        assert_eq!(st.jobs.len(), 1);
        for i in 0..(crate::state::MAX_JOB_HISTORY as u32 + 3) {
            reduce(
                &mut st,
                Event::JobFinished {
                    id: i,
                    name: "h".into(),
                    outcome: JobOutcome::Ended,
                },
            );
        }
        assert_eq!(st.job_history.len(), crate::state::MAX_JOB_HISTORY);
        assert_eq!(st.job_history.front().map(|j| j.id), Some(3));
    }

    #[test]
    fn hosts_loot_scan_payload() {
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::Hosts(vec![host("10.0.0.1"), host("10.0.0.2")]),
        );
        reduce(&mut st, Event::Loot(vec![Loot::default()]));
        assert_eq!((st.hosts.len(), st.loot.len()), (2, 1));
        reduce(
            &mut st,
            Event::ScanProgress {
                backend: ScanBackendKind::DbNmap,
                message: "50%".into(),
            },
        );
        assert!(matches!(st.scan, ScanState::Running { .. }));
        reduce(
            &mut st,
            Event::ScanResult(ScanOutcome {
                backend: ScanBackendKind::DbNmap,
                target: "10.0.0.0/24".into(),
                status: ScanStatus::Completed,
                hosts: vec![ScanHost {
                    ip: "10.0.0.1".into(),
                    services: vec![],
                }],
            }),
        );
        assert_eq!(st.scan, ScanState::Idle);
        assert_eq!(st.scan_result.as_ref().map(|r| r.hosts.len()), Some(1));
        assert!(st.toasts.is_empty(), "a completed scan raises no toast");
        reduce(
            &mut st,
            Event::PayloadGenerated {
                payload: "p".into(),
                bytes: vec![1, 2],
            },
        );
        assert_eq!(
            st.generated_payload.as_ref().map(|g| g.bytes.len()),
            Some(2)
        );
    }

    #[test]
    fn cancelled_and_failed_scans_return_to_idle_and_failure_toasts() {
        let outcome = |status| {
            Event::ScanResult(ScanOutcome {
                backend: ScanBackendKind::WslNmap,
                target: "10.0.0.1".into(),
                status,
                hosts: vec![],
            })
        };
        let mut st = AppState::new();
        reduce(
            &mut st,
            Event::ScanProgress {
                backend: ScanBackendKind::WslNmap,
                message: "x".into(),
            },
        );
        reduce(&mut st, outcome(ScanStatus::Cancelled));
        assert_eq!(st.scan, ScanState::Idle);
        assert!(st.toasts.is_empty());
        assert_eq!(
            st.scan_result.as_ref().map(|r| &r.status),
            Some(&ScanStatus::Cancelled)
        );
        reduce(&mut st, outcome(ScanStatus::Failed("nmap failed".into())));
        assert_eq!(st.scan, ScanState::Idle);
        assert_eq!(
            st.toasts.back(),
            Some(&UserError::new(CTX_SCAN, "nmap failed"))
        );
        assert_eq!(
            st.scan_result.as_ref().map(|r| &r.status),
            Some(&ScanStatus::Failed("nmap failed".into()))
        );
    }

    #[test]
    fn failed_run_clears_running() {
        let mut st = AppState::new();
        st.running = Some((ModuleType::Exploit, "exploit/a".into(), false));
        reduce(&mut st, Event::Error(UserError::new("Other", "x")));
        assert!(st.running.is_some());
        reduce(&mut st, Event::Error(UserError::new(CTX_RUN, "x")));
        assert!(st.running.is_none());
        st.running = Some((ModuleType::Exploit, "exploit/a".into(), true));
        reduce(&mut st, Event::Error(UserError::new(CTX_CHECK, "x")));
        assert!(st.running.is_none());
    }

    #[test]
    fn payload_names_do_not_touch_module_list_and_clear_on_disconnect() {
        let mut st = AppState::new();
        st.module_names = vec!["exploit/x".into()];
        st.module_kind = Some(ModuleType::Exploit);
        reduce(&mut st, Event::PayloadNames(vec!["payload/a/b".into()]));
        assert_eq!(st.payload_names, ["payload/a/b"]);
        assert_eq!(st.module_names, ["exploit/x"]);
        assert_eq!(st.module_kind, Some(ModuleType::Exploit));
        reduce(&mut st, Event::Disconnected { reason: "x".into() });
        assert!(st.payload_names.is_empty());
        assert_eq!(st.module_names, ["exploit/x"]);
    }

    #[test]
    fn listener_events_leave_running_alone() {
        let mut st = AppState::new();
        st.running = Some((ModuleType::Exploit, "exploit/a".into(), false));
        reduce(
            &mut st,
            Event::Error(UserError::new("Start listener", "Rex::AddressInUse")),
        );
        assert!(st.running.is_some() && st.listener_status.is_none());
        assert_eq!(st.toasts.len(), 1);
        reduce(
            &mut st,
            Event::ListenerStarted {
                job_id: Some(7),
                uuid: "u".into(),
            },
        );
        assert!(st.running.is_some());
        assert_eq!(
            st.listener_status,
            Some(ListenerStatus {
                job_id: Some(7),
                uuid: "u".into()
            })
        );
        assert!(st.last_run.is_none());
    }

    #[test]
    fn error_and_log() {
        let mut st = AppState::new();
        reduce(&mut st, Event::Error(UserError::new("c", "m")));
        reduce(&mut st, Event::Log("hello".into()));
        assert_eq!(st.toasts.back(), Some(&UserError::new("c", "m")));
        assert_eq!(st.log.back().map(String::as_str), Some("hello"));
    }
}
