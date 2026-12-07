//! Job-history diffing for the Jobs tab.

use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutcome {
    Ended,
    /// Heuristic only, see [`diff_jobs`].
    SessionOpened,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedJob<J> {
    pub id: J,
    pub name: String,
    pub outcome: JobOutcome,
}

/// Jobs present in `old` but gone from `new`.
///
/// Same-tick heuristic: msfrpcd exposes no job-to-session link, so every job
/// that vanishes in a tick where at least one session id is new is reported as
/// [`JobOutcome::SessionOpened`]; the session is not necessarily that job's.
pub fn diff_jobs<J: Ord + Clone, S: Eq + Hash>(
    old: &BTreeMap<J, String>,
    new: &BTreeMap<J, String>,
    old_sessions: &[S],
    new_sessions: &[S],
) -> Vec<EndedJob<J>> {
    let before: HashSet<&S> = old_sessions.iter().collect();
    let session_opened = new_sessions.iter().any(|s| !before.contains(s));
    let outcome = if session_opened {
        JobOutcome::SessionOpened
    } else {
        JobOutcome::Ended
    };
    old.iter()
        .filter(|(id, _)| !new.contains_key(*id))
        .map(|(id, name)| EndedJob {
            id: id.clone(),
            name: name.clone(),
            outcome,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn one(id: &str, name: &str, outcome: JobOutcome) -> Vec<EndedJob<String>> {
        vec![EndedJob {
            id: id.into(),
            name: name.into(),
            outcome,
        }]
    }

    #[test]
    fn empty_and_unchanged() {
        assert!(diff_jobs(&m(&[]), &m(&[]), &ids(&[]), &ids(&[])).is_empty());
        let same = m(&[("0", "a")]);
        assert!(diff_jobs(&same, &same, &ids(&[]), &ids(&["1"])).is_empty());
    }

    #[test]
    fn vanished_job_ended() {
        let got = diff_jobs(&m(&[("0", "handler")]), &m(&[]), &ids(&[]), &ids(&[]));
        assert_eq!(got, one("0", "handler", JobOutcome::Ended));
    }

    #[test]
    fn same_tick_heuristic_is_explicit() {
        // A new session in the same tick marks the vanished job "session opened"...
        let got = diff_jobs(&m(&[("0", "handler")]), &m(&[]), &ids(&[]), &ids(&["1"]));
        assert_eq!(got, one("0", "handler", JobOutcome::SessionOpened));
        // ...even if the job is unrelated: that is the documented limitation.
        let got = diff_jobs(
            &m(&[("0", "a"), ("1", "b")]),
            &m(&[("1", "b")]),
            &ids(&["5"]),
            &ids(&["5", "6"]),
        );
        assert_eq!(got, one("0", "a", JobOutcome::SessionOpened));
    }

    #[test]
    fn only_new_sessions_count() {
        let got = diff_jobs(
            &m(&[("0", "a"), ("1", "b")]),
            &m(&[("1", "b")]),
            &ids(&["5"]),
            &ids(&["5"]),
        );
        assert_eq!(got, one("0", "a", JobOutcome::Ended));
    }

    #[test]
    fn new_job_is_not_reported() {
        assert!(diff_jobs(&m(&[]), &m(&[("2", "c")]), &ids(&[]), &ids(&[])).is_empty());
    }

    #[test]
    fn generic_over_numeric_ids() {
        let old = BTreeMap::from([(10u32, "x".to_string())]);
        let got = diff_jobs(&old, &BTreeMap::new(), &[1u32], &[1u32, 2]);
        assert_eq!(got[0].outcome, JobOutcome::SessionOpened);
    }
}
