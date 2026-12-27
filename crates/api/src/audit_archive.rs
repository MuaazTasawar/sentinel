//! Watching over the archived part of this node's own audit log (phase 63).
//!
//! `sentinel_audit::open_log` closes and compresses old parts of the log by
//! itself, and at a start it verifies only what is not archived: that is what
//! keeps a restart short. The archived entries are verified here instead, in
//! the background, once after every start and once a day.
//!
//! A part that is missing, changed or out of order is a **problem**: the node
//! reports it (error log, `/readyz` not ready, `sentinel_audit_archive_problem`
//! = 1) and records it in the log. Nothing is repaired; what is there is the
//! evidence. It clears when a later check finds the archive in order.
//!
//! Failing to archive (no space, no permission) is another matter: no entry is
//! lost, the log only stays longer than it should. That is logged, shown in
//! the same metric, and tried again.

use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use sentinel_audit::Archive;

use crate::state::AppState;

/// How often failed attempts are looked for and repeated.
const RETRY: Duration = Duration::from_secs(60);
/// How often every archived entry is verified.
const CHECK: Duration = Duration::from_secs(24 * 3600);

/// This node's archive, for `/readyz` and `/metrics`.
#[derive(Debug, Default)]
pub struct ArchiveStatus {
    /// `None` for a log in memory (tests).
    archive: Option<Arc<Archive>>,
    problem: StdMutex<Option<String>>,
}

impl ArchiveStatus {
    pub fn new(archive: Arc<Archive>) -> Self {
        Self {
            archive: Some(archive),
            problem: Default::default(),
        }
    }

    /// What the last check found wrong with the archived entries.
    pub fn problem(&self) -> Option<String> {
        self.problem.lock().unwrap().clone()
    }

    /// Why the last attempt to archive entries failed.
    pub fn error(&self) -> Option<String> {
        self.archive.as_ref().and_then(|a| a.error())
    }

    /// How many entries are archived.
    pub fn entries(&self) -> u64 {
        self.archive.as_ref().map_or(0, |a| a.entries())
    }
}

/// Verifies every archived entry, and reports what is new about the result.
pub async fn check_once(state: &AppState) {
    let Some(archive) = state.audit_archive.archive.clone() else {
        return;
    };
    let started = Instant::now();
    let result = tokio::task::spawn_blocking(move || archive.check().map_err(|e| e.to_string()))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    let problem = match result {
        Ok(entries) => {
            if entries > 0 {
                tracing::info!(
                    entries,
                    seconds = started.elapsed().as_secs_f32(),
                    "the archived part of the audit log verifies"
                );
            }
            None
        }
        Err(e) => Some(e),
    };
    let before = std::mem::replace(
        &mut *state.audit_archive.problem.lock().unwrap(),
        problem.clone(),
    );
    match problem {
        Some(problem) if before.as_ref() != Some(&problem) => {
            tracing::error!(%problem, "the archived part of this node's audit log does not verify; it was left as it is");
            state.audit.lock().await.append(format!(
                "the archived part of this audit log does not verify: {problem}"
            ));
        }
        None if before.is_some() => {
            tracing::info!("the archived part of the audit log is in order again");
        }
        _ => {}
    }
}

pub fn spawn(state: AppState) {
    let Some(archive) = state.audit_archive.archive.clone() else {
        return;
    };
    tokio::spawn(async move {
        let mut logged = None;
        let mut checked: Option<Instant> = None;
        loop {
            if checked.is_none_or(|at| at.elapsed() >= CHECK) {
                check_once(&state).await;
                checked = Some(Instant::now());
            }
            let error = archive.error();
            if let Some(error) = &error {
                if logged.as_ref() != Some(error) {
                    tracing::warn!(%error, "could not archive old audit entries; they stay where they are, and it is tried again");
                }
                archive.compress();
            }
            logged = error;
            tokio::time::sleep(RETRY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_support::unsealed_state;

    #[tokio::test]
    async fn a_changed_archive_is_reported_once_and_clears_when_it_is_put_back() {
        let (mut state, d) = unsealed_state().await;
        // Nothing to check for a log in memory.
        check_once(&state).await;
        assert_eq!(state.audit_archive.problem(), None);

        let path = d.path().join("own.audit.jsonl");
        let mut log = sentinel_audit::open_log(&path, 100).unwrap();
        for i in 0..250 {
            let _ = log.chain.append_deferred(format!("mine {i}"));
        }
        log.archive.wait_idle();
        *state.audit.lock().await = log.chain;
        state.audit_archive = Arc::new(ArchiveStatus::new(log.archive));
        check_once(&state).await;
        assert_eq!(state.audit_archive.problem(), None);
        assert_eq!(state.audit_archive.entries(), 200);
        assert_eq!(state.audit.lock().await.len(), 250);

        let part = sentinel_audit::archive_dir(&path).join("000000000100.jsonl.gz");
        let aside = d.path().join("aside");
        std::fs::rename(&part, &aside).unwrap();
        for _ in 0..2 {
            check_once(&state).await;
            let problem = state.audit_archive.problem().unwrap();
            assert!(problem.contains("000000000100.jsonl.gz"), "{problem}");
            assert_eq!(state.audit.lock().await.len(), 251, "recorded once");
        }
        std::fs::rename(&aside, &part).unwrap();
        check_once(&state).await;
        assert_eq!(state.audit_archive.problem(), None);
        assert!(state.audit.lock().await.is_healthy());
    }
}
