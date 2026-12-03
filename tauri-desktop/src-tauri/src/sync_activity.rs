//! Vault-local progress without payloads, keys or file names.
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
pub(crate) struct Tracker(Arc<Mutex<State>>);
#[derive(Default)]
struct State {
    generation: u64,
    next: u64,
    attempts: BTreeMap<u64, &'static str>,
    requested: Option<Instant>,
    started: Option<Instant>,
    changed: Option<Instant>,
    finished: Option<Instant>,
    sent: u64,
    received: u64,
    applied: u64,
    bytes_sent: u64,
    bytes_received: u64,
    error: Option<String>,
    succeeded: bool,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub running: bool,
    pub phase: &'static str,
    pub sent: u64,
    pub received: u64,
    pub applied: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub elapsed_secs: u64,
    pub unchanged_secs: u64,
    pub error: Option<String>,
    pub recent_success: bool,
}
pub(crate) struct Attempt {
    tracker: Tracker,
    generation: u64,
    id: u64,
    finished: bool,
}
impl Tracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn reset(&self) {
        let mut state = self.lock();
        *state = State {
            generation: state.generation.wrapping_add(1),
            ..Default::default()
        };
    }
    pub fn request(&self) {
        let mut state = self.lock();
        if state.attempts.is_empty() {
            *state = State {
                generation: state.generation.wrapping_add(1),
                started: Some(Instant::now()),
                changed: Some(Instant::now()),
                requested: Some(Instant::now()),
                ..Default::default()
            };
        }
    }
    pub fn begin(&self) -> Attempt {
        let mut state = self.lock();
        if state.attempts.is_empty() && state.requested.is_none() {
            *state = State {
                generation: state.generation.wrapping_add(1),
                started: Some(Instant::now()),
                changed: Some(Instant::now()),
                ..Default::default()
            };
        }
        state.requested = None;
        state.next = state.next.wrapping_add(1);
        let id = state.next;
        // RegistrySync has at most four jobs. Stay bounded if reused elsewhere.
        if state.attempts.len() < 16 {
            state.attempts.insert(id, "authenticating");
        }
        Attempt {
            tracker: self.clone(),
            generation: state.generation,
            id,
            finished: false,
        }
    }
    pub fn connection_failed(&self) {
        let mut state = self.lock();
        if state.attempts.is_empty() && state.requested.is_some() {
            state.error = Some("Connexion impossible avec l’appareil autorisé ; vérifiez que son coffre est ouvert et son réseau accessible.".into());
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        let mut state = self.lock();
        if state.attempts.is_empty()
            && state
                .requested
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(20))
        {
            state.requested = None;
            if state.error.is_none() {
                state.error = Some("Aucun échange démarré : l’autre appareil doit être déverrouillé, autorisé et visible sur le même réseau.".into());
            }
            state.finished = Some(Instant::now());
        }
        let running = !state.attempts.is_empty() || state.requested.is_some();
        Snapshot {
            running,
            phase: state
                .attempts
                .last_key_value()
                .map(|(_, p)| *p)
                .unwrap_or(if running { "searching" } else { "idle" }),
            sent: state.sent,
            received: state.received,
            applied: state.applied,
            bytes_sent: state.bytes_sent,
            bytes_received: state.bytes_received,
            elapsed_secs: state.started.map_or(0, |t| t.elapsed().as_secs()),
            unchanged_secs: state.changed.map_or(0, |t| t.elapsed().as_secs()),
            error: if running { None } else { state.error.clone() },
            recent_success: !running
                && state.succeeded
                && state.error.is_none()
                && state
                    .finished
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(8)),
        }
    }
}
impl Attempt {
    fn update(&self, f: impl FnOnce(&mut State)) {
        let mut state = self.tracker.lock();
        if state.generation == self.generation && state.attempts.contains_key(&self.id) {
            f(&mut state);
        }
    }
    pub fn phase(&self, phase: &'static str) {
        self.update(|s| {
            s.attempts.insert(self.id, phase);
            s.changed = Some(Instant::now());
        });
    }
    pub fn sent(&self) {
        self.update(|s| {
            s.sent = s.sent.saturating_add(1);
            s.changed = Some(Instant::now());
        });
    }
    pub fn received(&self) {
        self.update(|s| {
            s.received = s.received.saturating_add(1);
            s.changed = Some(Instant::now());
        });
    }
    pub fn bytes(&self, sent: bool, count: usize) {
        self.update(|s| {
            if sent {
                s.bytes_sent = s.bytes_sent.saturating_add(count as u64);
            } else {
                s.bytes_received = s.bytes_received.saturating_add(count as u64);
            }
            s.changed = Some(Instant::now());
        });
    }
    pub fn applied(&self, count: usize) {
        self.update(|s| {
            s.applied = s.applied.saturating_add(count as u64);
            s.changed = Some(Instant::now());
        });
    }
    fn finish(&mut self, result: Result<bool, &str>) {
        self.update(|s| {
            s.attempts.remove(&self.id);
            match result {
                Ok(true) => s.succeeded = true,
                Ok(false) => {
                    s.error = Some("Le contenu doit être autorisé sur les deux appareils.".into())
                }
                Err(error) => s.error = Some(error.chars().take(512).collect()),
            }
            if s.attempts.is_empty() {
                s.finished = Some(Instant::now());
            }
        });
        self.finished = true;
    }
    pub fn complete(mut self, result: &Result<bool, String>) {
        self.finish(result.as_ref().map(|b| *b).map_err(String::as_str));
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(Err(
                "Échange interrompu ; les versions reçues sont conservées.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn progress_and_error_replacement_follow_actual_attempts() {
        let t = Tracker::default();
        assert!(!t.snapshot().running);
        t.request();
        assert_eq!(t.snapshot().phase, "searching");
        let a = t.begin();
        a.phase("receiving");
        a.received();
        a.bytes(false, 4096);
        assert!(t.snapshot().running);
        assert_eq!(t.snapshot().received, 1);
        assert_eq!(t.snapshot().bytes_received, 4096);
        a.complete(&Err("synthetic interruption".into()));
        assert_eq!(
            t.snapshot().error.as_deref(),
            Some("synthetic interruption")
        );
        t.request();
        assert!(t.snapshot().error.is_none());
        let retry = t.begin();
        retry.applied(1);
        retry.complete(&Ok(true));
        assert!(!t.snapshot().running);
        assert!(t.snapshot().recent_success);
    }
    #[test]
    fn cancellation_and_old_tasks_cannot_keep_indicator_running() {
        let t = Tracker::default();
        let a = t.begin();
        drop(a);
        assert!(!t.snapshot().running);
        assert!(t.snapshot().error.is_some());
        let old = t.begin();
        t.reset();
        let current = t.begin();
        drop(old);
        assert!(t.snapshot().running);
        assert!(t.snapshot().error.is_none());
        current.complete(&Ok(true));
        assert!(t.snapshot().recent_success);
    }
    #[test]
    fn missing_peer_ends_search() {
        let t = Tracker::default();
        t.request();
        t.lock().requested = Some(Instant::now() - Duration::from_secs(21));
        assert!(!t.snapshot().running);
        assert!(t.snapshot().error.is_some());
    }
}
