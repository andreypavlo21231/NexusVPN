use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::device::DeviceFingerprint;

use super::SessionState;

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub id: Uuid,
    pub device: DeviceFingerprint,
    pub state: SessionState,
    pub created_at: Instant,
    pub last_activity: Instant,
    pub resume_expires_at: Option<Instant>,
    resume_token_ttl: Duration,
    resume_token_hash: Option<[u8; 32]>,
}

#[derive(Debug)]
pub struct SessionManager {
    sessions: Mutex<HashMap<Uuid, SessionRecord>>,
    idle_timeout: Duration,
}

impl SessionManager {
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            idle_timeout,
        }
    }

    pub fn create_pending_session(&self, device: DeviceFingerprint) -> SessionRecord {
        let now = Instant::now();
        let record = SessionRecord {
            id: Uuid::new_v4(),
            device,
            state: SessionState::Pending,
            created_at: now,
            last_activity: now,
            resume_expires_at: None,
            resume_token_ttl: Duration::ZERO,
            resume_token_hash: None,
        };
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(record.id, record.clone());
        record
    }

    /// Activates a pending session and stores only a SHA-256 digest of its resume token.
    pub fn activate_session_with_token(
        &self,
        id: &Uuid,
        token_hash: [u8; 32],
        token_ttl: Duration,
    ) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match sessions.get_mut(id) {
            Some(session) if session.state == SessionState::Pending => {
                let now = Instant::now();
                session.state = SessionState::Active;
                session.last_activity = now;
                session.resume_token_hash = Some(token_hash);
                session.resume_token_ttl = token_ttl;
                session.resume_expires_at = None;
                true
            }
            _ => false,
        }
    }

    /// Compatibility helper for tests and callers that do not issue resume tokens.
    pub fn activate_session(&self, id: &Uuid) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match sessions.get_mut(id) {
            Some(session) if session.state == SessionState::Pending => {
                session.state = SessionState::Active;
                session.last_activity = Instant::now();
                true
            }
            _ => false,
        }
    }

    /// Suspends an active session after transport loss. The resume token remains valid
    /// only until its stored expiry and can be consumed exactly once by resume_session.
    pub fn suspend_session(&self, id: &Uuid) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match sessions.get_mut(id) {
            Some(session) if session.state == SessionState::Active => {
                session.state = SessionState::Suspended;
                session.resume_expires_at = Some(Instant::now() + session.resume_token_ttl);
                true
            }
            _ => false,
        }
    }

    /// Atomically consumes the previous token and rotates it to a new token.
    /// The caller must pass SHA-256 digests, never raw token material.
    pub fn resume_session(
        &self,
        id: &Uuid,
        device: &DeviceFingerprint,
        presented_token_hash: [u8; 32],
        replacement_token_hash: [u8; 32],
        token_ttl: Duration,
    ) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let Some(session) = sessions.get_mut(id) else {
            return false;
        };

        let now = Instant::now();
        let valid = session.state == SessionState::Suspended
            && &session.device == device
            && session.resume_expires_at.is_some_and(|expiry| now < expiry)
            && session
                .resume_token_hash
                .is_some_and(|stored| constant_time_eq(&stored, &presented_token_hash));

        if !valid {
            return false;
        }

        session.state = SessionState::Active;
        session.last_activity = now;
        session.resume_token_hash = Some(replacement_token_hash);
        session.resume_token_ttl = token_ttl;
        session.resume_expires_at = None;
        true
    }

    pub fn get_session(&self, id: &Uuid) -> Option<SessionRecord> {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
    }

    pub fn touch(&self, id: &Uuid) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match sessions.get_mut(id) {
            Some(session) if session.state == SessionState::Active => {
                session.last_activity = Instant::now();
                true
            }
            _ => false,
        }
    }

    pub fn close_session(&self, id: &Uuid) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        match sessions.get_mut(id) {
            Some(session) => {
                session.state = SessionState::Closed;
                session.resume_token_hash = None;
                session.resume_expires_at = None;
                true
            }
            None => false,
        }
    }

    pub fn close_sessions_for_device(&self, device: &DeviceFingerprint) -> Vec<Uuid> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut closed = Vec::new();
        for session in sessions.values_mut() {
            if &session.device == device && session.state != SessionState::Closed {
                session.state = SessionState::Closed;
                session.resume_token_hash = None;
                session.resume_expires_at = None;
                closed.push(session.id);
            }
        }
        closed
    }

    pub fn expire_idle_sessions(&self) -> Vec<Uuid> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut expired = Vec::new();
        for session in sessions.values_mut() {
            let idle_expired = session.state == SessionState::Active
                && now.duration_since(session.last_activity) >= self.idle_timeout;
            let resume_expired = session.state == SessionState::Suspended
                && session
                    .resume_expires_at
                    .is_some_and(|expiry| now >= expiry);
            if idle_expired || resume_expired {
                session.state = SessionState::Closed;
                session.resume_token_hash = None;
                session.resume_expires_at = None;
                expired.push(session.id);
            }
        }
        expired
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|s| s.state == SessionState::Active)
            .count()
    }

    pub fn suspended_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|s| s.state == SessionState::Suspended)
            .count()
    }
}

pub fn hash_resume_token(token: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(token);
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right.iter())
        .fold(0u8, |diff, (a, b)| diff | (*a ^ *b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint() -> DeviceFingerprint {
        DeviceFingerprint::from_certificate_der(b"test-certificate")
    }

    #[test]
    fn pending_session_is_not_active_until_activated() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let session = manager.create_pending_session(fingerprint());
        assert_eq!(session.state, SessionState::Pending);
        assert_eq!(manager.active_count(), 0);
        assert!(!manager.touch(&session.id));
        assert!(manager.activate_session(&session.id));
        assert_eq!(
            manager.get_session(&session.id).unwrap().state,
            SessionState::Active
        );
        assert_eq!(manager.active_count(), 1);
    }

    #[test]
    fn pending_session_can_be_closed_after_failed_handshake() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let session = manager.create_pending_session(fingerprint());
        assert!(manager.close_session(&session.id));
        assert_eq!(manager.active_count(), 0);
        assert!(!manager.activate_session(&session.id));
    }

    #[test]
    fn heartbeat_touches_only_active_session() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let session = manager.create_pending_session(fingerprint());
        assert!(!manager.touch(&session.id));
        assert!(manager.activate_session(&session.id));
        assert!(manager.touch(&session.id));
    }

    #[test]
    fn idle_session_expires() {
        let manager = SessionManager::new(Duration::ZERO);
        let session = manager.create_pending_session(fingerprint());
        assert!(manager.activate_session(&session.id));
        assert_eq!(manager.expire_idle_sessions(), vec![session.id]);
        assert_eq!(manager.active_count(), 0);
    }

    #[test]
    fn resume_succeeds_and_rotates_token() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let device = fingerprint();
        let session = manager.create_pending_session(device);
        let token_a = hash_resume_token(b"resume-token-A");
        let token_b = hash_resume_token(b"resume-token-B");
        let token_c = hash_resume_token(b"resume-token-C");

        assert!(manager.activate_session_with_token(&session.id, token_a, Duration::from_secs(60)));
        assert!(manager.suspend_session(&session.id));
        assert_eq!(manager.suspended_count(), 1);
        assert!(manager.resume_session(
            &session.id,
            &device,
            token_a,
            token_b,
            Duration::from_secs(60)
        ));
        assert_eq!(manager.active_count(), 1);
        assert!(!manager.resume_session(
            &session.id,
            &device,
            token_a,
            token_c,
            Duration::from_secs(60)
        ));
        assert!(manager.suspend_session(&session.id));
        assert!(manager.resume_session(
            &session.id,
            &device,
            token_b,
            token_c,
            Duration::from_secs(60)
        ));
    }

    #[test]
    fn concurrent_resume_allows_exactly_one_token_consumer() {
        let manager = std::sync::Arc::new(SessionManager::new(Duration::from_secs(30)));
        let device = fingerprint();
        let session = manager.create_pending_session(device);
        let presented = hash_resume_token(b"single-use-concurrent-token");
        assert!(manager.activate_session_with_token(
            &session.id,
            presented,
            Duration::from_secs(60),
        ));
        assert!(manager.suspend_session(&session.id));

        let mut workers = Vec::new();
        for index in 0..8u8 {
            let manager = std::sync::Arc::clone(&manager);
            let session_id = session.id;
            workers.push(std::thread::spawn(move || {
                manager.resume_session(
                    &session_id,
                    &device,
                    presented,
                    [index; 32],
                    Duration::from_secs(60),
                )
            }));
        }

        let successful_resumes = workers
            .into_iter()
            .map(|worker| worker.join().expect("resume worker panicked"))
            .filter(|success| *success)
            .count();
        assert_eq!(successful_resumes, 1);
        assert_eq!(manager.active_count(), 1);
    }

    #[test]
    fn resume_rejects_wrong_device() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let device = fingerprint();
        let other = DeviceFingerprint::from_certificate_der(b"other device");
        let session = manager.create_pending_session(device);
        let token = hash_resume_token(b"resume-token");
        assert!(manager.activate_session_with_token(&session.id, token, Duration::from_secs(60)));
        assert!(manager.suspend_session(&session.id));
        assert!(!manager.resume_session(
            &session.id,
            &other,
            token,
            [7; 32],
            Duration::from_secs(60)
        ));
    }

    #[test]
    fn expired_resume_token_cannot_restore_session() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let device = fingerprint();
        let session = manager.create_pending_session(device);
        let token = hash_resume_token(b"resume-token");
        assert!(manager.activate_session_with_token(&session.id, token, Duration::ZERO));
        assert!(manager.suspend_session(&session.id));
        assert!(!manager.resume_session(
            &session.id,
            &device,
            token,
            [8; 32],
            Duration::from_secs(60)
        ));
    }

    #[test]
    fn revoked_device_sessions_lose_resume_tokens() {
        let manager = SessionManager::new(Duration::from_secs(30));
        let device = fingerprint();
        let session = manager.create_pending_session(device);
        let token = hash_resume_token(b"resume-token");
        assert!(manager.activate_session_with_token(&session.id, token, Duration::from_secs(60)));
        assert!(manager.suspend_session(&session.id));
        assert_eq!(manager.close_sessions_for_device(&device), vec![session.id]);
        assert_eq!(
            manager.get_session(&session.id).unwrap().state,
            SessionState::Closed
        );
        assert!(!manager.resume_session(
            &session.id,
            &device,
            token,
            [9; 32],
            Duration::from_secs(60)
        ));
    }
}
