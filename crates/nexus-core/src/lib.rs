pub mod device;
pub mod session;
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::{
        device::{DeviceFingerprint, DeviceRegistry},
        session::{SessionManager, SessionState},
    };

    #[test]
    fn fingerprint_is_deterministic() {
        let cert = b"test certificate DER";

        let first = DeviceFingerprint::from_certificate_der(cert);
        let second = DeviceFingerprint::from_certificate_der(cert);

        assert_eq!(first, second);
    }

    #[test]
    fn registry_authorizes_registered_device() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"trusted device");

        let mut registry = DeviceRegistry::new();

        assert!(registry.register(fingerprint, "lab-device-01"));
        assert!(registry.authorize(&fingerprint).is_some());
    }

    #[test]
    fn registry_rejects_unknown_device() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"unknown device");

        let registry = DeviceRegistry::new();

        assert!(registry.authorize(&fingerprint).is_none());
    }

    #[test]
    fn registry_rejects_revoked_device() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"revoked device");

        let mut registry = DeviceRegistry::new();

        assert!(registry.register(fingerprint, "lab-device-revoked"));
        assert!(registry.revoke(&fingerprint));
        assert!(registry.authorize(&fingerprint).is_none());
    }

    #[test]
    fn registry_prevents_duplicate_registration() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"duplicate device");

        let mut registry = DeviceRegistry::new();

        assert!(registry.register(fingerprint, "device"));
        assert!(!registry.register(fingerprint, "device-again"));
    }

    #[test]
    fn session_manager_creates_and_closes_session() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"session device");

        let manager = SessionManager::new(Duration::from_secs(60));

        let session = manager.create_pending_session(fingerprint);
        assert_eq!(session.state, SessionState::Pending);
        assert!(manager.activate_session(&session.id));

        assert_eq!(
            manager.get_session(&session.id).unwrap().state,
            SessionState::Active
        );
        assert_eq!(manager.active_count(), 1);
        assert!(manager.close_session(&session.id));

        let closed = manager.get_session(&session.id).unwrap();
        assert_eq!(closed.state, SessionState::Closed);
        assert_eq!(manager.active_count(), 0);
    }

    #[test]
    fn session_manager_updates_activity() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"heartbeat device");

        let manager = SessionManager::new(Duration::from_secs(60));
        let session = manager.create_pending_session(fingerprint);
        assert!(manager.activate_session(&session.id));

        assert!(manager.touch(&session.id));
        assert_eq!(
            manager.get_session(&session.id).unwrap().state,
            SessionState::Active
        );
    }

    #[test]
    fn session_manager_expires_idle_sessions() {
        let fingerprint = DeviceFingerprint::from_certificate_der(b"idle device");

        let manager = SessionManager::new(Duration::ZERO);
        let session = manager.create_pending_session(fingerprint);
        assert!(manager.activate_session(&session.id));

        let expired = manager.expire_idle_sessions();

        assert!(expired.contains(&session.id));
        assert_eq!(
            manager.get_session(&session.id).unwrap().state,
            SessionState::Closed
        );
    }
}
