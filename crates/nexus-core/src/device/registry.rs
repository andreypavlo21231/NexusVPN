use std::collections::HashMap;

use super::DeviceFingerprint;

#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub fingerprint: DeviceFingerprint,
    pub label: String,
    pub revoked: bool,
}

#[derive(Debug, Default)]
pub struct DeviceRegistry {
    devices: HashMap<DeviceFingerprint, DeviceRecord>,
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, fingerprint: DeviceFingerprint, label: impl Into<String>) -> bool {
        if self.devices.contains_key(&fingerprint) {
            return false;
        }

        self.devices.insert(
            fingerprint,
            DeviceRecord {
                fingerprint,
                label: label.into(),
                revoked: false,
            },
        );

        true
    }

    pub fn authorize(&self, fingerprint: &DeviceFingerprint) -> Option<&DeviceRecord> {
        self.devices
            .get(fingerprint)
            .filter(|record| !record.revoked)
    }

    pub fn revoke(&mut self, fingerprint: &DeviceFingerprint) -> bool {
        match self.devices.get_mut(fingerprint) {
            Some(record) => {
                record.revoked = true;
                true
            }
            None => false,
        }
    }

    pub fn contains(&self, fingerprint: &DeviceFingerprint) -> bool {
        self.devices.contains_key(fingerprint)
    }
}
