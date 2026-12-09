//! Linux TUN adapter for Nexus packet I/O.
//!
//! This crate owns the OS TUN device and enforces the Nexus IPv4 MTU and
//! validation rules at the device boundary. It deliberately does not configure
//! forwarding, NAT, firewall rules, DNS, or a QUIC connection.

use std::{fmt, net::Ipv4Addr};

use nexus_packet::{PacketEngine, ValidatedIpv4Packet};

pub const DEFAULT_INTERFACE_NAME: &str = "nexus0";
pub const DEFAULT_GATEWAY_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
pub const DEFAULT_PEER_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
pub const DEFAULT_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
pub const DEFAULT_MTU: usize = 1_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub mtu: usize,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_INTERFACE_NAME.to_owned(),
            address: DEFAULT_GATEWAY_ADDRESS,
            netmask: DEFAULT_NETMASK,
            mtu: DEFAULT_MTU,
        }
    }
}

impl TunConfig {
    pub fn validate(&self) -> Result<(), TunError> {
        if self.name.is_empty() || self.name.len() >= 16 || self.name.contains('/') {
            return Err(TunError::InvalidInterfaceName);
        }
        PacketEngine::new(self.mtu).map_err(TunError::Packet)?;
        let mask = u32::from(self.netmask);
        let inverted = !mask;
        if self.netmask.is_unspecified()
            || self.netmask.is_multicast()
            || (inverted & inverted.wrapping_add(1)) != 0
        {
            return Err(TunError::InvalidNetmask);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum TunError {
    InvalidInterfaceName,
    InvalidNetmask,
    Packet(nexus_packet::PacketError),
    RejectedPacket {
        error: nexus_packet::PacketError,
        length: usize,
        first_byte: Option<u8>,
    },
    Io(std::io::Error),
    UnsupportedPlatform,
}

impl fmt::Display for TunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInterfaceName => write!(f, "invalid TUN interface name"),
            Self::InvalidNetmask => write!(f, "invalid TUN IPv4 netmask"),
            Self::Packet(error) => write!(f, "packet validation failed: {error}"),
            Self::RejectedPacket {
                error,
                length,
                first_byte,
            } => match first_byte {
                Some(byte) => write!(
                    f,
                    "TUN packet rejected: {error}; length={length}; first_byte=0x{byte:02x}; IP_version={}",
                    byte >> 4
                ),
                None => write!(
                    f,
                    "TUN packet rejected: {error}; length={length}; empty packet"
                ),
            },
            Self::Io(error) => write!(f, "TUN I/O error: {error}"),
            Self::UnsupportedPlatform => {
                write!(f, "Nexus TUN adapter currently supports Linux only")
            }
        }
    }
}

impl std::error::Error for TunError {}

impl From<std::io::Error> for TunError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use tun::{AsyncDevice, Configuration};

    pub struct TunDevice {
        device: AsyncDevice,
        engine: PacketEngine,
    }

    impl TunDevice {
        pub fn create(config: &TunConfig) -> Result<Self, TunError> {
            config.validate()?;
            let mut native = Configuration::default();
            let address = config.address.octets();
            let netmask = config.netmask.octets();
            native
                .tun_name(&config.name)
                .address((address[0], address[1], address[2], address[3]))
                .netmask((netmask[0], netmask[1], netmask[2], netmask[3]))
                .mtu(config.mtu as u16)
                .up();
            native.platform_config(|platform| {
                platform.ensure_root_privileges(true);
            });
            let device = tun::create_as_async(&native)
                .map_err(|error| TunError::Io(std::io::Error::other(error.to_string())))?;
            Ok(Self {
                device,
                engine: PacketEngine::new(config.mtu).map_err(TunError::Packet)?,
            })
        }

        /// Read one complete IPv4 datagram from the kernel TUN interface.
        pub async fn recv_packet(&self) -> Result<ValidatedIpv4Packet, TunError> {
            let mut buffer = vec![0u8; self.engine.mtu()];
            let length = self
                .device
                .recv(&mut buffer)
                .await
                .map_err(|error| TunError::Io(std::io::Error::other(error.to_string())))?;
            buffer.truncate(length);
            self.engine
                .validate_ipv4(&buffer)
                .map_err(|error| TunError::RejectedPacket {
                    error,
                    length,
                    first_byte: buffer.first().copied(),
                })
        }

        /// Inject one validated IPv4 datagram into the kernel network stack.
        pub async fn send_packet(&self, packet: &[u8]) -> Result<(), TunError> {
            self.engine
                .validate_ipv4(packet)
                .map_err(TunError::Packet)?;
            let written = self
                .device
                .send(packet)
                .await
                .map_err(|error| TunError::Io(std::io::Error::other(error.to_string())))?;
            if written != packet.len() {
                return Err(TunError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    format!("short TUN packet write: {written}/{} bytes", packet.len()),
                )));
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use platform::TunDevice;

#[cfg(not(target_os = "linux"))]
pub struct TunDevice;

#[cfg(not(target_os = "linux"))]
impl TunDevice {
    pub fn create(_config: &TunConfig) -> Result<Self, TunError> {
        Err(TunError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        TunConfig::default().validate().expect("default TUN config");
    }

    #[test]
    fn rejects_invalid_interface_name() {
        let mut config = TunConfig::default();
        config.name = "this-interface-name-is-too-long".to_owned();
        assert!(matches!(
            config.validate(),
            Err(TunError::InvalidInterfaceName)
        ));
    }

    #[test]
    fn rejects_mtu_outside_ipv4_range() {
        let mut config = TunConfig::default();
        config.mtu = 500;
        assert!(matches!(config.validate(), Err(TunError::Packet(_))));
    }
}
