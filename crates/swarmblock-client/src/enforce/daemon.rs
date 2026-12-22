//! Start of the privileged enforcer process.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Mutex;

use super::config::{BackendKind, EnforcerConfig};
use super::protect::{derive, ProtectSources};
use super::{CoreHandler, EnforcerCore, Now};
use crate::enforcer::{Backend, IpsetBackend, NftBackend, UfwBackend};
use crate::error::{ClientError, Result};
use crate::ipc::Server;
use swarmblock_core::fsutil::ensure_private_dir;

/// Name of the state file in the enforcer's state directory.
pub const STATE_FILE: &str = "blocklist-state";

/// Bit of `CAP_NET_ADMIN` in `CapEff`.
pub const CAP_NET_ADMIN_BIT: u32 = 12;

/// Capabilities read from `/proc/self/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Privileges {
    /// Effektive UID.
    pub euid: u32,
    /// Effektive Capabilities.
    pub cap_eff: u64,
}

impl Privileges {
    /// Parses `/proc/self/status`.
    #[must_use]
    pub fn parse(status: &str) -> Option<Self> {
        let mut euid = None;
        let mut cap = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                euid = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
            } else if let Some(rest) = line.strip_prefix("CapEff:") {
                cap = u64::from_str_radix(rest.trim(), 16).ok();
            }
        }
        Some(Self {
            euid: euid?,
            cap_eff: cap?,
        })
    }

    /// Whether `CAP_NET_ADMIN` is effective.
    #[must_use]
    pub fn has_net_admin(&self) -> bool {
        self.cap_eff & (1 << CAP_NET_ADMIN_BIT) != 0
    }

    /// Requires `CAP_NET_ADMIN`; warns when run as root.
    pub fn require_net_admin(&self) -> Result<()> {
        if !self.has_net_admin() {
            return Err(ClientError::Privilege(
                "the enforcer needs CAP_NET_ADMIN (run as a dedicated user with \
                 AmbientCapabilities=CAP_NET_ADMIN, see packaging/systemd/swarmblock-enforcer.service)"
                    .into(),
            ));
        }
        if self.euid == 0 {
            tracing::warn!(
                "the enforcer runs as root; prefer a dedicated user with only CAP_NET_ADMIN"
            );
        }
        Ok(())
    }

    /// Reads the capabilities of the running process.
    pub fn current() -> Result<Self> {
        let text = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| ClientError::Privilege(format!("cannot read /proc/self/status: {e}")))?;
        Self::parse(&text)
            .ok_or_else(|| ClientError::Privilege("cannot parse /proc/self/status".into()))
    }
}

fn build_backend(cfg: &EnforcerConfig) -> Backend {
    match cfg.backend {
        BackendKind::Nftables => Backend::Nft(NftBackend::new(cfg.binaries.nft.clone())),
        BackendKind::Iptables => Backend::Ipset(IpsetBackend::new(
            u32::try_from(cfg.limits.max_set_entries).unwrap_or(u32::MAX),
            cfg.binaries.clone(),
        )),
        BackendKind::Ufw => {
            tracing::warn!("the ufw backend is experimental (no TTL, no Docker forward path)");
            Backend::Ufw(UfwBackend::new(cfg.binaries.ufw.clone()))
        }
    }
}

/// Starts the enforcer and runs until SIGINT/SIGTERM.
pub async fn run(config_path: &Path) -> Result<()> {
    let cfg = EnforcerConfig::load(config_path)?;
    Privileges::current()?.require_net_admin()?;
    let key = cfg.load_master_key()?;
    let core_cfg = cfg.core_config()?;
    let sources = ProtectSources::system(cfg.master_ips()?);

    let server = Server::bind(cfg.server_config())?;
    let mut core = EnforcerCore::new(build_backend(&cfg), core_cfg, key);
    ensure_private_dir(&cfg.state_dir)?;
    core.set_state_file(cfg.state_dir.join(STATE_FILE))?;
    core.set_peer_counter(server.rejected_peers());
    core.set_derived_protected(derive(&sources), Now::current())
        .await;
    tracing::info!(
        "enforcer started (backend {}, socket {})",
        core.backend().name_for_log(),
        cfg.ipc.socket_path.display()
    );
    let handler = Arc::new(CoreHandler {
        core: Mutex::new(core),
    });

    let ticker = {
        let h = handler.clone();
        let tick = Duration::from_secs(cfg.tick_secs);
        let refresh = Duration::from_secs(cfg.protect_refresh_secs);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(tick);
            let mut last_refresh = Instant::now();
            loop {
                iv.tick().await;
                let now = Now::current();
                let mut core = h.core.lock().await;
                if last_refresh.elapsed() >= refresh {
                    last_refresh = Instant::now();
                    core.set_derived_protected(derive(&sources), now).await;
                }
                core.tick(now).await;
            }
        })
    };

    let mut term = signal(SignalKind::terminate())
        .map_err(|e| ClientError::Ipc(format!("cannot install SIGTERM handler: {e}")))?;
    let result = tokio::select! {
        r = server.run(handler) => r,
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    ticker.abort();
    let _ = std::fs::remove_file(&cfg.ipc.socket_path);
    tracing::info!("enforcer stopped (existing blocks stay until their TTL expires)");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tx\nUid:\t999\t998\t999\t998\nCapEff:\t0000000000001000\n";

    #[test]
    fn parses_privileges() {
        let p = Privileges::parse(STATUS).unwrap();
        assert_eq!(p.euid, 998);
        assert!(p.has_net_admin());
        assert!(p.require_net_admin().is_ok());
    }

    #[test]
    fn missing_capability_is_a_clear_error() {
        let p = Privileges::parse("Uid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\n").unwrap();
        assert!(!p.has_net_admin());
        let e = p.require_net_admin().unwrap_err().to_string();
        assert!(e.contains("CAP_NET_ADMIN"), "{e}");
        assert!(Privileges::parse("garbage").is_none());
    }
}
