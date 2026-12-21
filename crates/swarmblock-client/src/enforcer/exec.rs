//! Aufruf externer Binaries ohne Shell mit fester Argumentliste.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::{ClientError, Result};

/// Fester `PATH` für aufgerufene Programme (die Umgebung wird sonst geleert).
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Setzt eine bereinigte Umgebung: nur `PATH` (fest) und `LC_ALL=C`.
pub fn sanitize_env(cmd: &mut Command) -> &mut Command {
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C")
}

/// Absolute Pfade der aufgerufenen Programme (kein `PATH`-Lookup).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct BinPaths {
    /// `nft`.
    pub nft: String,
    /// `ipset`.
    pub ipset: String,
    /// `iptables`.
    pub iptables: String,
    /// `ip6tables`.
    pub ip6tables: String,
    /// `ufw`.
    pub ufw: String,
}

impl Default for BinPaths {
    fn default() -> Self {
        Self {
            nft: "/usr/sbin/nft".into(),
            ipset: "/usr/sbin/ipset".into(),
            iptables: "/usr/sbin/iptables".into(),
            ip6tables: "/usr/sbin/ip6tables".into(),
            ufw: "/usr/sbin/ufw".into(),
        }
    }
}

impl BinPaths {
    /// Alle Pfade müssen absolut sein.
    pub fn validate(&self) -> Result<()> {
        for (name, p) in [
            ("nft", &self.nft),
            ("ipset", &self.ipset),
            ("iptables", &self.iptables),
            ("ip6tables", &self.ip6tables),
            ("ufw", &self.ufw),
        ] {
            if !std::path::Path::new(p).is_absolute() {
                return Err(ClientError::Config(format!(
                    "binaries.{name} must be an absolute path (got {p:?}); no PATH lookup is done"
                )));
            }
        }
        Ok(())
    }
}

/// Ergebnis eines Programmaufrufs.
#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    /// Exit-Code (`None`, wenn durch Signal beendet).
    pub code: Option<i32>,
    /// Standardausgabe.
    pub stdout: String,
    /// Fehlerausgabe.
    pub stderr: String,
}

impl ExecOutput {
    /// Erfolg (Exit-Code 0).
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Boxed Future eines Aufrufs.
pub type ExecFuture<'a> = Pin<Box<dyn Future<Output = io::Result<ExecOutput>> + Send + 'a>>;

/// Ausführung externer Programme (austauschbar für Tests).
pub trait Exec: Send + Sync + 'static {
    /// Startet `program` mit `args` (kein Shell-Aufruf), schreibt optional
    /// `stdin` und wartet auf das Ende.
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<&'a str>,
    ) -> ExecFuture<'a>;
}

/// Echte Ausführung über `tokio::process`.
#[derive(Debug, Clone, Copy)]
pub struct SystemExec {
    /// Zeitlimit je Aufruf.
    pub timeout: Duration,
}

impl Default for SystemExec {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
        }
    }
}

impl Exec for SystemExec {
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<&'a str>,
    ) -> ExecFuture<'a> {
        Box::pin(async move {
            let mut cmd = Command::new(program);
            sanitize_env(&mut cmd)
                .args(args)
                .stdin(if stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn()?;
            if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
                pipe.write_all(data.as_bytes()).await?;
                pipe.shutdown().await?;
            }
            let out = tokio::time::timeout(self.timeout, child.wait_with_output())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "command timed out"))??;
            Ok(ExecOutput {
                code: out.status.code(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            })
        })
    }
}

/// Führt aus und verlangt Exit-Code 0.
pub(crate) async fn run_ok(
    exec: &dyn Exec,
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<ExecOutput> {
    let out = run(exec, program, args, stdin).await?;
    if out.success() {
        Ok(out)
    } else {
        Err(ClientError::Backend(format!(
            "{program} {} failed (code {:?}): {}",
            args.first().copied().unwrap_or(""),
            out.code,
            out.stderr.trim()
        )))
    }
}

/// Führt aus, liefert den Output unabhängig vom Exit-Code.
pub(crate) async fn run(
    exec: &dyn Exec,
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<ExecOutput> {
    let owned: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    exec.run(program, &owned, stdin)
        .await
        .map_err(|e| ClientError::Backend(format!("cannot run {program}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_paths_must_be_absolute() {
        assert!(BinPaths::default().validate().is_ok());
        let b = BinPaths {
            nft: "nft".into(),
            ..BinPaths::default()
        };
        assert!(b.validate().is_err());
    }

    #[tokio::test]
    async fn child_gets_a_cleared_environment() {
        std::env::set_var("SWARMBLOCK_TEST_LEAK", "1");
        let out = SystemExec::default()
            .run("/usr/bin/env", &[], None)
            .await
            .unwrap();
        assert!(out.success());
        assert!(!out.stdout.contains("SWARMBLOCK_TEST_LEAK"));
        assert!(out.stdout.contains(&format!("PATH={SAFE_PATH}")));
        assert!(out.stdout.contains("LC_ALL=C"));
    }
}
