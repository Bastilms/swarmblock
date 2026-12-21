//! Invoking external binaries without a shell and with a fixed argument list.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::{ClientError, Result};

/// Fixed `PATH` for invoked programs (otherwise the environment is cleared).
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Sets a cleaned environment: only `PATH` (fixed) and `LC_ALL=C`.
pub fn sanitize_env(cmd: &mut Command) -> &mut Command {
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C")
}

/// Absolute paths of the invoked programs (no `PATH` lookup).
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
    /// All paths must be absolute.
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

/// Result of a program invocation.
#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    /// Exit code (`None` if terminated by a signal).
    pub code: Option<i32>,
    /// Standardausgabe.
    pub stdout: String,
    /// Fehlerausgabe.
    pub stderr: String,
}

impl ExecOutput {
    /// Success (exit code 0).
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Boxed future of an invocation.
pub type ExecFuture<'a> = Pin<Box<dyn Future<Output = io::Result<ExecOutput>> + Send + 'a>>;

/// Execution of external programs (replaceable for tests).
pub trait Exec: Send + Sync + 'static {
    /// Starts `program` with `args` (no shell invocation), optionally writes
    /// `stdin` and waits for completion.
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<&'a str>,
    ) -> ExecFuture<'a>;
}

/// Real execution via `tokio::process`.
#[derive(Debug, Clone, Copy)]
pub struct SystemExec {
    /// Timeout per invocation.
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

/// Runs and requires exit code 0.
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

/// Runs and returns the output regardless of the exit code.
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
