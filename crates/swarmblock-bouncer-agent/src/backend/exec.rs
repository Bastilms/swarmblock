//! Aufruf externer Programme ohne Shell mit fester Argumentliste.

use std::io;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::BackendError;

/// Fester `PATH` für aufgerufene Programme (die Umgebung wird sonst geleert).
#[cfg(unix)]
pub const SAFE_PATH: &str = "/sbin:/usr/sbin:/bin:/usr/bin";
/// Fester `PATH` für aufgerufene Programme (die Umgebung wird sonst geleert).
#[cfg(windows)]
pub const SAFE_PATH: &str = r"C:\Windows\System32";

/// Setzt eine bereinigte Umgebung: nur `PATH` (fest) und `LC_ALL=C`; unter
/// Windows zusätzlich `SystemRoot`/`windir`, ohne die PowerShell nicht startet.
pub fn sanitize_env(cmd: &mut Command) -> &mut Command {
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C");
    #[cfg(windows)]
    {
        cmd.env("SystemRoot", r"C:\Windows")
            .env("windir", r"C:\Windows");
    }
    cmd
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

/// Ausführung externer Programme (austauschbar für Tests).
#[async_trait]
pub trait Exec: Send + Sync + 'static {
    /// Startet `program` mit `args` (kein Shell-Aufruf), schreibt optional
    /// `stdin` und wartet auf das Ende.
    async fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> io::Result<ExecOutput>;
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
            timeout: Duration::from_secs(120),
        }
    }
}

#[async_trait]
impl Exec for SystemExec {
    async fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> io::Result<ExecOutput> {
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
    }
}

/// Kürzt Fehlerausgaben für Meldungen.
fn clip(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() > 400 {
        let mut c: String = t.chars().take(400).collect();
        c.push_str("...");
        c
    } else {
        t.to_owned()
    }
}

/// Führt aus, liefert den Output unabhängig vom Exit-Code.
pub(crate) async fn run(
    exec: &dyn Exec,
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<ExecOutput, BackendError> {
    let owned: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    exec.run(program, &owned, stdin)
        .await
        .map_err(|e| BackendError::Exec {
            program: program.to_owned(),
            detail: e.to_string(),
        })
}

/// Führt aus und verlangt Exit-Code 0.
pub(crate) async fn run_ok(
    exec: &dyn Exec,
    program: &str,
    action: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<ExecOutput, BackendError> {
    let out = run(exec, program, args, stdin).await?;
    if out.success() {
        Ok(out)
    } else {
        Err(failed(program, action, &out))
    }
}

pub(crate) fn failed(program: &str, action: &str, out: &ExecOutput) -> BackendError {
    BackendError::Failed {
        program: program.to_owned(),
        action: action.to_owned(),
        code: out.code,
        stderr: clip(&out.stderr),
    }
}

/// Aufgezeichneter Aufruf (Tests).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

/// Exec-Attrappe: zeichnet Aufrufe auf und antwortet über eine Funktion.
#[cfg(test)]
pub struct FakeExec {
    pub calls: std::sync::Mutex<Vec<Call>>,
    #[allow(clippy::type_complexity)]
    pub respond: Box<dyn Fn(&Call) -> ExecOutput + Send + Sync>,
}

#[cfg(test)]
impl FakeExec {
    pub fn new(respond: impl Fn(&Call) -> ExecOutput + Send + Sync + 'static) -> Self {
        Self {
            calls: std::sync::Mutex::default(),
            respond: Box::new(respond),
        }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

#[cfg(test)]
pub fn ok(stdout: &str) -> ExecOutput {
    ExecOutput {
        code: Some(0),
        stdout: stdout.to_owned(),
        stderr: String::new(),
    }
}

#[cfg(test)]
pub fn fail(stderr: &str) -> ExecOutput {
    ExecOutput {
        code: Some(1),
        stdout: String::new(),
        stderr: stderr.to_owned(),
    }
}

#[cfg(test)]
#[async_trait]
impl Exec for FakeExec {
    async fn run(
        &self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> io::Result<ExecOutput> {
        let call = Call {
            program: program.to_owned(),
            args: args.to_vec(),
            stdin: stdin.map(str::to_owned),
        };
        let out = (self.respond)(&call);
        self.calls.lock().unwrap().push(call);
        Ok(out)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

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

    #[tokio::test]
    async fn stdin_is_passed_through() {
        let out = SystemExec::default()
            .run("/bin/cat", &[], Some("a\nb\n"))
            .await
            .unwrap();
        assert_eq!(out.stdout, "a\nb\n");
    }
}
