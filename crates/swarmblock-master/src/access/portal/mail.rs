//! E-mail dispatch of the portal (TECH_STACK 2.12): abstraction ([`Mailer`]), SMTP relay
//! via `lettre` (rustls + aws-lc-rs), in-memory mailbox for tests and the bounded
//! queue with its own sending task.
//!
//! Contents (addresses, subject, text, links, tokens) never get into logs or metrics;
//! on errors only the kind of error is recorded.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use governor::Quota;
use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use super::{raise_alarm, AlarmThrottle};
use crate::config::{SmtpConfig, SmtpTls};
use crate::error::MasterError;
use crate::util::read_secret_file;

/// Longest password of the SMTP sign-in.
const MAX_SECRET_LEN: u64 = 1024;

/// An email to send (plain text).
#[derive(Clone, PartialEq, Eq)]
pub struct Mail {
    /// Delivery address (already checked canonically).
    pub to: String,
    /// Betreff.
    pub subject: String,
    /// Text.
    pub body: String,
}

impl std::fmt::Debug for Mail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mail(..)")
    }
}

/// Sending error; carries only the kind, never contents or server responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("mail delivery failed ({0})")]
pub struct MailError(pub &'static str);

/// Delivery path for emails.
#[async_trait]
pub trait Mailer: Send + Sync {
    /// Sends the mail; `Err` only with a kind of error.
    async fn send(&self, mail: &Mail) -> Result<(), MailError>;
}

/// In-memory mailbox (tests): collects all mails; send errors can be switched on.
#[derive(Debug, Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<Mail>>,
    fail: std::sync::atomic::AtomicBool,
}

impl MemoryMailer {
    /// New, empty mailbox.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// All mails sent so far (oldest first).
    #[must_use]
    pub fn sent(&self) -> Vec<Mail> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Empties the mailbox.
    pub fn clear(&self) {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Lets further sendings fail (`true`) or succeed.
    pub fn set_failing(&self, failing: bool) {
        self.fail
            .store(failing, std::sync::atomic::Ordering::Relaxed);
    }
}

#[async_trait]
impl Mailer for MemoryMailer {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(MailError("test"));
        }
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mail.clone());
        Ok(())
    }
}

/// Reads the SMTP password (rights only for the owner, no symlink; see
/// [`read_secret_file`]).
fn read_secret(path: &Path, what: &str) -> Result<Zeroizing<String>, MasterError> {
    read_secret_file(path, MAX_SECRET_LEN)
        .map_err(|e| MasterError::Invalid(format!("{what} {}: {e}", path.display())))
}

/// SMTP relay of the operator (see [`SmtpConfig`]).
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl std::fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SmtpMailer(..)")
    }
}

impl SmtpMailer {
    /// Builds the delivery path from the configuration (reads password and CA file).
    pub fn new(cfg: &SmtpConfig) -> Result<Self, MasterError> {
        let from: Mailbox = cfg
            .from
            .parse()
            .map_err(|_| MasterError::Invalid("access.portal.smtp.from is not a mailbox".into()))?;
        let mut params = TlsParameters::builder(cfg.host.clone());
        if let Some(ca) = &cfg.ca_file {
            let pem = std::fs::read(ca).map_err(|e| {
                MasterError::Invalid(format!("access.portal.smtp.ca_file {}: {e}", ca.display()))
            })?;
            let cert = Certificate::from_pem(&pem).map_err(|_| {
                MasterError::Invalid("access.portal.smtp.ca_file is not a PEM certificate".into())
            })?;
            params = params.add_root_certificate(cert);
        }
        // Certificate check and hostname check remain on (default); never switchable off.
        let params = params
            .build_rustls()
            .map_err(|_| MasterError::Invalid("cannot build the SMTP TLS parameters".into()))?;
        let tls = match cfg.tls {
            SmtpTls::Starttls => Tls::Required(params),
            SmtpTls::Implicit => Tls::Wrapper(params),
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(cfg.host.clone())
            .port(cfg.port)
            .tls(tls)
            .timeout(Some(cfg.timeout));
        if let (Some(user), Some(file)) = (&cfg.username, &cfg.password_file) {
            let secret = read_secret(file, "access.portal.smtp.password_file")?;
            builder = builder
                .credentials(Credentials::new(user.clone(), secret.to_string()))
                .authentication(vec![Mechanism::Plain, Mechanism::Login]);
        }
        Ok(Self {
            transport: builder.build(),
            from,
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        let to: Mailbox = mail.to.parse().map_err(|_| MailError("address"))?;
        let msg = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject.clone())
            .header(ContentType::TEXT_PLAIN)
            .body(mail.body.clone())
            .map_err(|_| MailError("message"))?;
        self.transport.send(msg).await.map(|_| ()).map_err(|e| {
            MailError(if e.is_tls() {
                "tls"
            } else if e.is_timeout() {
                "timeout"
            } else if e.is_permanent() {
                "permanent"
            } else if e.is_transient() {
                "transient"
            } else {
                "transport"
            })
        })
    }
}

/// Share of the sign-in emails for addresses without an account in the hourly limit: half, so that
/// existing accounts always keep at least the other half.
const NEW_REGISTRATION_SHARE_DIVISOR: u32 = 2;

/// Kind of a sign-in email for the hourly limit: `New` for an identity without an active
/// account (registration, also blocked), `Known` for one with an active account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInKind {
    /// Address without an active account.
    New,
    /// Address with an active account.
    Known,
}

/// State of the queue: notifications (priority) and sign-in links separately,
/// together at most `capacity`.
struct QueueState {
    priority: VecDeque<Mail>,
    links: VecDeque<Mail>,
    closed: bool,
}

struct Shared {
    state: Mutex<QueueState>,
    wake: Notify,
    capacity: usize,
    /// Hourly limit of the sign-in emails in total (`None`: off).
    hourly: Option<DirectLimiter>,
    /// Part of the hourly limit for registrations ([`SignInKind::New`]; `None`: off).
    hourly_new: Option<DirectLimiter>,
    alarm: AlarmThrottle,
}

type DirectLimiter = governor::RateLimiter<
    governor::state::NotKeyed,
    governor::state::InMemoryState,
    governor::clock::DefaultClock,
>;

/// Closes the queue when the last clone drops (ends the sending task).
struct CloseGuard(Arc<Shared>);

impl Drop for CloseGuard {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.0.wake.notify_one();
    }
}

/// Bounded queue of outgoing mails with its own sending task. Cheap to clone;
/// the task ends when all clones are dropped and the queue is empty.
///
/// * Sign-in links ([`Self::enqueue`]) are subject to the global hourly limit `per_hour`
///   and give way when the queue is full.
/// * Notifications ([`Self::enqueue_priority`]) are sent first and are never affected by the
///   hourly limit (they arise only from actions of signed-in owners or
///   admins, who are themselves limited), and when the queue is full displace the
///   oldest waiting sign-in link.
///
/// Every discard is counted (metric) and triggers a throttled alarm.
#[derive(Clone)]
pub struct MailQueue {
    shared: Arc<Shared>,
    _guard: Arc<CloseGuard>,
}

impl std::fmt::Debug for MailQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailQueue(..)")
    }
}

impl MailQueue {
    /// Starts the sending task (Tokio runtime needed) with room for `capacity` mails and
    /// hoechstens `per_hour` Anmelde-Mails je Stunde (`0` = unbegrenzt).
    #[must_use]
    pub fn spawn(mailer: Arc<dyn Mailer>, capacity: usize, per_hour: u32) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState {
                priority: VecDeque::new(),
                links: VecDeque::new(),
                closed: false,
            }),
            wake: Notify::new(),
            capacity: capacity.max(1),
            hourly: NonZeroU32::new(per_hour)
                .map(|n| governor::RateLimiter::direct(Quota::per_hour(n))),
            hourly_new: NonZeroU32::new(per_hour).map(|n| {
                let share = NonZeroU32::new(n.get() / NEW_REGISTRATION_SHARE_DIVISOR)
                    .unwrap_or(NonZeroU32::MIN);
                governor::RateLimiter::direct(Quota::per_hour(share))
            }),
            alarm: AlarmThrottle::new(60_000),
        });
        let worker = shared.clone();
        tokio::spawn(async move {
            loop {
                let next = {
                    let mut st = worker.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let m = st.priority.pop_front().or_else(|| st.links.pop_front());
                    if m.is_none() && st.closed {
                        return;
                    }
                    m
                };
                let Some(mail) = next else {
                    worker.wake.notified().await;
                    continue;
                };
                match mailer.send(&mail).await {
                    Ok(()) => crate::metrics::portal_mail("sent"),
                    Err(e) => {
                        crate::metrics::portal_mail("failed");
                        tracing::warn!(kind = e.0, "portal: mail delivery failed");
                    }
                }
            }
        });
        Self {
            _guard: Arc::new(CloseGuard(shared.clone())),
            shared,
        }
    }

    fn dropped(&self, result: &'static str, kind: &'static str, what: &'static str) {
        crate::metrics::portal_mail(result);
        raise_alarm(&self.shared.alarm, kind, what);
    }

    /// Queues a sign-in link; `false` if an hourly limit is reached or the
    /// queue is full (the mail is dropped). A [`SignInKind::New`] mail must
    /// in addition to the total limit pass the share for registrations.
    pub fn enqueue(&self, mail: Mail, kind: SignInKind) -> bool {
        if kind == SignInKind::New {
            if let Some(l) = &self.shared.hourly_new {
                if l.check().is_err() {
                    self.dropped(
                        "limited_new",
                        "mail_new_limited",
                        "the hourly share of sign-in mails for new registrations is reached; mail dropped",
                    );
                    return false;
                }
            }
        }
        if let Some(l) = &self.shared.hourly {
            if l.check().is_err() {
                self.dropped(
                    "limited",
                    "mail_limited",
                    "the hourly limit of outgoing sign-in mails is reached; mail dropped",
                );
                return false;
            }
        }
        let mut st = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if st.closed || st.priority.len() + st.links.len() >= self.shared.capacity {
            drop(st);
            self.dropped(
                "dropped",
                "mail_queue_full",
                "the mail queue is full; a sign-in mail was dropped",
            );
            return false;
        }
        st.links.push_back(mail);
        drop(st);
        self.shared.wake.notify_one();
        true
    }

    /// Queues a notification with priority; if the queue is full, the
    /// oldest waiting sign-in link gives way. `false` only if it consists exclusively of
    /// notifications and is full.
    pub fn enqueue_priority(&self, mail: Mail) -> bool {
        let mut st = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if st.closed {
            return false;
        }
        let mut evicted = false;
        if st.priority.len() + st.links.len() >= self.shared.capacity {
            if st.links.pop_front().is_some() {
                evicted = true;
            } else {
                drop(st);
                self.dropped(
                    "dropped",
                    "mail_queue_full",
                    "the mail queue is full of notifications; a notification was dropped",
                );
                return false;
            }
        }
        st.priority.push_back(mail);
        drop(st);
        if evicted {
            self.dropped(
                "evicted",
                "mail_evicted",
                "the mail queue is full; a waiting sign-in mail made room for a notification",
            );
        }
        self.shared.wake.notify_one();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mailer that sends only after release (keeps the queue filled).
    struct Gated {
        sent: Mutex<Vec<String>>,
        gate: tokio::sync::Semaphore,
    }

    #[async_trait]
    impl Mailer for Gated {
        async fn send(&self, mail: &Mail) -> Result<(), MailError> {
            self.gate.acquire().await.unwrap().forget();
            self.sent.lock().unwrap().push(mail.subject.clone());
            Ok(())
        }
    }

    fn mail(subject: &str) -> Mail {
        Mail {
            to: "a@example.org".into(),
            subject: subject.into(),
            body: String::new(),
        }
    }

    #[tokio::test]
    async fn notifications_have_priority_and_displace_waiting_sign_in_mails() {
        let m = Arc::new(Gated {
            sent: Mutex::new(Vec::new()),
            gate: tokio::sync::Semaphore::new(0),
        });
        let q = MailQueue::spawn(m.clone(), 3, 0);
        assert!(q.enqueue(mail("A"), SignInKind::Known));
        // A is being sent (hangs in the mailer); B, C, D fill the queue.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        for s in ["B", "C", "D"] {
            assert!(q.enqueue(mail(s), SignInKind::Known));
        }
        assert!(
            !q.enqueue(mail("E"), SignInKind::Known),
            "full: the sign-in mail is dropped"
        );
        assert!(q.enqueue_priority(mail("N1")), "the notification gets in");
        assert!(q.enqueue_priority(mail("N2")));
        m.gate.add_permits(100);
        for _ in 0..100 {
            if m.sent.lock().unwrap().len() >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // B and C gave way; notifications before the rest.
        assert_eq!(*m.sent.lock().unwrap(), ["A", "N1", "N2", "D"]);
    }

    #[tokio::test]
    async fn the_hourly_limit_applies_to_sign_in_mails_only() {
        let m = MemoryMailer::new();
        let q = MailQueue::spawn(m.clone(), 100, 2);
        assert!(q.enqueue(mail("1"), SignInKind::Known));
        assert!(q.enqueue(mail("2"), SignInKind::Known));
        assert!(
            !q.enqueue(mail("3"), SignInKind::Known),
            "hourly limit reached"
        );
        assert!(
            q.enqueue_priority(mail("N")),
            "notifications are never limited"
        );
        for _ in 0..100 {
            if m.sent().len() >= 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let subjects: Vec<_> = m.sent().into_iter().map(|x| x.subject).collect();
        assert_eq!(subjects.len(), 3);
        assert!(subjects.contains(&"N".to_owned()));
        assert!(!subjects.contains(&"3".to_owned()));
    }

    #[tokio::test]
    async fn new_registrations_get_half_of_the_hourly_limit_and_known_accounts_the_rest() {
        let m = MemoryMailer::new();
        let q = MailQueue::spawn(m.clone(), 100, 4);
        assert!(q.enqueue(mail("N1"), SignInKind::New));
        assert!(q.enqueue(mail("N2"), SignInKind::New));
        assert!(
            !q.enqueue(mail("N3"), SignInKind::New),
            "new registrations are capped at half of the hourly limit"
        );
        assert!(
            q.enqueue(mail("K1"), SignInKind::Known),
            "known accounts keep their share"
        );
        assert!(q.enqueue(mail("K2"), SignInKind::Known));
        assert!(
            !q.enqueue(mail("K3"), SignInKind::Known),
            "the global limit still caps the total"
        );
        assert!(
            !q.enqueue(mail("N4"), SignInKind::New),
            "the global limit caps new registrations too"
        );
        for _ in 0..100 {
            if m.sent().len() >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let subjects: Vec<_> = m.sent().into_iter().map(|x| x.subject).collect();
        assert_eq!(subjects, ["N1", "N2", "K1", "K2"]);
    }

    #[test]
    fn the_smtp_client_prefers_the_pq_hybrid_with_classical_fallback() {
        // lettre uses rustls's default provider (aws-lc-rs): `prefer-post-quantum`
        // places X25519MLKEM768 first, the classic groups remain as
        // fallback (TECH_STACK 5.11, best effort).
        let groups: Vec<_> = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups[0], rustls::NamedGroup::X25519MLKEM768, "{groups:?}");
        assert!(groups.contains(&rustls::NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn secret_files_need_strict_permissions_and_no_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("swb-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pw");
        std::fs::write(&file, "secret\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret(&file, "t").unwrap().as_str(), "secret");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_secret(&file, "t").is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_secret(&link, "t").is_err());
        std::fs::write(&file, "\n").unwrap();
        assert!(read_secret(&file, "t").is_err(), "empty secret");
        assert!(read_secret(&dir.join("missing"), "t").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
