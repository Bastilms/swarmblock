//! Serverseitig gerendertes HTML des Portals: schlicht, ohne JavaScript und ohne externe
//! Ressourcen (nur das eigene Stylesheet). JEDE dynamische Ausgabe laeuft durch [`esc`].
//! Sprache: Deutsch.

use std::fmt::Write as _;

use super::service::AccountView;
use crate::store::{AccessStatus, Millis};
use crate::util::hex;

/// Content-Security-Policy aller Portal-Seiten: nichts ausser dem eigenen Stylesheet,
/// Formulare nur an die eigene Herkunft, keine Einbettung.
pub const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; \
frame-ancestors 'none'; base-uri 'none'";

/// Stylesheet des Portals (`/portal.css`).
pub const CSS: &str = "\
body{font-family:system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#1b1b1b;background:#fafafa}\
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}\
form{margin:.5rem 0}label{display:block;margin:.5rem 0 .2rem}\
input[type=email],input[type=text]{width:100%;max-width:26rem;padding:.4rem;font-size:1rem}\
button{padding:.45rem .9rem;font-size:1rem;cursor:pointer}\
button.danger{background:#a40000;color:#fff;border:1px solid #700000}\
.notice{border-left:.3rem solid #1b5eb0;background:#eaf1fb;padding:.6rem .8rem;margin:1rem 0}\
.error{border-left-color:#a40000;background:#fbeaea}\
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.3rem .5rem;border-bottom:1px solid #ddd}\
code,pre{font-family:ui-monospace,monospace;word-break:break-all;white-space:pre-wrap}\
pre{background:#f0f0f0;padding:.6rem}\
nav form{display:inline}small{color:#555}";

/// Maskiert Text fuer HTML (Text und Attributwerte in doppelten Anfuehrungszeichen).
#[must_use]
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Art eines Hinweises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Information.
    Info,
    /// Fehler.
    Error,
}

fn notice(tone: Tone, text: &str) -> String {
    let class = if tone == Tone::Error {
        "notice error"
    } else {
        "notice"
    };
    format!("<p class=\"{class}\" role=\"status\">{}</p>", esc(text))
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"de\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\">\
         <title>{} – swarmblock</title><link rel=\"stylesheet\" href=\"/portal.css\">\
         </head><body><main>{body}</main></body></html>\n",
        esc(title)
    )
}

fn csrf_field(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(csrf)
    )
}

fn format_time(ms: Millis) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Zivildatum aus Tagen seit 1970 (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3_600,
        rem % 3_600 / 60
    )
}

/// Startseite: Registrierung und Anmeldung in einem Formular.
#[must_use]
pub fn index(note: Option<(Tone, &str)>, email_value: &str, providers: &[&str]) -> String {
    let n = note.map(|(t, m)| notice(t, m)).unwrap_or_default();
    // Je konfiguriertem OIDC-Anbieter ein einfacher Link (ohne JavaScript); beschriftet mit dem
    // Namen des Anbieters.
    let oidc = if providers.is_empty() {
        String::new()
    } else {
        let links: String = providers
            .iter()
            .map(|p| format!("<p><a href=\"/oidc/{0}/start\">{0}</a></p>", esc(p)))
            .collect();
        format!("<h2>Mit Anbieter anmelden</h2>{links}")
    };
    page(
        "Anmelden",
        &format!(
            "<h1>swarmblock-Portal</h1>\
             <p>Hier legen Sie einen Account für Ihren kleinen Master an und stellen Enrollment-Tokens \
             aus. Geben Sie Ihre E-Mail-Adresse ein: Sie erhalten einen einmaligen Link, mit dem Sie \
             sich anmelden – ein neuer Account wird dabei automatisch angelegt.</p>{n}\
             <form method=\"post\" action=\"/login\">\
             <label for=\"email\">E-Mail-Adresse</label>\
             <input type=\"email\" id=\"email\" name=\"email\" value=\"{}\" maxlength=\"254\" \
             autocomplete=\"email\" required>\
             <p><button type=\"submit\">Link senden</button></p></form>\
             <p><small>Wegwerf-Adressen werden nicht akzeptiert.</small></p>{oidc}",
            esc(email_value)
        ),
    )
}

/// Neutrale Fehlerseite des OIDC-Logins (der Grund steht nur im Audit).
#[must_use]
pub fn oidc_failed() -> String {
    message(
        "Anmeldung nicht möglich",
        Tone::Error,
        "Die Anmeldung über den Anbieter ist fehlgeschlagen. Bitte versuchen Sie es erneut oder nutzen Sie den Anmelde-Link.",
        Some(("/", "Zur Startseite")),
    )
}

/// Neutrale Antwort auf die Link-Anfrage (gleich fuer neue, bekannte, gesperrte und
/// limitierte Adressen).
#[must_use]
pub fn link_requested(minutes: u64) -> String {
    page(
        "Link angefordert",
        &format!(
            "<h1>Prüfen Sie Ihr Postfach</h1>\
             <p class=\"notice\">Wenn die Adresse gültig ist, haben wir Ihnen einen Anmelde-Link \
             gesendet. Er ist {minutes} Minuten gültig und nur einmal verwendbar.</p>\
             <p><a href=\"/\">Zurück zur Startseite</a></p>"
        ),
    )
}

/// Bestaetigungsseite des Links: der Link selbst loest nichts aus, erst der Knopf (POST).
#[must_use]
pub fn confirm(token: &str) -> String {
    page(
        "Anmeldung bestätigen",
        &format!(
            "<h1>Anmeldung bestätigen</h1>\
             <p>Klicken Sie auf den Knopf, um sich anzumelden. Ist noch kein Account vorhanden, \
             wird er jetzt angelegt.</p>\
             <form method=\"post\" action=\"/confirm\">\
             <input type=\"hidden\" name=\"t\" value=\"{}\">\
             <p><button type=\"submit\">Jetzt anmelden</button></p></form>",
            esc(token)
        ),
    )
}

/// Ungueltiger, abgelaufener oder schon benutzter Link (auch bei gesperrter Identitaet).
#[must_use]
pub fn invalid_link() -> String {
    page(
        "Link ungültig",
        &format!(
            "<h1>Link ungültig</h1>{}\
             <p><a href=\"/\">Neuen Link anfordern</a></p>",
            notice(
                Tone::Error,
                "Der Link ist ungültig, abgelaufen oder wurde bereits verwendet."
            )
        ),
    )
}

/// Allgemeine Meldungsseite.
#[must_use]
pub fn message(title: &str, tone: Tone, text: &str, back: Option<(&str, &str)>) -> String {
    let link = back
        .map(|(href, label)| format!("<p><a href=\"{}\">{}</a></p>", esc(href), esc(label)))
        .unwrap_or_default();
    page(
        title,
        &format!("<h1>{}</h1>{}{link}", esc(title), notice(tone, text)),
    )
}

fn event_text(kind: &str) -> &'static str {
    match kind {
        "registered" => "Account angelegt",
        "login" => "Anmeldung im Portal",
        "token_issued" => "Enrollment-Token ausgestellt",
        "tokens_invalidated" => "Offene Tokens ungültig gemacht",
        "token_redeemed" => "Enrollment-Token eingelöst",
        "key_registered" => "Master-Schlüssel registriert",
        "key_revoked" => "Master-Schlüssel widerrufen",
        _ => "Ereignis",
    }
}

fn actor_text(kind: &str) -> &'static str {
    match kind {
        "owner" => "Sie",
        "admin" => "Administrator",
        _ => "System",
    }
}

/// Konto-Seite des angemeldeten Inhabers.
#[must_use]
pub(crate) fn account(v: &AccountView, csrf: &str, note: Option<(Tone, &str)>) -> String {
    let mut b = String::new();
    b.push_str("<h1>Ihr Account</h1>");
    if let Some((t, m)) = note {
        b.push_str(&notice(t, m));
    }
    let a = &v.account;
    let _ = write!(
        b,
        "<p>Adresse: <code>{}</code><br>Account-ID: <code>{}</code><br>Status: <strong>{}</strong></p>",
        esc(a.identity_masked.as_deref().unwrap_or("–")),
        esc(&a.account_id),
        match a.status {
            AccessStatus::Active => "aktiv",
            AccessStatus::Suspended => "gesperrt",
            AccessStatus::Removed => "entfernt",
        }
    );
    if a.status == AccessStatus::Suspended {
        b.push_str(&notice(
            Tone::Error,
            "Ihr Account ist gesperrt. Es werden keine Tokens ausgestellt; wenden Sie sich an den Betreiber.",
        ));
    }
    let csrf_f = csrf_field(csrf);
    // Tokens
    b.push_str("<h2>Enrollment-Token</h2>");
    let _ = write!(
        b,
        "<p>Offene Tokens: <strong>{}</strong>. Mit einem Token tritt ein kleiner Master \
         bei: <code>swarmblockctl community join --token-file &lt;Datei&gt;</code>.</p>",
        v.open_tokens
    );
    if a.status == AccessStatus::Active {
        let _ = write!(
            b,
            "<form method=\"post\" action=\"/account/token\">{csrf_f}\
             <button type=\"submit\">Neues Token ausstellen</button></form>"
        );
    }
    let _ = write!(
        b,
        "<form method=\"post\" action=\"/account/tokens/invalidate\">{csrf_f}\
         <button type=\"submit\">Offene Tokens ungültig machen</button></form>"
    );
    // Schluessel
    b.push_str("<h2>Registrierte Schlüssel</h2>");
    if v.keys.is_empty() {
        b.push_str("<p>Noch kein Schlüssel registriert.</p>");
    } else {
        b.push_str(
            "<table><thead><tr><th>Fingerprint</th><th>Registriert</th><th>Karenz bis</th>\
             <th>Verbunden</th><th></th></tr></thead><tbody>",
        );
        for k in &v.keys {
            let id = hex(&k.key_id);
            let connected = v.connected.contains(&id);
            let action = if k.revoked_at.is_some() {
                "widerrufen".to_owned()
            } else {
                format!(
                    "<form method=\"post\" action=\"/account/keys/revoke\">{csrf_f}\
                     <input type=\"hidden\" name=\"key_id\" value=\"{}\">\
                     <button type=\"submit\">Widerrufen</button></form>",
                    esc(&id)
                )
            };
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{action}</td></tr>",
                esc(&id[..16]),
                esc(&format_time(k.registered_at)),
                esc(&format_time(k.grace_until)),
                if connected { "ja" } else { "nein" },
            );
        }
        b.push_str("</tbody></table>");
    }
    // Ereignisse
    b.push_str("<h2>Letzte Ereignisse</h2>");
    if v.events.is_empty() {
        b.push_str("<p>Keine Ereignisse.</p>");
    } else {
        b.push_str(
            "<table><thead><tr><th>Zeit</th><th>Ereignis</th><th>Durch</th></tr></thead><tbody>",
        );
        for e in &v.events {
            let _ = write!(
                b,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&format_time(e.at)),
                esc(event_text(&e.kind)),
                esc(actor_text(&e.actor_kind)),
            );
        }
        b.push_str("</tbody></table>");
    }
    let _ = write!(
        b,
        "<h2>Sitzung und Account</h2>\
         <nav><form method=\"post\" action=\"/logout\">{csrf_f}<button type=\"submit\">Abmelden</button></form> \
         <a href=\"/account/delete\">Account löschen …</a></nav>"
    );
    page("Account", &b)
}

/// Einmalige Anzeige des Tokens.
#[must_use]
pub fn token_issued(token: &str, expires_at: Millis) -> String {
    page(
        "Token ausgestellt",
        &format!(
            "<h1>Token ausgestellt</h1>{}\
             <p>Dieses Token wird nur jetzt angezeigt. Speichern Sie es in einer Datei (Rechte 0600) \
             und lösen Sie es auf Ihrem kleinen Master ein:</p><pre>{}</pre>\
             <p>Gültig bis {}. Es ist nur einmal verwendbar.</p>\
             <pre>swarmblockctl community join --token-file &lt;Datei&gt;</pre>\
             <p><a href=\"/account\">Zurück zum Account</a></p>",
            notice(Tone::Info, "Bewahren Sie das Token geheim auf."),
            esc(token),
            esc(&format_time(expires_at)),
        ),
    )
}

/// Bestaetigung der Selbstloeschung.
#[must_use]
pub fn delete_confirm(csrf: &str) -> String {
    page(
        "Account löschen",
        &format!(
            "<h1>Account löschen</h1>\
             <p>Dabei werden alle Ihre registrierten Schlüssel und Zertifikate gesperrt, offene \
             Tokens ungültig gemacht, Ihre Beiträge zurückgezogen und alle Daten zu Ihnen \
             gelöscht. Das ist endgültig. Sie können sich später erneut registrieren.</p>\
             <form method=\"post\" action=\"/account/delete\">{}\
             <p><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\"> \
             Ja, meinen Account endgültig löschen</label></p>\
             <p><button class=\"danger\" type=\"submit\">Account löschen</button></p></form>\
             <p><a href=\"/account\">Abbrechen</a></p>",
            csrf_field(csrf)
        ),
    )
}

/// Seite nach der Selbstloeschung.
#[must_use]
pub fn deleted() -> String {
    message(
        "Account gelöscht",
        Tone::Info,
        "Ihr Account und alle Daten dazu wurden gelöscht; Ihre Schlüssel sind gesperrt.",
        Some(("/", "Zur Startseite")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_dynamic_is_escaped() {
        assert_eq!(
            esc("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;"
        );
        let page = index(
            Some((Tone::Error, "a<b")),
            "\"><script>x</script>",
            &["x-1"],
        );
        assert!(!page.contains("<script>"));
        assert!(page.contains("&quot;&gt;&lt;script&gt;"));
        assert!(confirm("\"><img src=x>").contains("&quot;&gt;&lt;img"));
        assert!(!token_issued("<b>t</b>", 0).contains("<b>t</b>"));
    }

    #[test]
    fn times_are_formatted_as_utc() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_766_233_500_000), "2025-12-20 12:25 UTC");
        assert_eq!(
            format_time(951_782_400_000 + 3_600_000),
            "2000-02-29 01:00 UTC"
        );
    }

    #[test]
    fn pages_carry_no_script_and_no_external_resources() {
        for p in [
            index(None, "", &[]),
            link_requested(15),
            invalid_link(),
            delete_confirm("c"),
            deleted(),
        ] {
            assert!(!p.contains("<script") && !p.contains("http://") && !p.contains("https://"));
            assert!(p.contains("/portal.css"));
        }
    }
}
