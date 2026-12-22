package portal

import (
	"bytes"
	"fmt"
	"html/template"
	"log/slog"
	"time"
)

// texts are the fixed phrases of the pages and mails, German and English. German is the default.
var texts = map[string]map[string]string{
	"de": {
		"title_index":           "Anmelden",
		"title_linksent":        "Link angefordert",
		"title_confirm":         "Anmeldung bestätigen",
		"title_invalid":         "Link ungültig",
		"title_account":         "Ihr Account",
		"title_token":           "Enrollment-Token",
		"title_delete":          "Account löschen",
		"title_deleted":         "Account gelöscht",
		"title_denied":          "Nicht möglich",
		"title_signed_in":       "Anmeldung abgeschlossen",
		"signed_in":             "Sie sind angemeldet.",
		"to_account":            "Zum Konto",
		"title_cooldown":        "Noch nicht möglich",
		"title_unavailable":     "Vorübergehend nicht verfügbar",
		"title_notfound":        "Nicht gefunden",
		"title_oidc_failed":     "Anmeldung nicht möglich",
		"intro":                 "Hier legen Sie einen Account für Ihren kleinen Master an und stellen Enrollment-Tokens aus. Geben Sie Ihre E-Mail-Adresse ein: Sie erhalten einen einmaligen Link, mit dem Sie sich anmelden. Ein neuer Account wird dabei automatisch angelegt.",
		"email_label":           "E-Mail-Adresse",
		"send_link":             "Link senden",
		"disposable":            "Wegwerf-Adressen werden nicht akzeptiert.",
		"malformed":             "Bitte geben Sie eine gültige E-Mail-Adresse ein.",
		"providers":             "Mit Anbieter anmelden",
		"sent":                  "Wenn die Adresse gültig ist, haben wir Ihnen einen Anmelde-Link gesendet. Er ist %d Minuten gültig und nur einmal verwendbar.",
		"check_mailbox":         "Prüfen Sie Ihr Postfach",
		"back_home":             "Zur Startseite",
		"new_link":              "Neuen Link anfordern",
		"confirm_text":          "Klicken Sie auf den Knopf, um sich anzumelden. Ist noch kein Account vorhanden, wird er jetzt angelegt.",
		"confirm_button":        "Jetzt anmelden",
		"invalid":               "Der Link ist ungültig, abgelaufen oder wurde bereits verwendet.",
		"cooldown":              "Dieser Account wurde vor Kurzem gelöscht. Eine neue Registrierung mit derselben Adresse ist erst nach Ablauf einer Wartezeit möglich.",
		"denied":                "Die Anfrage wurde abgelehnt. Bitte laden Sie die Seite neu.",
		"unavailable":           "Die Seite ist gerade nicht verfügbar. Bitte versuchen Sie es später erneut.",
		"missing":               "Diese Seite gibt es nicht.",
		"status":                "Status",
		"identity":              "Login-Adresse",
		"keys":                  "Master-Schlüssel",
		"key_id":                "Schlüssel",
		"registered":            "Registriert",
		"grace":                 "Wartezeit bis",
		"revoked":               "widerrufen",
		"revoke":                "Widerrufen",
		"no_keys":               "Noch kein Schlüssel registriert.",
		"events":                "Ereignisse",
		"no_events":             "Noch keine Ereignisse.",
		"new_token":             "Enrollment-Token ausstellen",
		"invalidate":            "Offene Tokens ungültig machen",
		"delete_account":        "Account löschen",
		"logout":                "Abmelden",
		"token_text":            "Der Token wird nur einmal angezeigt und ist bis %s gültig. Geben Sie ihn auf dem kleinen Master an, nicht in ein Formular oder eine Nachricht.",
		"delete_text":           "Ihr Account wird mit allen Schlüsseln und offenen Tokens entfernt. Die Adresse kann danach erst nach einer Wartezeit wieder registriert werden.",
		"delete_confirm":        "Account jetzt löschen",
		"deleted_text":          "Ihr Account ist gelöscht.",
		"notice_limit":          "Zu viele Tokens in kurzer Zeit. Bitte warten Sie etwas.",
		"notice_inactive":       "Dieser Account ist derzeit nicht aktiv. Wenden Sie sich an den Betreiber.",
		"notice_open_tokens":    "Es gibt bereits die maximale Zahl offener Tokens.",
		"notice_invalid_key":    "Der Schlüssel konnte nicht widerrufen werden.",
		"ev_registered":         "Account angelegt",
		"ev_login":              "Anmeldung im Portal",
		"ev_token_issued":       "Enrollment-Token ausgestellt",
		"ev_tokens_invalidated": "Offene Tokens ungültig gemacht",
		"ev_token_redeemed":     "Enrollment-Token eingelöst",
		"ev_key_registered":     "Master-Schlüssel registriert",
		"ev_key_revoked":        "Master-Schlüssel widerrufen",
		"ev_oidc_bound":         "Anbieter-Konto verbunden",
		"ac_owner":              "Sie",
		"ac_admin":              "Administrator",
		"ac_system":             "System",
		"st_active":             "aktiv",
		"st_suspended":          "gesperrt",
		"oidc_failed":           "Die Anmeldung über den Anbieter ist fehlgeschlagen. Bitte versuchen Sie es erneut oder nutzen Sie den Anmelde-Link.",
		"mail_link_subject":     "Ihr Anmelde-Link für das swarmblock-Portal",
		"mail_link_body":        "Mit diesem Link melden Sie sich am swarmblock-Portal an:\n\n%s\n\nDer Link ist %d Minuten gültig und nur einmal verwendbar. Haben Sie ihn nicht angefordert, ignorieren Sie diese Nachricht.\n",
		"mail_note_subject":     "Änderung an Ihrem swarmblock-Account",
		"mail_note_body":        "An Ihrem swarmblock-Account gab es eine Änderung: %s.\nIm Portal sehen Sie die Details. Haben Sie das nicht veranlasst, melden Sie sich an und widerrufen Sie den Schlüssel.\n",
	},
	"en": {
		"title_index":           "Sign in",
		"title_linksent":        "Link requested",
		"title_confirm":         "Confirm sign-in",
		"title_invalid":         "Link invalid",
		"title_account":         "Your account",
		"title_token":           "Enrollment token",
		"title_delete":          "Delete account",
		"title_deleted":         "Account deleted",
		"title_denied":          "Not possible",
		"title_signed_in":       "Signed in",
		"signed_in":             "You are signed in.",
		"to_account":            "Go to your account",
		"title_cooldown":        "Not yet possible",
		"title_unavailable":     "Temporarily unavailable",
		"title_notfound":        "Not found",
		"title_oidc_failed":     "Sign-in not possible",
		"intro":                 "Here you create an account for your small master and issue enrollment tokens. Enter your e-mail address: you get a one-time link to sign in. A new account is created automatically.",
		"email_label":           "E-mail address",
		"send_link":             "Send link",
		"disposable":            "Disposable addresses are not accepted.",
		"malformed":             "Please enter a valid e-mail address.",
		"providers":             "Sign in with a provider",
		"sent":                  "If the address is valid, we have sent you a sign-in link. It is valid for %d minutes and can be used once.",
		"check_mailbox":         "Check your inbox",
		"back_home":             "Back to the start page",
		"new_link":              "Request a new link",
		"confirm_text":          "Press the button to sign in. If there is no account yet, it is created now.",
		"confirm_button":        "Sign in now",
		"invalid":               "The link is invalid, has expired or was already used.",
		"cooldown":              "This account was deleted recently. A new registration with the same address is possible only after the waiting time.",
		"denied":                "The request was refused. Please reload the page.",
		"unavailable":           "The page is not available right now. Please try again later.",
		"missing":               "This page does not exist.",
		"status":                "Status",
		"identity":              "Login address",
		"keys":                  "Master keys",
		"key_id":                "Key",
		"registered":            "Registered",
		"grace":                 "Waiting until",
		"revoked":               "revoked",
		"revoke":                "Revoke",
		"no_keys":               "No key registered yet.",
		"events":                "Events",
		"no_events":             "No events yet.",
		"new_token":             "Issue enrollment token",
		"invalidate":            "Invalidate open tokens",
		"delete_account":        "Delete account",
		"logout":                "Sign out",
		"token_text":            "The token is shown only once and is valid until %s. Enter it on the small master, not into a form or a message.",
		"delete_text":           "Your account is removed with all keys and open tokens. The address can register again only after a waiting time.",
		"delete_confirm":        "Delete account now",
		"deleted_text":          "Your account is deleted.",
		"notice_limit":          "Too many tokens in a short time. Please wait a little.",
		"notice_inactive":       "This account is not active at the moment. Contact the operator.",
		"notice_open_tokens":    "The maximum number of open tokens is reached.",
		"notice_invalid_key":    "The key could not be revoked.",
		"ev_registered":         "Account created",
		"ev_login":              "Signed in to the portal",
		"ev_token_issued":       "Enrollment token issued",
		"ev_tokens_invalidated": "Open tokens invalidated",
		"ev_token_redeemed":     "Enrollment token redeemed",
		"ev_key_registered":     "Master key registered",
		"ev_key_revoked":        "Master key revoked",
		"ev_oidc_bound":         "Provider account connected",
		"ac_owner":              "You",
		"ac_admin":              "Administrator",
		"ac_system":             "System",
		"st_active":             "active",
		"st_suspended":          "suspended",
		"oidc_failed":           "Sign-in with the provider failed. Please try again or use the sign-in link.",
		"mail_link_subject":     "Your sign-in link for the swarmblock portal",
		"mail_link_body":        "Use this link to sign in to the swarmblock portal:\n\n%s\n\nThe link is valid for %d minutes and can be used once. If you did not request it, ignore this message.\n",
		"mail_note_subject":     "Change to your swarmblock account",
		"mail_note_body":        "There was a change to your swarmblock account: %s.\nYou see the details in the portal. If you did not start this, sign in and revoke the key.\n",
	},
}

// notificationKeys maps the events of the access master to their texts.
var notificationKeys = map[string]string{
	"token_issued": "ev_token_issued", "tokens_invalidated": "ev_tokens_invalidated",
	"key_registered": "ev_key_registered", "key_revoked": "ev_key_revoked",
	"token_redeemed": "ev_token_redeemed", "oidc_bound": "ev_oidc_bound",
}

// notification returns the subject and body of a change mail (German; the owner's language is not stored).
func notification(event string) (string, string) {
	key, ok := notificationKeys[event]
	if !ok {
		key = "ev_key_revoked"
	}
	return texts["de"]["mail_note_subject"], fmt.Sprintf(texts["de"]["mail_note_body"], texts["de"][key])
}

// linkMail is the sign-in mail. The link is the only thing in it that needs no further explanation.
func linkMail(origin, token string, ttl time.Duration) (string, string) {
	link := origin + "/confirm?t=" + token
	return texts["de"]["mail_link_subject"], fmt.Sprintf(texts["de"]["mail_link_body"], link, int(ttl.Minutes()))
}

// t returns the phrase of a language; an unknown key is shown as the key, so a missing text is visible.
func t(lang, key string) string {
	if s, ok := texts[lang][key]; ok {
		return s
	}
	return key
}

const layoutHTML = `<!doctype html>
<html lang="{{.L}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} – swarmblock</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>{{.Body}}</main>
</body>
</html>`

// pageTemplates are the bodies of the pages; each gets the layout around it.
var pageTemplates = map[string]string{
	"index": `<h1>swarmblock-Portal</h1>
<p>{{t .L "intro"}}</p>
{{if .Malformed}}<p class="notice error" role="alert">{{t .L "malformed"}}</p>{{end}}
<form method="post" action="/login">
<label for="email">{{t .L "email_label"}}</label>
<input type="email" id="email" name="email" value="{{.Email}}" maxlength="254" autocomplete="email" required>
<p><button type="submit">{{t .L "send_link"}}</button></p>
</form>
<p><small>{{t .L "disposable"}}</small></p>
{{if .Providers}}<h2>{{t .L "providers"}}</h2>{{range .Providers}}<p><a href="/oidc/{{.}}/start">{{.}}</a></p>{{end}}{{end}}`,

	"linksent": `<h1>{{t .L "check_mailbox"}}</h1>
<p class="notice">{{printf (t .L "sent") .Minutes}}</p>
<p><a href="/">{{t .L "back_home"}}</a></p>`,

	"confirm": `<h1>{{t .L "title_confirm"}}</h1>
<p>{{t .L "confirm_text"}}</p>
<form method="post" action="/confirm">
<input type="hidden" name="t" value="{{.Token}}">
<p><button type="submit">{{t .L "confirm_button"}}</button></p>
</form>`,

	"invalid": `<h1>{{t .L "title_invalid"}}</h1>
<p class="notice error" role="alert">{{t .L "invalid"}}</p>
<p><a href="/">{{t .L "new_link"}}</a></p>`,

	// The sign-in of a provider ends on a page of this site: a link, not a redirect, so that the Strict session
	// cookie is sent with the next request (a redirect from the provider would count as cross-site).
	"signed_in": `<h1>{{t .L "title_signed_in"}}</h1>
<p>{{t .L "signed_in"}}</p>
<p><a href="/account">{{t .L "to_account"}}</a></p>`,

	"cooldown": `<h1>{{t .L "title_cooldown"}}</h1>
<p class="notice error" role="alert">{{t .L "cooldown"}}</p>
<p><a href="/">{{t .L "back_home"}}</a></p>`,

	"denied": `<h1>{{t .L "title_denied"}}</h1>
<p class="notice error" role="alert">{{t .L "denied"}}</p>
<p><a href="/">{{t .L "back_home"}}</a></p>`,

	"unavailable": `<h1>{{t .L "title_unavail"}}</h1>
<p class="notice error" role="alert">{{t .L "unavailable"}}</p>`,

	"notfound": `<h1>{{t .L "title_missing"}}</h1>
<p>{{t .L "missing"}}</p>`,

	"account": `<h1>{{t .L "title_account"}}</h1>
<dl class="facts">
<dt>{{t .L "identity"}}</dt><dd>{{.Masked}}</dd>
<dt>{{t .L "status"}}</dt><dd>{{t .L (print "st_" .Status)}}</dd>
</dl>
{{if .Notice}}<p class="notice error" role="alert">{{t .L (print "notice_" .Notice)}}</p>{{end}}
<h2>{{t .L "keys"}}</h2>
{{if .Keys}}<table>
<thead><tr><th>{{t .L "key_id"}}</th><th>{{t .L "registered"}}</th><th>{{t .L "grace"}}</th><th></th></tr></thead>
<tbody>{{range .Keys}}<tr><td class="mono">{{.Short}}</td><td>{{.Registered}}</td><td>{{.Grace}}</td><td>
{{if .Revoked}}{{t $.L "revoked"}}{{else}}<form method="post" action="/account/revoke">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="key" value="{{.ID}}">
<button type="submit" class="quiet">{{t $.L "revoke"}}</button></form>{{end}}
</td></tr>{{end}}</tbody>
</table>{{else}}<p>{{t .L "no_keys"}}</p>{{end}}
<h2>{{t .L "events"}}</h2>
{{if .Events}}<ul>{{range .Events}}<li>{{.At}}: {{t $.L (print "ev_" .Kind)}} ({{t $.L (print "ac_" .Actor)}})</li>{{end}}</ul>{{else}}<p>{{t .L "no_events"}}</p>{{end}}
<form method="post" action="/account/token">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<p><button type="submit">{{t .L "new_token"}}</button></p>
</form>
<form method="post" action="/account/invalidate">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<p><button type="submit" class="quiet">{{t .L "invalidate"}}</button></p>
</form>
<p><a href="/account/delete">{{t .L "delete_account"}}</a></p>
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<p><button type="submit" class="quiet">{{t .L "logout"}}</button></p>
</form>`,

	"token": `<h1>{{t .L "title_token"}}</h1>
<p>{{printf (t .L "token_text") .Expires}}</p>
<p class="token" aria-label="{{t .L "title_token"}}">{{.Token}}</p>
<p><a href="/account">{{t .L "back_home"}}</a></p>`,

	"delete": `<h1>{{t .L "title_delete"}}</h1>
<p>{{t .L "delete_text"}}</p>
<form method="post" action="/account/delete">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<p><button type="submit">{{t .L "delete_confirm"}}</button></p>
</form>`,

	"oidc_failed": `<h1>{{t .L "title_oidc_failed"}}</h1>
<p class="notice error" role="alert">{{t .L "oidc_failed"}}</p>
<p><a href="/">{{t .L "back_home"}}</a></p>`,

	"deleted": `<h1>{{t .L "title_deleted"}}</h1>
<p class="notice">{{t .L "deleted_text"}}</p>
<p><a href="/">{{t .L "back_home"}}</a></p>`,
}

// templates are the parsed pages and the layout. Every page is a template of its own, so a page cannot
// redefine another one.
type templates struct {
	pages  map[string]*template.Template
	layout *template.Template
}

func newTemplates() (templates, error) {
	out := templates{pages: make(map[string]*template.Template, len(pageTemplates))}
	for name, body := range pageTemplates {
		tpl, err := template.New(name).Funcs(template.FuncMap{"t": t}).Parse(body)
		if err != nil {
			return templates{}, fmt.Errorf("page %s: %w", name, err)
		}
		out.pages[name] = tpl
	}
	layout, err := template.New("layout").Parse(layoutHTML)
	if err != nil {
		return templates{}, fmt.Errorf("layout: %w", err)
	}
	out.layout = layout
	return out, nil
}

// render fills a page with the phrases of the language and returns the document.
func (p *Portal) render(lang, name string, data map[string]any) string {
	if data == nil {
		data = map[string]any{}
	}
	data["L"] = lang
	tpl, ok := p.tpl.pages[name]
	if !ok {
		tpl = p.tpl.pages["unavailable"]
	}
	var body bytes.Buffer
	if err := tpl.Execute(&body, data); err != nil {
		slog.Error("page not rendered", "page", name, "err", err)
		return "unavailable"
	}
	var doc bytes.Buffer
	title := t(lang, "title_"+name)
	if err := p.tpl.layout.Execute(&doc, map[string]any{"L": lang, "Title": title, "Body": template.HTML(body.String())}); err != nil {
		slog.Error("layout not rendered", "err", err)
		return "unavailable"
	}
	return doc.String()
}

// stylesheet follows the design rules of ADR-0024 in the small: one neutral ramp, one accent, no decoration.
const stylesheet = `:root { color-scheme: light dark; --bg: #f6f7f8; --fg: #1d2226; --muted: #5c6670; --line: #d5dadf; --accent: #0f7c7c; --danger: #a12b2b; }
@media (prefers-color-scheme: dark) { :root { --bg: #15181b; --fg: #e6e9ec; --muted: #9aa4ad; --line: #2e353c; --accent: #3fb3b3; --danger: #e07a7a; } }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 40rem; margin: 0 auto; padding: 2rem 1rem; }
h1 { font-size: 1.5rem; margin: 0 0 1rem; }
h2 { font-size: 1.125rem; margin: 2rem 0 .5rem; }
label { display: block; color: var(--muted); margin-bottom: .25rem; }
input[type=email] { width: 100%; box-sizing: border-box; padding: .5rem; font: inherit; border: 1px solid var(--line); border-radius: 4px; background: transparent; color: var(--fg); }
button { font: inherit; padding: .5rem 1rem; border-radius: 4px; border: 1px solid var(--accent); background: var(--accent); color: #fff; cursor: pointer; }
button.quiet { background: transparent; color: var(--fg); border-color: var(--line); }
a { color: var(--accent); }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: .5rem .25rem; border-bottom: 1px solid var(--line); vertical-align: top; }
.mono, .token { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
.notice { padding: .75rem 1rem; border-left: 3px solid var(--accent); background: transparent; }
.notice.error { border-color: var(--danger); }
.facts dt { color: var(--muted); }
.facts dd { margin: 0 0 .5rem; }
small, .muted { color: var(--muted); }
`
