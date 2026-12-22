[English](README.md) | Deutsch

# swarmblock Webpanel

React + TypeScript (strict) + Vite, React Router, TanStack Query, eigenes CSS (keine externen Ressourcen).
Das Panel spricht ausschließlich relativ `/api/v1/...` mit dem Master (TECH_STACK 1.3, 2.11, 5.9).
Es ist eine reine statische SPA; die Autorisierung liegt vollständig im Master. Das Panel fragt
`GET /api/v1/me` ab und blendet Navigation und Aktionen nach Rolle und Geltungsbereich ein bzw. aus
(`src/lib/permissions.ts`); das ist nur Anzeige, der Master prüft jeden Request verbindlich (403/404).

## Entwicklung (nur im Container, nichts auf dem Host installieren)

```sh
cd web
RUN='docker run --rm -v "$PWD":/web -v swarmblock-npm:/root/.npm -w /web node:22-bookworm'
eval $RUN npm ci
eval $RUN npm run typecheck
eval $RUN npm run lint
eval $RUN npm test
eval $RUN npm run build          # Ergebnis: web/dist
eval $RUN npm audit --omit=dev
# Dev-Server (Port 5173), /api/v1 wird an den Master weitergereicht:
docker run --rm -p 5173:5173 -e SWARMBLOCK_API=http://host.docker.internal:8443 \
  -v "$PWD":/web -v swarmblock-npm:/root/.npm -w /web node:22-bookworm npm run dev
```

Hinweis zum Dev-Server: `changeOrigin` ist aus, d. h. der `Origin` bleibt `http://localhost:5173`;
diesen Wert muss man für die Entwicklung in `admin_allowed_origins` eintragen.

## Authentifizierung

`src/auth/adapter.ts` definiert das Interface `AuthAdapter` (`headers(method)`, `credentials`, `login`, `restore`,
`logout`, `subscribe`) mit drei Implementierungen:

- `MemoryTokenAdapter`: API-Token (`swbt1.…`) nur im Speicher, nie in localStorage/Cookies; `credentials = 'omit'`.
- `CookieSessionAdapter`: Login per Benutzer + Passwort + TOTP (`POST /api/v1/session/login`). Das Session-Cookie
  (`__Host-swb_session`, `HttpOnly; Secure; SameSite=Strict`) setzt der Master und ist für JavaScript unsichtbar;
  im Speicher liegt nur das CSRF-Token, das bei schreibenden Requests als `X-CSRF-Token` gesendet wird
  (`credentials = 'same-origin'`). Nach einem Neuladen setzt `restore()` die Sitzung über `GET /api/v1/me` fort.
  Sitzungsende: 30 Minuten Inaktivität oder 8 Stunden absolut.
- `MultiAuthAdapter` (in `main.tsx`): die Login-Seite bietet beide Wege; es wird nie gleichzeitig Token und Cookie
  gesendet (der Master lehnt das mit 400 ab).

Benutzer legt ein `admin@master` über die Seite „Benutzer“, `swarmblockctl user create` oder
`swarmblock-master user create` an; OIDC ist noch nicht umgesetzt.

## Seiten

Übersicht (Dashboard), Zonen (Policy als validiertes Formular + JSON, Zonen-Dry-Run, anlegen), Clients, Enrollment-Tokens,
Decisions (Filter, Paging, Block/Allow, Entfernen), Allowlists (global/Zone), Community (Kandidaten, Community-Decisions, Disputes), Peers (Import mit Fingerprint-Anzeige
und Pflicht-Checkbox, Bearbeiten, enable/disable, withdraw, remove, Einspruch/Dispute an Community-Peers; `admin@master` am kleinen Master: Access-Master beitreten mit Token-Feld (Passwortfeld, wird nach dem Absenden geleert, nie gespeichert), Senden/Empfangsmodus, und verlassen mit Bestätigung), Access-Accounts (nur master-weite Rollen; Liste, Detail mit Schlüsseln/offenen Tokens/Statistik; `admin@master`: anlegen, Token einmalig ausstellen, offene Tokens invalidieren, sperren/freigeben, Schlüssel widerrufen, entfernen optional mit Sperreintrag; bei inaktiver Access-Rolle erscheint ein Hinweis), API-Tokens, Benutzer (admin@master), Audit-Log (serverseitige Filter), Master-Dry-Run (aktueller Zustand mit Frist).

## Design-Tokens und gemeinsame Komponenten

`src/styles.css` enthält alle Tokens als CSS-Custom-Properties: `--c-*` für Farben (hell als Standard, dunkel über `prefers-color-scheme`), `--s-*` für Abstände im 4-px-Raster, `--r-*` für Radien, `--ease` und `--dur` für Bewegung. Der Akzent `--c-accent` ist der primären Aktion, dem Fokusring, der Auswahlmarkierung und den Zeitlinien vorbehalten.

Gemeinsame Bausteine: `PageHeader`, `Time` (Datum ohne Sekunden, exakter Wert im `title`), `ConfirmButton`, `Notice` und `ErrorView` in `src/components/common.tsx`; `TimeLeft` (Restzeit mit 2-px-Linie für den Restanteil) in `src/components/TimeLeft.tsx`. Die Daten für Zeitachse und Signale sind reine Funktionen in `src/lib/dashboard.ts`.

Das Panel läuft unter einer strikten CSP (`style-src 'self'`): kein inline `<style>` und keine `style`-Attribute. Dynamische Längen werden über SVG-Attribute oder `<progress>` gesetzt.

## Auslieferung direkt durch den Master

Mit `admin_panel_dir = "/pfad/zu/web/dist"` in der Master-Konfiguration liefert der Admin-Listener das Panel unter `/`
aus (SPA-Fallback auf `index.html` für Pfade außerhalb von `/api/`), mit CSP, `nosniff`, `Referrer-Policy: no-referrer`,
HSTS und COOP. Die Origin des Panels (`https://host:port` des Admin-Listeners) muss in `admin_allowed_origins` stehen,
sonst lehnt der Master Login und schreibende Requests mit 403 ab.

## Auslieferung hinter einem Reverse-Proxy

Das Panel und die API müssen **dieselbe Origin** haben (schreibende Requests prüfen `Origin` gegen
`admin_allowed_origins`; keine CORS-Freigaben). Der Proxy liefert `dist/` aus und leitet `/api/v1` an den
Admin-Listener des Masters (TLS, Zertifikat gegen die Master-CA prüfen). Im Master:

```toml
admin_trusted_proxies  = ["10.0.0.5/32"]               # IP des Proxys (fuer die echte Client-IP)
admin_allowed_origins  = ["https://panel.example.org"] # exakt die Origin des Panels
```

CSP des Panels: `default-src 'self'; script-src 'self'; style-src 'self'` (kein Inline-Script/-Style, keine
externen Ressourcen, kein `dangerouslySetInnerHTML`; per ESLint erzwungen).

### Caddy

```caddyfile
panel.example.org {
    root * /srv/swarmblock-web
    encode zstd gzip
    header {
        Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        X-Frame-Options "DENY"
        Cache-Control "no-store"
    }
    handle /api/v1/* {
        reverse_proxy https://master.internal:8443 {
            transport http {
                tls_trust_pool file /etc/caddy/master-ca.pem
                tls_server_name master.internal
            }
        }
    }
    handle {
        try_files {path} /index.html
        file_server
    }
}
```

### nginx

```nginx
# /etc/nginx/snippets/swarmblock-security-headers.conf
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
add_header X-Frame-Options "DENY" always;
```

```nginx
server {
    listen 443 ssl http2;
    server_name panel.example.org;
    # ssl_certificate / ssl_certificate_key ...

    include snippets/swarmblock-security-headers.conf;

    root /srv/swarmblock-web;
    location /api/v1/ {
        # Ein eigenes `add_header` in diesem location hebt die Vererbung der
        # Header aus `server` auf: Die Sicherheits-Header muessen hier erneut
        # eingebunden werden (per `include`), sonst fehlen sie bei API-Antworten.
        include snippets/swarmblock-security-headers.conf;
        add_header Cache-Control "no-store" always;

        proxy_pass https://master.internal:8443;
        proxy_ssl_trusted_certificate /etc/nginx/master-ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name master.internal;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location / { try_files $uri /index.html; }
}
```

Der Master setzt auf API-Antworten zusätzlich selbst `X-Content-Type-Options: nosniff` und
`Referrer-Policy: no-referrer`; die übrigen Header (CSP, HSTS, Frame-Optionen) liefert der
Reverse-Proxy.

Passen sich `X-Forwarded-For`-Behandlung und Header-Namen an die Master-Konfiguration an (siehe
`crates/swarmblock-master/src/api/source.rs`).

## Bekannte Lücken

- Kein OIDC-Login.
- Die Zonen-Policy ist nur für `admin` der Zone im Panel sichtbar (Bearbeiten und Lesen laufen über denselben Editor).
