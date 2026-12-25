[English](README.md) | Deutsch

# swarmblock Webpanel

React 19, TypeScript (strict), Vite, React Router, TanStack Query und einfaches CSS, ohne externe Ressourcen. Das Panel
ist eine statische Single-Page-Anwendung. Es spricht ausschließlich mit der Admin-API des Masters über relative Pfade
`/api/v1/...`. Die Berechtigung liegt vollständig beim Master: Das Panel liest `GET /api/v1/me` und blendet Navigation
und Schaltflächen nach Rolle und Geltungsbereich ein oder aus (`src/lib/permissions.ts`). Das ist nur Anzeige; der
Master prüft jede Anfrage (403 oder 404).

Gestaltungsregeln für jede visuelle Änderung: [ADR-0024](../docs/adr/0024-design-rules-for-the-web-panel.md).

## Entwicklung

Auf dem Host wird nichts installiert; alle Befehle laufen im Node-Container:

```sh
cd web
RUN='docker run --rm -v "$PWD/..":/work -v swarmblock-npm:/root/.npm -w /work/web node:22-bookworm'
eval $RUN npm ci
eval $RUN npm run typecheck
eval $RUN npm run lint
eval $RUN npm test               # Vitest mit jsdom
eval $RUN npm run build          # Ergebnis: web/dist
eval $RUN npm audit --omit=dev

# Entwicklungsserver auf Port 5173; /api/v1 wird an den Master weitergeleitet
docker run --rm -p 5173:5173 -e SWARMBLOCK_API=http://host.docker.internal:8443 \
  -v "$PWD/..":/work -v swarmblock-npm:/root/.npm -w /work/web node:22-bookworm npm run dev
```

`make web` im Repository-Wurzelverzeichnis führt dieselben Prüfungen aus (Typprüfung, Lint, Tests, Build und Audit).

`vite.config.ts` leitet `/api/v1` an `SWARMBLOCK_API` weiter; Standard ist `http://127.0.0.1:8443`. Der Proxy ändert den
Header `Origin` nicht (`changeOrigin: false`). Für die Entwicklung muss deshalb der Ursprung `http://localhost:5173` in
`admin_allowed_origins` des Masters stehen.

## Anmeldung

`src/auth/adapter.ts` definiert die Schnittstelle `AuthAdapter` (`headers`, `credentials`, `login`, `restore`, `logout`,
`subscribe`) mit drei Implementierungen:

- `MemoryTokenAdapter`: ein API-Token (`swbt1...`), nur im Speicher gehalten, nie in `localStorage` oder Cookies;
  `credentials = 'omit'`.
- `CookieSessionAdapter`: Anmeldung mit Benutzername, Passwort und TOTP (`POST /api/v1/session/login`). Der Master setzt das
  Sitzungscookie `__Host-swb_session` (`HttpOnly; Secure; SameSite=Strict`), das JavaScript nicht lesen kann. Im Speicher
  liegt nur das CSRF-Token, das bei Schreibzugriffen als `X-CSRF-Token` gesendet wird (`credentials = 'same-origin'`).
  Nach einem Neuladen setzt `restore()` die Sitzung über `GET /api/v1/me` fort. Eine Sitzung endet nach 30 Minuten ohne
  Aktivität oder nach 8 Stunden.
- `MultiAuthAdapter` (`src/auth/adapter.ts`, von `src/main.tsx` genutzt): Die Anmeldeseite bietet beide Wege an. Ein Token
  und ein Cookie werden nie zusammen gesendet; der Master lehnt das mit 400 ab.

Den ersten Administrator legt man über die Kommandozeile an: `swarmblock-master api-token create -name NAME -ttl DAUER`
gibt ein API-Token einmalig aus; damit legt `swarmblockctl user create` (`--name`, `--role`, `--scope`, `--password-file`)
Panel-Benutzer an. `swarmblockctl` liest das Token außerdem aus einer Datei (`--token-file`) oder von stdin
(`--token-stdin`). Die Seite „Benutzer“ verwaltet dieselben Benutzer. Eine OIDC-Anmeldung für das Panel ist nicht gebaut.

## Seiten

Routen und die Mindestrolle jeder Seite (`src/App.tsx`, `src/components/Layout.tsx`). Der Master prüft Rolle und
Geltungsbereich bei jeder Anfrage erneut.

| Seite | Route | Mindestrolle | Inhalt |
|---|---|---|---|
| Übersicht (Dashboard) | `/` | jede angemeldete Person | Stand der Zonen, Clients und Decisions |
| Zonen | `/zones` | Geltungsbereich der Zone | Zonen, Dry-Run der Zone, Anlegen; Policy-Editor als Formular und JSON (`src/pages/PolicyEditor.tsx`) |
| Clients | `/clients` | Geltungsbereich der Zone | freigeben (`pending` zu `active`), Adresse schützen, sperren, Sperre aufheben, entfernen, Dry-Run des Clients |
| Enrollment | `/enrollment` | operator | Enrollment-Tokens für Clients und Bouncer |
| Decisions | `/decisions` | jede angemeldete Person | Filter, Seitenweise Ansicht, manuell sperren und erlauben, entfernen |
| Allowlists | `/allowlists` | operator | globale und zonale Allowlists; bekannte Dienste mit Bestätigung ausstehender Änderungen (admin) |
| Peers | `/peers` | viewer (master-weit) | Import mit Prüfung des Fingerabdrucks, bearbeiten, aktivieren, deaktivieren, zurückziehen, entfernen |
| Community | `/community` | viewer (master-weit) | Kandidaten der Community, Community-Decisions, Einsprüche |
| Access-Accounts | `/access` | viewer (master-weit) | Konten, Schlüssel, offene Tokens, Statistik; Aktionen für Admins |
| API-Tokens | `/api-tokens` | admin (master-weit) | anlegen (einmal angezeigt) und widerrufen |
| Benutzer | `/users` | admin (master-weit) | Benutzer, Rollen, Geltungsbereiche, deaktivieren, TOTP zurücksetzen |
| Audit | `/audit` | admin | Audit-Log mit serverseitigen Filtern |
| Master-Dry-Run | `/dry-run` | viewer (master-weit) | Dry-Run des Masters mit aktuellem Zustand und Frist |

Die Seiten Peers, Community und Access-Accounts rufen `/api/v1/peers`, `/api/v1/community/...` und `/api/v1/access/...`
auf. Die Admin-API liefert diese Routen noch nicht aus (siehe [STATUS](../docs/de/STATUS.md)); bei einem laufenden Master
zeigen die Seiten deshalb einen Fehler.

## Design-Tokens und gemeinsame Komponenten

`src/styles.css` hält jeden Token als CSS-Custom-Property:

- `--c-*`: Farben. Die helle Palette ist Standard; `prefers-color-scheme: dark` schaltet auf die dunkle Palette um.
- `--s-*`: Abstände auf einem Raster von 4 px. `--r-*`: Radius. `--ease` und `--dur`: Bewegung.
- `--c-accent` (Petrol) ist reserviert für die primäre Aktion, den Fokusrahmen, die Auswahlmarkierung und die Zeitlinien.

Gemeinsame Komponenten:

- `src/components/common.tsx`: `PageHeader`, `Time` (Datum ohne Sekunden, genauer Wert im `title`), `ConfirmButton`,
  `Notice`, `ErrorView`, `Loading`, `Pager`, `SecretOnce` (zeigt ein einmaliges Geheimnis), `DryRunForm`, `Field`, `RequirePerm`.
- `src/components/TimeLeft.tsx`: Restlaufzeit mit einer 2 px breiten Anteilslinie, für Sperren und Tokens.
- `src/lib/dashboard.ts`: Zeitleisten- und Signaldaten als reine Funktionen.

Das Panel wird unter einer strikten Content-Security-Policy mit `style-src 'self'` ausgeliefert. Keine Inline-`<style>`-Elemente
und keine `style`-Attribute hinzufügen; dynamische Längen laufen über SVG-Attribute oder `<progress>`.

## Feldnamen der API

Das JSON der Admin-API verwendet snake_case, wie der typisierte Client in `src/api/types.ts` zeigt. Zeiten sind Unix-Millisekunden
mit dem Suffix `_ms` (zum Beispiel `expires_at_ms`, `until_ms`, `dry_run_until_ms`); Dauern sind Sekunden mit dem Suffix
`_secs` (zum Beispiel `ttl_secs`, `idle_timeout_secs`). Bezeichner sind Zeichenketten. Anfragen für Dry-Run-Schalter senden
`enabled` und optional `until_ms`. Die Routen und Körper der Anfragen stehen in `src/api/endpoints.ts` und in der
Routentabelle `internal/master/api/routes.go`.

## Auslieferung durch den Master

Mit `admin_panel_dir = "/pfad/zu/web/dist"` in `master.toml` liefert der Admin-Listener das Panel unter `/` aus. Es
werden nur `GET` und `HEAD` beantwortet; Dateien mit führendem Punkt werden nie ausgeliefert. Ein Pfad ohne Erweiterung,
den es nicht gibt, liefert `index.html` (Fallback der Single-Page-Anwendung). Assets werden ein Jahr zwischengespeichert;
`index.html` und die API nicht. Der Listener sendet die Sicherheits-Header: Content-Security-Policy,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security` und
`Cross-Origin-Opener-Policy: same-origin`.

Der Ursprung des Panels (`https://Host:Port` des Admin-Listeners) muss in `admin_allowed_origins` stehen; sonst lehnt der
Master Anmeldung und Schreibzugriffe mit 403 ab.

## Auslieferung hinter einem Reverse-Proxy

Panel und API müssen **denselben Ursprung** haben: Schreibende Anfragen prüfen den Header `Origin` gegen
`admin_allowed_origins`, und es gibt keine CORS-Freigaben. Der Proxy liefert `dist/` aus und leitet `/api/v1` an den
Admin-Listener des Masters weiter (TLS 1.3 mit X25519MLKEM768, Zertifikat aus `admin_cert_file`, geprüft gegen die CA, die es ausgestellt hat). Im Master:

```toml
admin_trusted_proxies  = ["10.0.0.5/32"]               # Adresse des Proxys; für die echte Client-IP
admin_allowed_origins  = ["https://panel.example.org"] # genau der Ursprung des Panels
```

Die Client-IP stammt nur dann aus `X-Forwarded-For`, wenn die Verbindung von einer Adresse aus `admin_trusted_proxies`
kommt. Der Header wird von rechts nach links ausgewertet (`internal/master/api/source.go`).

Die Content-Security-Policy des Panels lautet `default-src 'self'; script-src 'self'; style-src 'self'` (kein Inline-Script
und kein Inline-Style, keine externen Ressourcen). ESLint verbietet `dangerouslySetInnerHTML`. Der Proxy setzt die übrigen
Header.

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
        # Ein eigenes `add_header` in dieser Location hebt die Vererbung der
        # Header aus `server` auf: Die Sicherheits-Header müssen hier erneut
        # per `include` eingebunden werden, sonst fehlen sie in API-Antworten.
        include snippets/swarmblock-security-headers.conf;
        add_header Cache-Control "no-store" always;

        proxy_pass https://master.internal:8443;
        proxy_ssl_trusted_certificate /etc/nginx/admin-ca.pem;  # CA von admin_cert_file
        proxy_ssl_verify on;
        proxy_ssl_name master.internal;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location / { try_files $uri /index.html; }
}
```

Der Master setzt in API-Antworten selbst `X-Content-Type-Options: nosniff` und `Referrer-Policy: no-referrer`. Die übrigen
Header (Content-Security-Policy, HSTS, Frame-Optionen) kommen vom Proxy.

## Bekannte Lücken

- Keine OIDC-Anmeldung für das Panel (ADR-0015).
- Die Seiten Peers, Community und Access-Accounts brauchen Admin-Routen, die noch nicht ausgeliefert werden (siehe oben).
- Die Diagramme der Statistik sind nicht gebaut: `package.json` enthält keine Diagrammbibliothek; geplant ist `recharts`.
- Ende-zu-Ende-Tests mit Playwright sind geplant; die vorhandenen Tests sind Unit-Tests mit Vitest.
