English | [Deutsch](README.de.md)

# swarmblock web panel

React + TypeScript (strict) + Vite, React Router, TanStack Query, custom CSS (no external resources).
The panel communicates exclusively with the master using relative `/api/v1/...` paths (TECH_STACK 1.3, 2.11, 5.9).
It is a pure static SPA; authorization lies entirely in the master. The panel queries `GET /api/v1/me` and shows or hides navigation and actions according to role and scope (`src/lib/permissions.ts`); this is display only, the master checks every request authoritatively (403/404).

## Development (only in the container, install nothing on the host)

```sh
cd web
RUN='docker run --rm -v "$PWD":/web -v swarmblock-npm:/root/.npm -w /web node:22-bookworm'
eval $RUN npm ci
eval $RUN npm run typecheck
eval $RUN npm run lint
eval $RUN npm test
eval $RUN npm run build          # Result: web/dist
eval $RUN npm audit --omit=dev
# Dev server (port 5173), /api/v1 is forwarded to the master:
docker run --rm -p 5173:5173 -e SWARMBLOCK_API=http://host.docker.internal:8443 \
  -v "$PWD":/web -v swarmblock-npm:/root/.npm -w /web node:22-bookworm npm run dev
```

Note on the dev server: `changeOrigin` is off, i.e. the `Origin` stays `http://localhost:5173`; for development this value must be entered in `admin_allowed_origins`.

## Authentication

`src/auth/adapter.ts` defines the interface `AuthAdapter` (`headers(method)`, `credentials`, `login`, `restore`,
`logout`, `subscribe`) with three implementations:

- `MemoryTokenAdapter`: API token (`swbt1.…`) only in memory, never in localStorage/cookies; `credentials = 'omit'`.
- `CookieSessionAdapter`: login with user name + password + TOTP (`POST /api/v1/session/login`). The session cookie
  (`__Host-swb_session`, `HttpOnly; Secure; SameSite=Strict`) is set by the master and is invisible to JavaScript;
  only the CSRF token is kept in memory and sent as `X-CSRF-Token` on write requests
  (`credentials = 'same-origin'`). After a reload, `restore()` resumes the session via `GET /api/v1/me`.
  Session end: 30 minutes of inactivity or 8 hours absolute.
- `MultiAuthAdapter` (in `main.tsx`): the login page offers both paths; a token and a cookie are never sent at the same time (the master rejects that with 400).

A user such as `admin@master` is created on the page „Benutzer“, with `swarmblockctl user create` or with `swarmblock-master user create`; OIDC is not yet implemented.

## Pages

Übersicht (Dashboard), Zonen (policy as a validated form + JSON, zone dry run, create), Clients, Enrollment-Tokens,
Decisions (filter, paging, block/allow, remove), Allowlists (global/zone), Community (candidates, community decisions, disputes), Peers (import with fingerprint display and a mandatory checkbox, edit, enable/disable, withdraw, remove, objection/dispute to community peers; `admin@master` on the small master: join an access master with a token field (password field, cleared after submission, never stored), send/receive mode, and leave with confirmation), Access-Accounts (only master-wide roles; list, detail with keys/open tokens/statistics; `admin@master`: create, issue a token once, invalidate open tokens, block/unblock, revoke keys, remove optionally with a block entry; if the access role is inactive, a notice appears), API-Tokens, Benutzer (admin@master), Audit-Log (server-side filters), Master-Dry-Run (current state with deadline).

The labels „Zonen“ and „Benutzer“ are kept as they appear in the panel's user interface (`web/src/components/Layout.tsx`), which is still in German.

## Design tokens and shared components

`src/styles.css` holds every token as a custom property: `--c-*` colors (light by default, dark through `prefers-color-scheme`), `--s-*` spacing on a 4px grid, `--r-*` radius, `--ease` and `--dur` for motion. The accent `--c-accent` is reserved for the primary action, the focus ring, the selection mark and the time lines.

Shared pieces: `PageHeader`, `Time` (date without seconds, exact value in `title`), `ConfirmButton`, `Notice` and `ErrorView` in `src/components/common.tsx`; `TimeLeft` (remaining time with a 2 px share line) in `src/components/TimeLeft.tsx`. The timeline and signal data are pure functions in `src/lib/dashboard.ts`.

The panel is served under a strict CSP (`style-src 'self'`): do not add inline `<style>` or `style` attributes. Dynamic lengths use SVG attributes or `<progress>`.

## Delivery directly by the master

With `admin_panel_dir = "/pfad/zu/web/dist"` in the master configuration, the admin listener serves the panel under `/`
(SPA fallback to `index.html` for paths outside `/api/`), with CSP, `nosniff`, `Referrer-Policy: no-referrer`,
HSTS and COOP. The origin of the panel (`https://host:port` of the admin listener) must be listed in `admin_allowed_origins`,
otherwise the master rejects login and write requests with 403.

## Delivery behind a reverse proxy

The panel and the API must have **the same origin** (write requests check `Origin` against
`admin_allowed_origins`; there are no CORS grants). The proxy serves `dist/` and forwards `/api/v1` to the
admin listener of the master (TLS, certificate verified against the master CA). In the master:

```toml
admin_trusted_proxies  = ["10.0.0.5/32"]               # IP of the proxy (for the real client IP)
admin_allowed_origins  = ["https://panel.example.org"] # exactly the origin of the panel
```

CSP of the panel: `default-src 'self'; script-src 'self'; style-src 'self'` (no inline script/style, no
external resources, no `dangerouslySetInnerHTML`; enforced by ESLint).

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
        # A separate `add_header` in this location cancels the inheritance of the
        # headers from `server`: the security headers must be included again here
        # (via `include`), otherwise they are missing from API responses.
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

On API responses the master additionally sets `X-Content-Type-Options: nosniff` and
`Referrer-Policy: no-referrer` itself; the other headers (CSP, HSTS, frame options) are provided by the
reverse proxy.

Match the `X-Forwarded-For` handling and header names to the master configuration (see
`crates/swarmblock-master/src/api/source.rs`).

## Known gaps

- No OIDC login.
- The zone policy is only visible in the panel to the `admin` of the zone (editing and reading use the same editor).
