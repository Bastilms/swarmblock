English | [Deutsch](README.de.md)

# swarmblock web panel

React 19, TypeScript (strict), Vite, React Router, TanStack Query and plain CSS, with no external resources. The panel
is a static single-page application. It talks only to the admin API of the master, with relative `/api/v1/...` paths.
Authorization lies entirely in the master: the panel reads `GET /api/v1/me` and shows or hides navigation and buttons by
role and scope (`src/lib/permissions.ts`). That is display only; the master checks every request (403 or 404).

Design rules for every visual change: [ADR-0024](../docs/adr/0024-design-rules-for-the-web-panel.md).

## Development

Install nothing on the host; all commands run in the Node container:

```sh
cd web
RUN='docker run --rm -v "$PWD/..":/work -v swarmblock-npm:/root/.npm -w /work/web node:22-bookworm'
eval $RUN npm ci
eval $RUN npm run typecheck
eval $RUN npm run lint
eval $RUN npm test               # Vitest with jsdom
eval $RUN npm run build          # result: web/dist
eval $RUN npm audit --omit=dev

# Dev server on port 5173; /api/v1 is forwarded to the master
docker run --rm -p 5173:5173 -e SWARMBLOCK_API=http://host.docker.internal:8443 \
  -v "$PWD/..":/work -v swarmblock-npm:/root/.npm -w /work/web node:22-bookworm npm run dev
```

`make web` in the repository root runs the same checks (typecheck, lint, test, build and audit).

`vite.config.ts` forwards `/api/v1` to `SWARMBLOCK_API`; the default is `http://127.0.0.1:8443`. The proxy does not
change the `Origin` header (`changeOrigin: false`), so for development the origin `http://localhost:5173` must be listed
in `admin_allowed_origins` of the master.

## Authentication

`src/auth/adapter.ts` defines the interface `AuthAdapter` (`headers`, `credentials`, `login`, `restore`, `logout`,
`subscribe`) with three implementations:

- `MemoryTokenAdapter`: an API token (`swbt1...`) kept in memory only, never in `localStorage` or cookies;
  `credentials = 'omit'`.
- `CookieSessionAdapter`: login with user name, password and TOTP (`POST /api/v1/session/login`). The master sets the
  session cookie `__Host-swb_session` (`HttpOnly; Secure; SameSite=Strict`), which JavaScript cannot read. Only the CSRF
  token is kept in memory and sent as `X-CSRF-Token` on writes (`credentials = 'same-origin'`). After a reload, `restore()`
  resumes the session through `GET /api/v1/me`. A session ends after 30 minutes without activity or after 8 hours.
- `MultiAuthAdapter` (`src/auth/adapter.ts`, used by `src/main.tsx`): the login page offers both paths. A token and a
  cookie are never sent together; the master refuses that with 400.

The first administrator is created on the command line: `swarmblock-master api-token create -name NAME -ttl DURATION`
prints an API token once; with it, `swarmblockctl user create` (`--name`, `--role`, `--scope`, `--password-file`) creates
panel users. `swarmblockctl` also takes the token from a file (`--token-file`) or stdin (`--token-stdin`). The page
"Benutzer" (Users) manages the same users. OIDC login for the panel is not built.

## Pages

Routes and the minimum role each page needs (`src/App.tsx`, `src/components/Layout.tsx`). The master checks the role
and the scope again for every request.

| Page | Route | Minimum role | Content |
|---|---|---|---|
| Übersicht (dashboard) | `/` | any signed-in user | status of zones, clients and decisions |
| Zonen | `/zones` | scope of the zone | zones, zone dry run, creation; policy editor as a form and JSON (`src/pages/PolicyEditor.tsx`) |
| Clients | `/clients` | scope of the zone | approve (`pending` to `active`), protect address, suspend, unsuspend, remove, client dry run |
| Enrollment | `/enrollment` | operator | enrollment tokens for clients and bouncers |
| Decisions | `/decisions` | any signed-in user | filter, paging, manual block and allow, remove |
| Allowlists | `/allowlists` | operator | global and zone allowlists; known services with confirmation of pending changes (admin) |
| Peers | `/peers` | viewer (master-wide) | import with a fingerprint check, edit, enable, disable, withdraw, remove |
| Community | `/community` | viewer (master-wide) | community candidates, community decisions, disputes |
| Access-Accounts | `/access` | viewer (master-wide) | accounts, keys, open tokens, statistics; actions for admins |
| API-Tokens | `/api-tokens` | admin (master-wide) | create (shown once) and revoke |
| Benutzer (users) | `/users` | admin (master-wide) | users, roles, scopes, disable, TOTP reset |
| Audit | `/audit` | admin | audit log with server-side filters |
| Master-Dry-Run | `/dry-run` | viewer (master-wide) | master dry run with its current state and deadline |

The Peers, Community and Access-Accounts pages call `/api/v1/peers`, `/api/v1/community/...` and `/api/v1/access/...`.
The admin API does not serve these routes yet (see [STATUS](../docs/en/STATUS.md)), so the pages show an error with a
running master.

## Design tokens and shared components

`src/styles.css` holds every token as a custom property:

- `--c-*`: colors. The light palette is the default; `prefers-color-scheme: dark` switches to the dark palette.
- `--s-*`: spacing on a 4 px grid. `--r-*`: radius. `--ease` and `--dur`: motion.
- `--c-accent` (teal) is reserved for the primary action, the focus ring, the selection mark and the time lines.

Shared components:

- `src/components/common.tsx`: `PageHeader`, `Time` (date without seconds, exact value in `title`), `ConfirmButton`,
  `Notice`, `ErrorView`, `Loading`, `Pager`, `SecretOnce` (shows a one-time secret), `DryRunForm`, `Field`, `RequirePerm`.
- `src/components/TimeLeft.tsx`: remaining time with a 2 px share line, for blocks and tokens.
- `src/lib/dashboard.ts`: timeline and signal data as pure functions.

The panel is served under a strict content security policy with `style-src 'self'`. Do not add inline `<style>` elements
or `style` attributes; dynamic lengths use SVG attributes or `<progress>`.

## Field names of the API

The JSON of the admin API uses snake_case, as the typed client in `src/api/types.ts` shows. Times are Unix milliseconds
with the suffix `_ms` (for example `expires_at_ms`, `until_ms`, `dry_run_until_ms`); durations are seconds with the
suffix `_secs` (for example `ttl_secs`, `idle_timeout_secs`). Identifiers are strings. Requests for dry-run switches send
`enabled` and `until_ms` (optional). The request routes and bodies are in `src/api/endpoints.ts` and in the route table
`internal/master/api/routes.go`.

## Delivery by the master

With `admin_panel_dir = "/path/to/web/dist"` in `master.toml`, the admin listener serves the panel under `/`. Only `GET`
and `HEAD` are served; dotfiles are never served. A path without extension that does not exist returns `index.html`, the
single-page fallback. Assets are cached for a year; `index.html` and the API are not cached. The listener sends the
security headers: content security policy, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
`Strict-Transport-Security` and `Cross-Origin-Opener-Policy: same-origin`.

The origin of the panel (`https://host:port` of the admin listener) must be listed in `admin_allowed_origins`; otherwise
the master refuses login and write requests with 403.

## Delivery behind a reverse proxy

The panel and the API must have **the same origin**: write requests check the `Origin` header against
`admin_allowed_origins`, and there are no CORS grants. The proxy serves `dist/` and forwards `/api/v1` to the admin
listener of the master (TLS 1.3 with X25519MLKEM768, certificate from `admin_cert_file`, checked against the CA that issued it). In the master:

```toml
admin_trusted_proxies  = ["10.0.0.5/32"]               # address of the proxy; used for the real client IP
admin_allowed_origins  = ["https://panel.example.org"] # exactly the origin of the panel
```

The client IP comes from `X-Forwarded-For` only if the connection comes from an address in `admin_trusted_proxies`; the
header is read from right to left (`internal/master/api/source.go`).

The content security policy of the panel is `default-src 'self'; script-src 'self'; style-src 'self'` (no inline script or
style, no external resources). ESLint forbids `dangerouslySetInnerHTML`. The proxy adds the other headers.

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
        proxy_ssl_trusted_certificate /etc/nginx/admin-ca.pem;  # CA of admin_cert_file
        proxy_ssl_verify on;
        proxy_ssl_name master.internal;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    location / { try_files $uri /index.html; }
}
```

The master adds `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` to API responses itself. The other
headers (content security policy, HSTS, frame options) come from the proxy.

## Known gaps

- No OIDC login for the panel (ADR-0015).
- The Peers, Community and Access-Accounts pages need admin routes that are not served yet (see above).
- The charts for the statistics are not built: there is no chart library in `package.json`; the planned library is
  `recharts`.
- The end-to-end tests with Playwright are planned; the tests are unit tests with Vitest.
