# ADR-0018: Observability and optional web panel

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Operators need logs, traces, metrics and alarms for the master, clients and bouncers, plus statistics on IPs and sources. The question is which observability stack is used and how a web UI relates to the master, which must keep working without it.

## Decision Drivers

* Structured logs with correlation per span
* Lightweight metrics, without IP addresses as metric labels
* Metrics and dry-run status must not be exposed in an openly reachable network
* Statistics aggregation must not happen in the browser
* The master must work fully without the web panel

## Considered Options

* "Optional separate web panel (React + TypeScript, Vite) in addition to CLI, REST API and Grafana" (chosen)
* "Aggregation of statistics in the browser"
* "echarts instead of recharts for charts" (named in the docs as the alternative chart library)

## Decision Outcome

Chosen option: "Optional separate web panel in addition to CLI, REST API and Grafana", because it gives operators a UI without making the master depend on it, and because all data flows through the same REST endpoints that the CLI uses. Concretely:

* **Logs:** `tracing` with `tracing-subscriber` in JSON format.
* **Traces:** `tracing-opentelemetry`, `opentelemetry` and `opentelemetry-otlp`, exported via OTLP. Tonic interceptors propagate trace context.
* **Metrics:** `metrics` with `metrics-exporter-prometheus`, served at `/metrics` on its own listener, by default only on loopback or the management network, optionally with mTLS or token authentication. No IP addresses as metric labels; only counters per client, zone and reason.
* **Alarms and counters:** metric and alarm for "dry run active", and counter "would block" (see ADR-0017).
* **Dashboards:** Grafana, with configuration stored as files in the repository for metrics.
* **Web panel:** separate frontend, not part of the master binary, deployed as static files (Vite build). React with TypeScript, `@tanstack/react-query`, `react-router`, `recharts` (alternatively `echarts`), `openapi-typescript` with `openapi-fetch` generating the client from the `utoipa` OpenAPI specification.
* **Communication:** exclusively via the REST admin API. Aggregation happens server-side, not in the browser.
* **Panel hardening:** strict Content-Security-Policy delivered by the reverse proxy; peer, community and client strings are rendered only as text.

### Consequences

* Good, because logs are structured and correlated per span, and traces are exported via OTLP
* Good, because metrics carry no IP addresses as labels
* Good, because the master works fully without the panel; everything in the panel is also available via REST API and CLI
* Good, because panel, CLI and REST API use the same endpoints for statistics
* Good, because statistics aggregation runs server-side
* Neutral, because dry-run status and rejection counters must not be exposed in an openly reachable network
* Neutral, because cross-site operation of the panel is not supported; panel and API are recommended under the same origin via a reverse proxy

### Confirmation

Frontend tests use `vitest` (unit) and Playwright `@playwright/test` (E2E), and linting uses `eslint` (TECH_STACK.md §2.9, §2.11). Statistics for IPs and sources are shown in the panel, and dry-run statistics are shown per client, bouncer, zone and master (TECH_STACK.md §2.11).

## Pros and Cons of the Options

### Optional separate web panel in addition to CLI, REST API and Grafana

Chosen option as described above.

* Good, because the master runs without the panel
* Good, because the panel uses the same REST endpoints as the CLI
* Good, because Grafana covers standard metrics dashboards
* Bad, because the panel needs its own deployment (static files on a web server or reverse proxy) with a strict CSP delivered by the reverse proxy

### Aggregation of statistics in the browser

The docs explicitly reject this option: aggregation is not done in the browser, but server-side (periodically condensed tables).

_No pros and cons documented._

### echarts instead of recharts for charts

Named in the docs as the alternative chart library for trends and top lists.

_No pros and cons documented._

## More Information

Sources:

* [TECH_STACK.md §2.7, §2.11, §8 no. 14](../en/TECH_STACK.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs:

* ADR-0007: gRPC data path, REST admin API and signed blocklist distribution
* ADR-0015: Admin authentication and role-based authorization
* ADR-0017: Dry-run mode for clients, bouncers, zones and master

## Amendment (2026-12-22, Go rewrite)

The Go version logs with `log/slog` and writes the Prometheus text format itself, without a client library (see [ADR-0029](0029-dependencies-and-storage-for-go.md)). The metrics endpoint, the audit log and the panel stay as decided here. OpenTelemetry traces and Grafana dashboards stay in the plan.
