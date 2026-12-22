# ADR-0021: Size and count limits apply before decoding and before expensive work

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

Clients call the master's `Heartbeat` RPC regularly. A heartbeat may carry an optional enforcer report, a message with a repeated field that is limited to 20 cases (`MAX_REPORT_CASES` in `crates/swarmblock-master/src/enforcer_report.rs`).

The client gRPC service used one decoding limit for all of its calls: `max_push_bytes` plus 16 KiB, up to 16 MiB (`MasterState::max_message_len` in `crates/swarmblock-master/src/state.rs`, `max_push_bytes` in `crates/swarmblock-master/src/config.rs`). The master therefore decoded a heartbeat of up to that size before the case count check (`validate` in `enforcer_report.rs`) and before the per-client heartbeat rate limit (`authenticate` in `crates/swarmblock-master/src/service.rs`) ran. A client with a valid certificate could make the master allocate and decode about 25 MiB per request. The analysis is recorded in the module comment of `crates/swarmblock-master/src/heartbeat_limit.rs`.

It was found by a security review of the change before the first release.

The question is how size and count limits are placed in the request path, so that a limit protects the master before it does any work.

## Decision Drivers

* A client with a valid certificate must not be able to force large allocations or long decoding
* A rejected request must cost less than an accepted one
* Each RPC and peer message type has a limit that fits its purpose
* Rate and budget checks should run before expensive checks

## Considered Options

* "A byte limit per RPC before decoding, cheap checks before expensive ones" (chosen)
* "One shared decoding limit for all RPCs, with validation after decoding" (the state before the fix)
* "Rate limiting only, without a size limit"

## Decision Outcome

Chosen option: "A byte limit per RPC before decoding, cheap checks before expensive ones", because a rate limit bounds the number of requests but not the cost of one request, and a shared limit lets a single heartbeat cost as much as a bulk push. Concretely:

* Every RPC and every peer message has its own byte limit that fits its purpose, checked before decoding. The heartbeat limit is `MAX_HEARTBEAT_BODY_LEN` (16 KiB message plus the 5-byte gRPC prefix) in `crates/swarmblock-master/src/heartbeat_limit.rs`. It is applied by wrapping the client service in `serve_client` (`crates/swarmblock-master/src/serve.rs`). Other calls keep their own limits.
* An oversized request is refused with a gRPC status (`RESOURCE_EXHAUSTED`) without being decoded.
* Peer messages run their checks in cost order (`check_and_store` in `crates/swarmblock-master/src/peer/receive.rs`): status and receive mode, rate limit, size, key, structure and hop limit, replay, then the verification budget (`verify_limiter`), and only then the signature check.
* Counts are bounded on the wire: a repeated field has a maximum that the byte limit implies, and the explicit count check (`MAX_REPORT_CASES`) runs after decoding.

### Consequences

* Good, because a valid client certificate can no longer make the master decode a 16 MiB heartbeat
* Good, because an oversized peer message is counted as invalid and therefore weighs on its sender (ADR-0022)
* Bad, because every new RPC or message type needs its own limit constant and a test
* Bad, because a legitimate message above its specific limit is refused even if the general limit would accept it, so each limit needs documented margin
* Neutral, because the general limit `max_push_bytes` stays for the other calls

### Confirmation

* Tests in `crates/swarmblock-master/src/heartbeat_limit.rs`: `oversized_heartbeat_is_rejected_before_the_inner_service_runs` (the inner service is called zero times), `heartbeat_at_the_limit_reaches_the_inner_service_unchanged`, `other_methods_keep_the_larger_limit`
* Transport test `oversized_frame_aborts` in `crates/swarmblock-core/tests/transport.rs`
* Peer tests in `crates/swarmblock-master/tests/peering.rs`: `oversized_aggregate_batches_are_dropped_before_signature_check` and `chain_signatures_are_charged_to_the_verification_budget`
* Review checklist: a new RPC or message type needs (a) a named limit constant with its reason, (b) a test that an oversized body is refused before the inner service or the decoder runs, and (c) checks ordered from cheap to expensive.

## Pros and Cons of the Options

### A byte limit per RPC before decoding, cheap checks before expensive ones

Chosen option as described above.

* Good, because a request costs at most its own limit before it is refused
* Good, because each limit matches the purpose of its message
* Bad, because more constants and tests have to be kept in step with the protocol

### One shared decoding limit for all RPCs, with validation after decoding

* Good, because one constant and no per-RPC code
* Bad, because a heartbeat can cost as much as a bulk push, which is the failure this ADR records
* Bad, because validation after decoding means the case count is checked only after the work is done

### Rate limiting only, without a size limit

* Good, because the request count is bounded
* Bad, because a single request can still be arbitrarily large, so the rate limit does not bound memory

## More Information

Code references:

* `crates/swarmblock-master/src/heartbeat_limit.rs`: `HeartbeatSizeLimit`, `MAX_HEARTBEAT_MESSAGE_LEN`, `MAX_HEARTBEAT_BODY_LEN`
* `crates/swarmblock-master/src/serve.rs`: `serve_client` (wraps the client service with `HeartbeatSizeLimit::new`)
* `crates/swarmblock-master/src/enforcer_report.rs`: `MAX_REPORT_CASES`, `validate`
* `crates/swarmblock-master/src/service.rs`: `authenticate` (heartbeat rate limiter), `push_inner` (`max_push_bytes` check)
* `crates/swarmblock-master/src/state.rs`: `max_message_len`
* `crates/swarmblock-master/src/peer/receive.rs`: `check_and_store`, `verify_limiter`
* `crates/swarmblock-core/tests/transport.rs`: `oversized_frame_aborts`

Related ADRs:

* ADR-0007: gRPC data path, REST admin API and signed blocklist distribution
* ADR-0022: Penalties and block lifting only for data the actor is accountable for
