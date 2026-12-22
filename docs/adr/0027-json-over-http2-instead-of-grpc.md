# ADR-0027: JSON over HTTP/2 instead of gRPC

Date: 2026-12-22

## Status

accepted

Amends [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md) in the data path only.

## Context and Problem Statement

[ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md) uses gRPC with Protobuf for the data path between clients, bouncers and masters, and `Subscribe(from_version)` for the blocklist stream. The Go version ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)) has no gRPC and no Protobuf: they are dropped with the other large libraries ([ADR-0029](0029-dependencies-and-storage-for-go.md)).

Question: which wire format and which exchange pattern does the data path use without gRPC?

## Decision Drivers

* Standard library first: `net/http` provides HTTP/2 over TLS
* Signed data must be verifiable as it was sent, without a canonical form
* A lost connection or a lost message must not lose or repeat data
* Messages are readable with standard tools (`curl`, `jq`)

## Considered Options

* "gRPC with Protobuf" (the state of [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md))
* "JSON over HTTP/2 with `net/http`" (chosen)
* "WebSocket"

## Decision Outcome

Chosen option: "JSON over HTTP/2 with `net/http`", because it needs no library beyond the standard library, and the signed payloads can be the JSON bytes as they were sent. Concretely:

* All own paths are `net/http` handlers with JSON bodies. Each handler limits the body with `http.MaxBytesReader` before decoding ([ADR-0021](0021-size-and-count-limits-before-decoding-and-expensive-work.md)).
* The blocklist is a long-lived HTTP response with one JSON message per line.
* A signed payload is the raw JSON bytes. The signature covers the context, a zero byte and the payload bytes ([ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)), so no canonical JSON form is needed.
* Masters exchange messages by cursor. The receiver asks for the messages after its cursor and stores the new cursor only after it has processed them. Losses, sequence numbers and replay windows are therefore not needed. The side that dials also posts its own messages to the other side.
* This replaces `Subscribe(from_version)`, gRPC server streaming and Protobuf of [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md). The REST admin API, the signed lists and the rollback protection of [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md) stay.

* **No separate pull fallback.** The list stream is an ordinary HTTPS response, so the pull fallback of ADR-0007 for clients is dropped; a client that loses the stream reconnects with its last version. The pull endpoint of the remote bouncer for its own consumers stays.

* **No generated OpenAPI document.** The admin API registers its routes from one table (method, path, role, body limit), and the documentation describes the endpoints. A generator would be a further dependency for a document that nothing in the project reads.

### Consequences

* Good, because no gRPC, Protobuf or code generation is needed
* Good, because a message can be stored and checked as the bytes that were signed
* Good, because a reconnect continues from the stored cursor, and a message is processed once it has been stored
* Bad, because JSON messages are larger than Protobuf messages: binary fields are base64 and field names are repeated. Estimate, not measured: a snapshot with 30,000 blocks is about 10 MB
* Bad, because the cursor logic is our own code and has to be tested in each direction

### Confirmation

* Planned with the implementation: a reconnect after a lost message delivers it again; a cursor is stored only after the message is processed; an oversized body is refused before decoding ([ADR-0021](0021-size-and-count-limits-before-decoding-and-expensive-work.md))

## Pros and Cons of the Options

### gRPC with Protobuf

* Good, because smaller messages and generated code
* Bad, because it needs `grpc` and `protobuf` in Go, which are not in the allowed list ([ADR-0029](0029-dependencies-and-storage-for-go.md))

### JSON over HTTP/2 with `net/http` (chosen)

* Good, because only the standard library is needed
* Good, because the signed bytes are the payload
* Bad, because messages are larger

### WebSocket

* Good, because a bidirectional connection on one socket
* Bad, because it needs a framing and a library or a hand-written framing layer; the cursor exchange does not need bidirectional frames

## More Information

* Amends [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md) (data path only).
* Related: [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md), [ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md), [ADR-0029](0029-dependencies-and-storage-for-go.md)
