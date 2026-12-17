# Signed monitor aggregate memory v1 (`brine.agent.metrics.aggregate/1`)

A read-only, signed JSON view of the immutable [`metricsmodel.Snapshot`](../internal/metricsmodel/model.go) for the HTTPS agent. It is separate from the [Prometheus scrape contract](prometheus-v1-contract-proposal.md) (own listener and credential, not implemented; it shares only the snapshot semantics) and from the per-container [`container-memory-v1`](monitor-container-memory.md) and [`container-metrics-v1`](monitor-container-metrics.md) routes, which are unchanged. Brine consumes it ([Brine #185](https://github.com/umayr/brine/issues/185)); [Dill #150](https://github.com/umayr/dill/issues/150) tracks the transport.

## Status

- **Implemented:** both routes, request validation, signing, admission and cadence, response projection, the HTTPS monitor-only dispatch, and the native Linux Docker acquisition (`internal/metricsdocker` behind `internal/metricscollect`), enabled only by the host-local `--monitor-aggregate-metrics` flag (default off; see [host-agent-https.md](host-agent-https.md#signed-aggregate-memory-opt-in)).
- **Tested without a real daemon:** every test uses synthetic snapshots, a fake Docker API on a Unix socket and a fake `/proc`. CI's Linux jobs additionally exercise the real SO_PEERCRED call, but no job runs the agent against a real `dockerd` with these routes. **Native qualification has not been run:** dockerd-side cost, one-shot stats latency against the 250 ms per-call and 1 s acquisition ceilings, source freshness under churn and the locality proof on a real host are unmeasured. The ceilings are unchanged until a measurement shows one-shot stats cannot fit.
- Routes exist only when the flag is set, the proof below succeeds at startup, and the backend is on the authenticated HTTPS transport (`Config.AuthenticatedTransport`; `hostagent.New` refuses a backend without it, so the Unix listener can never serve them). Podman and proxied daemons are never enabled.

## Native acquisition

One Unix connection to the enrolled socket serves a whole acquisition; there is no redial, and losing the connection is a lost binding (409). Every operation is gated by the collector's call and byte budget: at most 24 upstream calls (1 binding, 1 host, 2 lists, up to 20 samples; the earlier trial figure was 23 without the final list).

1. **Binding.** `GET /info` must return the enrolled daemon ID. The `Api-Version` header must be at least 1.41, otherwise the owned-memory sum is unsupported (count and host only).
2. **Locality.** SO_PEERCRED on that connection gives the daemon's PID; `/proc/<pid>/exe` must resolve to a file named `dockerd` and `/proc/<pid>/ns/mnt` and `/ns/pid` must equal the agent's own. Otherwise the host pair is withheld. Reading those links needs root or `CAP_SYS_PTRACE`.
3. **Host.** One open, read and close of `/proc/meminfo`, same read for both fields.
4. **Inventory.** `GET /containers/json?all=1` filtered to `dill.managed=true`, at most 100 rows (more is not exhaustive: no count). Dill-owned means labels `dill.managed=true`, `dill.stack` and `dill.service`. `running` is running; `created`, `exited` and `dead` are stopped; any other state makes the inventory ambiguous (no count). The covered population is exactly the labeled containers, which is what "exhaustive" means here. Identity is the full 64-hex container ID.
5. **Samples.** For each eligible container, `GET /containers/{id}/stats?stream=false&one-shot=true`, only `memory_stats.usage` is used. The reply must echo the same ID and its `read` time must fall inside the acquisition window (Docker and agent share a host and clock). No per-sample inspect.
6. **Final re-list.** After sampling, the inventory is listed again. If the eligible set (running Dill-owned IDs) is unchanged the sum stands. If it changed but both lists agree on its size, the sum is withheld and the count kept. If the sizes differ, or the second list fails or is invalid, both are withheld. A container that restarted but kept its ID is still a valid current reading of that ID; the contract does not claim to detect restarts.

If the eligible set exceeds 20, or does not fit the remaining call budget with one call reserved for the final list (a source that spends extra calls on binding leaves less), no sample starts and the count stays.

## Authority

- Entitlement is the **existing monitor credential** of that target, and only when the target host explicitly enables metrics with a host-local setting (default off). There is no new metrics credential. Deploy credentials (with any grants), any scrape bearer and unknown credentials never gain access. There is no credential substitution or fallback.
- The session proof (`POST /v1/session`, `brine-agent-session/1`) is unchanged and authenticates the agent, not the caller. Brine verifies a fresh session first, retains its epoch and uses the enrolled origin, TLS pin, signing key and generation. Brine enforces its own operator/viewer authorization to the target.
- Activation is fixed for the process lifetime. Disabling takes effect by restart, which produces a new epoch.
- `GET /v1/capabilities` never lists this feature. Released Brine rejects more than 32 monitor plus grant entries, and an all-grants agent already lists 32. Discovery is only `POST /v1/monitor/capabilities`.

## Routes

Both are `POST`, exact literal paths, HTTPS only, after bearer authentication:

| Operation | Path | Request body | Signed `data` on 200 |
|---|---|---|---|
| Discover | `/v1/monitor/capabilities` | `{}` | `{"capabilities":["brine.agent.metrics.aggregate/1"]}` |
| Sample | `/v1/monitor/metrics` | `{"capability":"brine.agent.metrics.aggregate/1"}` | object below |

Check order: TLS and one valid bearer (401); the route exists, which requires the backend (404, for any credential, so a deploy credential cannot learn whether the host opted in); monitor role (403 with plain-text `forbidden`); then the extension checks: valid `X-Request-Id`, request target, header budget, binding, epoch, content headers and framing, body size, body syntax and shape, capability. Nothing collects before every check passes and admission succeeds.

Requests need exactly one each of `X-Request-Id` (32 lowercase hex; freshness is the client's job, the agent keeps no replay cache and relies on the cadence limit), `X-Brine-Binding` (canonical decimal generation, exactly the enrolled value), `X-Agent-Epoch` (the verified session epoch) and `Content-Type: application/json` (no parameters). Duplicates and comma-folded values are rejected. The request target must equal the literal path: any query (even `?`), fragment, encoded path, absolute-form target or trailing slash is refused. Content-Encoding, trailers, chunked and unknown-length bodies are refused. The body is at most 512 bytes of valid UTF-8 JSON with no backslash at all (escapes are refused, so accepted bytes are canonical), no duplicate keys, no trailing values, depth at most 4, no nulls, exact case-sensitive keys and the right scalar types; insignificant whitespace is allowed. A well-formed capability identifier is 1-64 characters of `[a-z0-9./-]`; any other well-formed identifier is `501 UNSUPPORTED`.

### Responses

Success: `200`, `application/json`, `Cache-Control: no-store`, fixed `Content-Length`, no compression, one JSON object `{"version":"brine.agent.read/1","requestId":<echo>,"data":...}` followed by `\n` (at most 4 KiB), and the detached header `X-Dill-Monitor-Signature`: unpadded base64url of 64 Ed25519 bytes by the enrolled agent key over:

1. `brine-agent-monitor-response/1` and a NUL byte.
2. Length-prefixed (uint32 big-endian) UTF-8 strings: `POST`, literal path, request ID, agent ID (lowercase SHA-256 hex of the public key), engine UUID.
3. The generation as uint64 big-endian.
4. The length-prefixed epoch, then the 32 raw bytes of SHA-256 of the exact response body bytes including the final newline.

Only 200 responses are signed. Errors are unsigned: `{"version":"brine.agent.read/1","requestId":<echo or "">,"error":{"code":...}}\n`, `no-store`, with exactly these pairs and no message, hint or engine text:

| Status | Code | When |
|---|---|---|
| 400 | `INVALID_REQUEST` | Any shape, header, framing, target or ID violation. The echo is `""` unless the ID itself was valid. |
| 403 | `EPOCH_MISMATCH` | Missing, duplicate or stale epoch. |
| 409 | `BINDING_CHANGED` | Missing, duplicate or wrong `X-Brine-Binding`, or the live daemon no longer matches the enrollment. |
| 413 | `LIMIT_EXCEEDED` | Body over 512 bytes. |
| 431 | `LIMIT_EXCEEDED` | Request header budget over 8 KiB. |
| 501 | `UNSUPPORTED` | Well-formed but unknown capability identifier. |
| 429 | `BUSY` | Another extension request is in flight, or cadence refuses the start. |
| 503 | `OBSERVATION_UNAVAILABLE` | No usable snapshot, or a failed or late acquisition. |

The outer dispatcher's 401, 403 (plain `forbidden`) and 404 are not extension envelopes and must not be decoded as one.

### Sample `data`

| Field | Presence and value |
|---|---|
| `capability` | Always `brine.agent.metrics.aggregate/1`. |
| `coverage` | `complete` if both families are present, else `partial`. |
| `hostMemoryComplete` | `true` iff both host fields are present. |
| `ownedMemoryComplete` | `true` iff `ownedMemoryUsageBytes` is present. |
| `hostMemoryTotalBytes`, `hostMemoryAvailableBytes` | Both or neither. One same-read native pair, kB times 1024 checked, positive total, available at most total. Available is an estimate, not free bytes. |
| `ownedRunningContainers` | Optional count of running Dill-owned containers on the enrolled daemon across stacks, from one exhaustive inventory. Absent when the inventory is ambiguous. |
| `ownedMemoryUsageBytes` | Optional sum of raw Docker `memory_stats.usage` (not working set or unique resident memory) over exactly the counted set. Absent for an empty set and whenever any reading is missing or unlinked to its inventoried incarnation. |

Field order is the table order. Numbers are exact JSON integers in `[0, 9007199254740991]`; omitted means unknown or not applicable (no `null`, no sentinel zero). A verified empty inventory has count `0` and no sum. Measured zero needs a nonempty, fully measured set. Only a usable snapshot (host pair or complete sum) is a 200; a count alone is `503 OBSERVATION_UNAVAILABLE`. Examples: [examples.json](testdata/brine-monitor-aggregate-v1/examples.json), reproduced by the tests. Frozen cross-language vectors: `internal/hostagent/testdata/aggregate-signing-candidate-kat.json`.

Freshness: the agent publishes no timestamp. Every value comes from one request-contained acquisition window, so Brine bounds a reading's age by its own monotonic `now - requestStart`. It treats a reading as current only below 5 s (exclusive), accepts a reply only within 2 s of its request start, and clears live values at expiry or on any failed newer poll.

## Admission, cadence and bounds

- One extension request per agent at a time, discovery included, held through delivery. No queue: a second request is `429 BUSY`.
- Sample starts are at least 5 s apart (monotonic, start to start). An admitted attempt, even a failed one, moves the marker. A request refused by cadence, by the single slot or by a busy backend (`metricscollect.ErrBusy`) does not. Discovery is limited to one per second, performs no collection and does not consume the sample cadence.
- One absolute 2 s deadline from handler start covers reading the request, admission and collection (`context.WithDeadline`). The handler waits for the backend only until that deadline: a backend that ignores cancellation cannot hold the request or the slot, and its late result is discarded. The stray call finishes in the background under the collector's own admission and call budget, so a new sample meanwhile gets `BUSY` from the collector. 250 ms delivery write deadline.
- At most 512 request body bytes, 4 KiB response, 8 KiB header budget (field name plus value plus 4 per occurrence, including `Host`). The header budget is measured after Go's HTTP/1 parser, whose own limit for the listener is 16 KiB, so the 8 KiB figure is enforced by the handler.
- Acquisition ceilings belong to `internal/metricscollect` (1 s, 250 ms per call, 100 candidates, 20 samples, 4 MiB, 24 upstream calls) and are unproven on a native host. A lost binding surfaces from the collector as `ErrDaemonUnverified` and becomes `409`.
- Backend errors map to `BUSY` (`ErrBusy`), `BINDING_CHANGED` (`ErrDaemonUnverified`, `ErrMemoryBinding`) and `OBSERVATION_UNAVAILABLE` (everything else). The Prometheus listener is not wired; when it is, both readers must share this agent's one collector and admission slot, so either can win the next 5 s slot.

## Client handling (Brine)

| Result | Handling |
|---|---|
| 401, outer 403 | Retire metrics for the target, stop automatic attempts for operator review, no alternative credential. |
| 403 `EPOCH_MISMATCH` | Retire; after backoff re-verify the session, then rediscover before any sample. |
| 404, 501 | Clear capability and live data, report unsupported (never empty). No older-path or version fallback. |
| 400, 413, 431 | Clear live values and stop automatic attempts for review. |
| 409 | Retire and stop for the operator. Never accept a changed identity. |
| 429, 503 | Clear live values, report a gap, keep session and discovery, retry once after local backoff (5, 10, 20, 40, then 60 s; `Retry-After` is not used). |
| Transport timeout | Clear live values and defer. TLS trust error, bad proof, malformed or over-limit reply, unexpected status: retire and stop. |

A client treats capability absence, 404 or 501 as unsupported, never as zero. Brine accepts a reply only with exactly one valid signature over the exact bytes, checked against the enrolled key and its own outstanding request tuple before parsing. Late, duplicate or superseded replies never update state.

## What this does not guarantee

- A snapshot is not an atomic engine inventory, workload health, or a deploy or recovery outcome. Host values show capacity; count and sum show workload size.
- The signature is not a caller grant or a portable attestation of locality or measurement age.
- Agent limits do not prove dockerd work is bounded or canceled. Daemon-side cost, source freshness under churn and procfs locality are not qualified on a native host.
- Dill keeps no history, persistence, cache or backfill.
