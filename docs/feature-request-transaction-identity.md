# Feature request: HTTP transaction IDs and verified proxy links

Give analysts one review item per HTTP request, with links to the client-facing exchange and every upstream attempt. Preserve each original audit record. **Group exchanges across connections only when a trusted producer can prove the forwarding relationship.**

## Why timing is insufficient

Matching isolated, overlapping HTTP streams recovered all 6,880 publisher-confirmed pairs in 60 [ADFR-IoTFlow](https://doi.org/10.5281/zenodo.24601995) captures (Nugroho et al., CC BY 4.0). Simulating concurrency on the last 12 captures changed the result:

| Replay condition | Result |
| --- | --- |
| Both legs visible | Recovered 5,402 of 32,640 pairs (16.6%) |
| 25% of streams dropped independently | 418 of 4,171 proposed links were wrong (10.0%) |
| Only client-facing legs visible | 2,341 false links |

Each of 20 trials per capture preserved the timing between legs and randomized transaction starts over an interval equal to the sum of transaction durations.

The [Connection snapshot key](flow-analysis.md#rank-connection-observations) identifies a cumulative observation. A keep-alive connection can carry many requests, and a proxy can forward one request over a different connection. Neither `CommunityID` nor a timestamp identifies that forwarding decision.

## Opt-in producer contract

`CaptureSequence` orders HTTP and Connection writer admissions within a single capture `RunID`. Only use an earlier HTTP record for a snapshot with matching scope and parent reference. Reject gaps and duplicate ordinals. Separate streams can reach disk or a live follower in a different order; consumers must also check receipt before use.

Use `net capture -http-exchange-ids` or `net proxy -http-exchange-ids` and inspect HTTP records with `net dump -read FILE -json`. The default leaves the new fields empty. Scope exchange keys by `(ProducerID, RunID, ExchangeID)` and individual records by `(ProducerID, RunID, CommitSequence)`. `AvailableAtNS` is wall time at HTTP writer admission, not a packet timestamp or a durable cross-stream acknowledgment. Order by sequence within the producer run only.

Capture assigns `ExchangeRole=observed` and carries the Connection generation when the decoder supplies a consistent reference. HTTP/1 interim responses and HTTP/2 stream updates reuse the exchange ID. A missing reference stays empty. `net proxy` emits an `inbound` record and `upstream` records for explicit `RoundTrip` calls, including 302 follow-ups (limit 10), transport and response-read failures. `TransportWrites` counts successful `WroteRequest` callbacks by emission time. Internal retries can raise this count without creating another exchange ID. Zero means no observed successful write; only backend evidence establishes receipt. The opt-in proxy stores the path without query in the new records. Treat these files as sensitive.

Only accept a forwarding link from an independently trusted proxy run with a prior inbound exchange and a unique one-based `AttemptIndex`. Reject conflicts and keep missing parents unresolved. Passive and proxy runs have independent namespaces.

## Proposed behavior

Start with the HTTP decoder and [net proxy](http-proxy.md). Add optional metadata to the [audit schema](../types/netcap.proto) and expose it in `net dump --json`.

| Proposed field | Contract |
| --- | --- |
| `ExchangeID` | Opaque, unique within a producer run. Assign one per HTTP exchange on one connection. Preserve it across partial and final records. |
| `ParentObservationID` | Reference the owning `Connection.ObservationID` in the same run and `NetworkScope` when known. Keep `SnapshotSequence` for identifying individual snapshots. |
| `ForwardedFrom` | Reference the client-facing exchange by producer, run and `ExchangeID` from each upstream attempt. Only the forwarding proxy or an explicitly trusted mapping may assert this link. |
| `LinkStatus`, `LinkSource` | Distinguish verified, unknown and ambiguous links and identify their source. Missing fields in older audits mean unknown. |

For example, if the proxy retries request `A` twice, upstream exchanges `B`, `C` and `D` each reference `A`. Show one expandable item with all three attempts. A second request on the same connection gets a fresh ID. A passive sensor observing overlapping streams without a verified mapping keeps them separate. Client-supplied headers, URLs, payloads and timing alone cannot establish identity.

Keep the event time separate from the time the link becomes available. A late proxy record can enrich a retrospective investigation without changing an earlier snapshot. DNS and TLS records can reuse `ParentObservationID` for connection context; sharing a connection does not assign them to a particular HTTP request.

## Acceptance criteria

`TransportWriteNS` records up to 64 write callbacks per explicit attempt, in elapsed nanoseconds (negative on failure). `TransportWriteOverflow` counts omitted callbacks. Backend receipts remain the independent delivery check.

- [x] `TestExchangeIdentity` verifies HTTP/1.1 pipelining, interim responses, HTTP/2 multiplexing and reuse of stream 1 on a second connection.
- [ ] `TestIdenticalPathsReverseCompletion` verified 16 concurrent requests with identical audited paths and client IDs. Check pooling and retries against the independent ledger; callback detail stops at 64 per attempt.
- [ ] With one leg missing, duplicate headers, conflicting mappings or a capture gap, no unrelated exchanges merge. Report unresolved and ambiguous counts separately.
- [ ] File rotation and repeated snapshots preserve known references. A new producer run cannot inherit old links. Late evidence does not change what was available at an earlier decision.
- [ ] Old audits remain readable. Round-trip new records through the native reader and JSON export. Verify that link state is bounded and eviction leaves records unlinked rather than silently dropping them.

Validate against independent proxy logs or publisher mappings. Report correct, incorrect and missed links, then compare distinct transactions reached in five reviews per capture. Count a transaction once even when both legs rank in the top five.
