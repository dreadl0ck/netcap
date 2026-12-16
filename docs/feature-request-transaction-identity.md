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

- [ ] HTTP/1.1 pipelining, interim responses and HTTP/2 multiplexing preserve request boundaries. Reusing an `HTTP2StreamID` on another connection never joins the exchanges.
- [ ] A proxy fixture with concurrent requests, connection pooling and retries produces exactly one group per inbound request. Every attempt remains individually inspectable.
- [ ] With one leg missing, duplicate headers, conflicting mappings or a capture gap, no unrelated exchanges merge. Report unresolved and ambiguous counts separately.
- [ ] File rotation and repeated snapshots preserve known references. A new producer run cannot inherit old links. Late evidence does not change what was available at an earlier decision.
- [ ] Old audits remain readable. Round-trip new records through the native reader and JSON export. Verify that link state is bounded and eviction leaves records unlinked rather than silently dropping them.

Validate against independent proxy logs or publisher mappings. Report correct, incorrect and missed links, then compare distinct transactions reached in five reviews per capture. Count a transaction once even when both legs rank in the top five.
