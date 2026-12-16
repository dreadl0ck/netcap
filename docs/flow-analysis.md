# Flow analysis

Packet-derived `Connection` records and router-exported flow data (NetFlow, IPFIX, sFlow) are different inputs with different queries. Use `investigate flows` for the first and `collect-flows` plus `exported-flows` for the second.

## Rank Connection observations

This ranks the top talkers in a subnet from a capture:

```sh
net investigate flows -read analysis/Connection.ncap.gz \
  -start-ns "$START_NS" -end-ns "$END_NS" \
  -filter 'InSubnet(SrcIP, "192.168.1.0/24")' -group-by srcIP
```

`START_NS` and `END_NS` are inclusive UTC nanosecond integers that you choose for your capture. Query groups include endpoints, pairs, ports and protocol. You can sort by bytes, packets, peers, duration and rate. Run `investigate flows -h` for limits and selectors.

| Field/control                       | Meaning                                                                     |
| ----------------------------------- | --------------------------------------------------------------------------- |
| `ObservationID`, `SnapshotSequence` | Reconcile cumulative Connection snapshots                                   |
| `-window-mode overlap`              | Include whole observations that overlap the window                          |
| `contained`, `start`, `end`         | Other ways to select observations by interval                               |
| `-bucket-ns`                        | Optional bins with traffic spread evenly across them, not per-packet timing |
| Rate                                | Bytes divided by the summed observation durations, not the window length    |

Connection files with repeated tuples and no snapshot fields are ambiguous. The reader doesn't guess at deduplication or invent session counts.

Defaults limit frame size, decoded input, records, groups and query time. A query that exceeds a limit fails. `/api/flows/query` uses the same engine.

## Offline Connection snapshots

Use `net capture -read trace.pcap -connection-snapshot-interval 2s` for capture-time checkpoints or `-connection-snapshot-packets 10000` for packet-count checkpoints. Choose one schedule and enable the Connection decoder. Both default to zero (final-only).

The first timestamp anchors the intervals. A packet at or beyond a boundary enters the next interval. Late packets never rewind the clock. Each packet-count checkpoint includes the Nth admitted packet. Only changed observations emit at checkpoints; teardown emits a final cumulative record even when counters did not change.

`Connection.Checkpoint` records the input ordinal, tuple generation, reason and final flag. Use `SnapshotAtNS` and `WatermarkNS` only when `HasWatermark` is true. `Final` marks teardown; check capture health separately for partial input. Reconcile by `ObservationID` and `SnapshotSequence` before summing bytes.

## Lifecycle, timing and duration

`Established` only means both sides sent packets and the flow carried payload. Read the handshake from `Connection.Lifecycle`. Every snapshot names `SrcIP` as the client. `DirectionSource` says whether a SYN, a SYN-ACK or only the first packet decided this. `DirectionChanges` counts endpoint swaps, so compare it between snapshots before computing directional deltas.

| Field | Meaning |
| --- | --- |
| `SYNObserved`, `SYNACKObserved`, `HandshakeACKObserved`, `HandshakeComplete` | Handshake packets; complete needs all three in capture-time order |
| `Midstream` | TCP without an observed SYN or SYN-ACK |
| `ClientFIN`, `ServerFIN`, `ClientRST`, `ServerRST` | Close evidence per side |
| `SequenceRegressions`, `SequenceGapBytes` | Retransmission or reordering, and bytes skipped; the two causes are not separated |
| `LatePackets` | Packets admitted after a later capture time |

`Connection.Timing` is in every build. The JA4L fields stay empty without the `ja4plus` tag. Each interval has a state: `measured`, `pending`, `missing-peer` (the observation closed unanswered), `midstream`, `unobserved`, `not-tcp`, `invalid-clock` or, for `MaxIdle` with late packets, `approximate`. A zero value is a measurement only when the state is `measured`. The ServerHello time is the first segment starting with a TLS handshake record of type 2.

`Duration` runs from the first to the last packet. `Activity.ProductiveDurationNS` follows `zeek-closed-v1`: packets after both FINs, or over 5 s after the first RST, are excluded. Zeek 9.0.2 matched it within 1 µs on 237 of 238, 208 of 211 and 70 of 93 TCP connections in three test captures. In 22 of the 27 mismatches, Zeek had split an observation that Netcap keeps whole, after its reset or attempt timeouts. `TerminationReason` is `rst`, `fin`, `half-closed`, `new-syn` or `open`.

## Packet prefixes

`-connection-prefix 30` adds `Connection.Prefix`: the first N packets (at most 64) of each observation, in admission order. Each packet carries its direction, wire and payload bytes, gap, TCP flags and input ordinal. `Length` is below `Horizon` for short flows. A late packet has a negative gap and is counted in `LatePackets`. Directions flip with `DirectionChanges`, so read them from the same snapshot as `SrcIP`. On the 2017-09-19 exercise capture, all 335 prefixes matched TShark's frame order, lengths and directions.

## Streaming statistics

`-connection-statistics` adds `Connection.Statistics` with constant memory per observation. Per direction it records packets, payload packets, payloads under 64 bytes, and the minimum, maximum, mean and `M2` of wire sizes and within-direction gaps. Variance is `M2 / (n - 1)`. It also counts direction switches, bursts (same-direction runs), the longest burst and gaps of 1 s or more. Late packets are counted and kept out of gaps. On the 2017-09-19 exercise capture, all 335 observations matched a TShark recomputation of per-direction sizes and switches. Feature transformations belong in the consumer.

## Numerical profile

`net capture -read trace.pcap -include Connection -observation-profile numerical -connection-prefix 30 -connection-statistics` writes Connection records for sharing. Only allowlisted fields are copied, so a new field stays out until it is classified. IP addresses, Community IDs and observation IDs become `anon:` pseudonyms keyed by a random per-run key that is never written. They link records within one run, not across runs. MACs, SNI, DNS names, GeoIP, encapsulation, Tor and JA4 fields are removed. The profile turns off network detection, flow exports, TCP reassembly and `Hosts.json`, and it rejects other decoders, payloads, packet retention, metrics, Elastic and unknown-packet pcaps. On three test captures, no output or log file contained any of their 8,128 addresses, MACs, server names, hosts, DNS names or URIs. Ports, timing and sizes are kept, and those can still identify a service.

## Collect flow exports

```sh
mkdir flow-input
net investigate collect-flows -listen 127.0.0.1:2055 -out flow-input -duration 1m
```

This opens a UDP receiver for exporters you have configured to send to it. It does not capture arbitrary traffic and does not configure routers. NetFlow v5/v9, IPFIX and sFlow v5 observations, raw datagrams and issue events are written to `FlowExports.jsonl`. The finalized health file records its hash.

An offline packet capture can also decode flow exports with `-flow-exports` on the export ports (default `2055,4739,6343,9995,9996`). Existing flow-export files are refused.

## Query an exporter/domain

```sh
net investigate exported-flows -read flow-input/FlowExports.jsonl \
  -exporter 192.168.1.1:50000 -format netflow-v9 -domain 7 \
  -start-ns "$START_NS" -end-ns "$END_NS" -time-basis receive
```

Use the exporter, domain, format and time bounds from your own data.

| Topic                           | How it is handled                                                     |
| ------------------------------- | --------------------------------------------------------------------- |
| Templates                       | Kept per exporter, collector and domain. They are capped and expire   |
| Sampling                        | Reported counts are kept. Sampling settings are not expanded or mixed |
| `flow` time                     | Needs exported start and end times                                    |
| `receive` time                  | When the datagram was received. sFlow has no flow start or end        |
| Missing templates/sequence gaps | Recorded as issue events and partial health                           |
| Incomplete/cumulative counters  | Excluded from ranking, and the exclusions are counted                 |

Flow exports carry no packet payloads. Use [packet evidence](evidence.md) when you need the bytes, and record the exporter and sampling settings in any report.
