# Workers and resource budgets

`net capture` runs `max(1, GOMAXPROCS)` workers by default. Use `-workers` to change that. Packets of one flow go to the same worker when a flow key exists; other packets use a fallback.

Offline captures are read in a single pass. Progress uses the input file byte offset against the file size, including gzip and pcapng. Capture files are buffered at 4 MiB. When the source sits on a high-latency mount such as WSL 9p/drvfs, `-stage-input` copies it to `-input-scratch-dir` (default: the OS temporary directory) before extraction and removes the copy afterwards. `-reassembly-debug` restores Info-level reassembly logs; errors stay at Warn without that flag.

```sh
net capture -read traffic.pcap -out four-workers -workers 4 -dpi=false
```

More workers do not always give more throughput. Disk, parsing, native analyzers, input order and aggregation can each be the bottleneck. Benchmark with identical input and options, and compare the output as well as elapsed time and memory.

| Budget/default                              | Scope                                                                                                                                      |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Packet buffer: 1,000 entries                | Per worker queue                                                                                                                           |
| Writer buffer: 64 KiB                       | Per decoder writer; not total process memory                                                                                               |
| Reassembly maximum buffered size: 10 MiB    | Per stream direction; zero means unlimited                                                                                                 |
| Out-of-order page pressure thresholds: zero | Per worker/connection; unlimited unless set                                                                                                |
| Retained TCP payload: 64 MiB                 | `-max-retained-tcp-bytes` limits resident reader payload, including backing-store materialization, across all workers; zero is unlimited; the capture default is 1 GiB, which degrades affected flows (exit 2) instead of aborting. |
| Retained reassembly pages: 32 MiB            | `-max-retained-reassembly-bytes` limits allocated TCP page payload and metadata across all workers; zero is unlimited. |
| TCP state: 64 MiB                           | `-max-retained-tcp-state-bytes` counts parser storage, backing-reader materialization and pool/connection credits; zero is unlimited. |
| Encoded capture state: 1 GiB              | `-max-aggregate-state-bytes` bounds the resident Connection/Host/DeviceProfile/Service/Software/UDP/network cache and vulnerability/exploit deduplication keys, with excess state on disk; zero selects the in-memory implementation. Scratch files default to the OS temporary directory (`-aggregate-scratch-dir`). |
| DPI automatic contexts                      | Up to 8; separate from protocol workers                                                                                                    |
| Evidence index                              | 64 MiB of accounted storage plus record and link limits                                                                                    |
| Optional packet retention                   | Default 32 MiB segments / 512 MiB retained                                                                                                 |
| Service upload                              | Default 100 MiB per file                                                                                                                   |

Out-of-order page caches are allocated lazily, so an unused cache costs 88 bytes instead of about 2 MB. Measured on Darwin/arm64 (Apple M5 Max), 3 runs at 100 ms:

| Page-cache instances | Eager, bytes/op | Lazy, bytes/op |
| -------------------- | --------------: | -------------: |
| 1                    |       2,057,561 |             88 |
| 2                    |       4,115,121 |            176 |
| 4                    |       8,230,240 |            352 |
| 8                    |      16,460,483 |            704 |

These numbers are initialization allocations, not whole-capture RSS. In-order streams allocate no out-of-order pages. The first queued segment initializes the 1,024-page cache.

Run `capture -h` for the exact option names and defaults of your build. Queue occupancy and drop counters, `capture-manifest.json`, reassembly health and behavioral health each report a different layer. A null kernel counter means the counter is unavailable, not zero.

## Limit retained TCP payload

```sh
net capture -read traffic.pcap -out bounded -workers 8 \
  -max-retained-tcp-bytes 67108864 -dpi=false
```

This allows 64 MiB across all eight workers. You can also set it with `NC_MAX_RETAINED_TCP_BYTES`. Completed connections return their reservations.

When the limit is reached, the capture stops, the CLI exits nonzero, `capture-manifest.json` gets status `error` and `audit-output-ready.json` is not written. The output is partial. `TCPReassemblyHealth.json.retainedPayload` records the limit, peak, current and rejected bytes. A current value of zero at shutdown means the storage was released.

With `-conns`, per-stream manifests mark truncated streams as `locally-truncated` and list the dropped spans as `discardedBytes` and `discardReason`. This includes streams whose raw file is empty. These omissions do not count towards network `missingBytes`.

The limit does not cover assembler pages, connection and fragment metadata, decoder caches or process RSS. The page thresholds remain per-worker controls.

## Separate reader, page and incremental-state limits

```sh
net capture -read traffic.pcap -out bounded-http -workers 4 -dpi=false \
  -incremental-http -capture-time-idle-expiry \
  -max-retained-tcp-bytes 67108864 \
  -max-retained-reassembly-bytes 67108864 \
  -max-retained-tcp-state-bytes 67108864
```

These are three separate storage limits. Together they do not add up to a 192 MiB RSS limit. Exceeding any of them aborts the capture and prevents readiness. Check `TCPReassemblyPageBudget.json`, `TCPStreamStateBudget.json` and `TCPIncrementalHealth.json` alongside the reader health. [Incremental transactions](reassembly.md#incremental-transactions) describes the HTTP/1 subset, the completion-only fallback, `-conns` retention and capture-time expiry. Other protocols keep their own completion and cache lifecycles.

## Spill aggregate audit state

`-max-aggregate-state-bytes` defaults to 1,073,741,824 bytes (1 GiB) in the CLI. Connection,
Host, DeviceProfile, Service and Software state use a private SQLite scratch file. Port/SNI counters,
profile labels, contacts, service/software-flow membership and deferred-DPI samples are separate records, so an
update does not rewrite an ever-growing aggregate.

| Property | Contract |
| --- | --- |
| Cache | Encoded values, keys and 256 bytes per entry. State that fits the limit never touches the file (`diskReads`/`diskWrites` stay 0); the first eviction writes the dirty state once in key order and turns the cache into a write-back layer of at most 4,096 entries over the file. `AggregateStateHealth.json` records the limit, peak, disk reads/writes, evictions and database bytes. The 1 GiB default holds typical offline captures in memory, including the nodpi state of the MAC floods sec-macof (58 MB) and macflood_13k (56 MB) and of 30,000 connections with an unfilled gap each (ooo30k, 82 MB). Very large captures can still spill. |
| Other memory | SQLite's page cache target is half the configured limit (1–64 MiB, 16 KiB pages). Stores of at least 8 MiB use a lookup filter after spilling (one quarter of the limit, capped at 32 MiB). These, decoded records, codec scratch and TCP reassembly are outside the encoded-state limit. |
| User-agent cache | `LookupUserAgent` bounds the shared HTTP/mail result cache to 1 MiB of encoded results, keys and 256 bytes per entry, with at most 4,096 entries. Eviction reparses without dropping observations; uap-go's three ARC caches are separately configured with `CacheSize: 1024` and remain outside this byte budget |
| Scratch lifecycle | `.netcap-aggregate-*.sqlite` uses mode `0600` on POSIX and the output directory's inherited ACL on Windows; normal cleanup removes it. It is not a restart/recovery log |
| Failure | Storage errors cancel capture, propagate as capture errors and prevent `audit-output-ready.json`; a failed write never falls back to discarding aggregate state |
| Configuration | `NC_MAX_AGGREGATE_STATE_BYTES`; the effective value is recorded in `capture-manifest.json.config.maxAggregateStateBytes` |

`TestAggregateSpillingPreservesCaptureAuditSets` compares all audit-record hashes
for 1,500 generated UDP flows with the in-memory path and a 2 KiB cache, using
1 and 4 workers. `TestSpilledConnectionsMatchMemoryAcrossEvictionAndTupleReuse`
also checks repeated snapshots, reused tuples and late packets.

On a 162 MB capture (329,168 packets, 17,931 observations, Connection only, with
`-connection-prefix 30 -connection-statistics`, Apple M-series, nodpi), the
limit trades memory for time. All three runs wrote byte-identical Connection
records.

| Limit | Wall time | Peak RSS | Evictions | Spill file |
| --- | --- | --- | --- | --- |
| 0 (memory) | 1.80 s | 863 MB | 0 | none |
| 4 MiB | 5.21 s | 360 MB | 64,876 | 188 MB |
| 96 MiB default | 9.17 s | 524 MB | 119,714 | 185 MB |

The default ran slower than 4 MiB and recorded 1.8 times as many evictions.
These are single runs, so treat the times as rough.

| Offline workload | Admitted packets | Wall time | Peak RSS |
| --- | ---: | ---: | ---: |
| 1.80 GB MACCDC, packet-only protocol evidence, 32 MiB aggregate budget | 10,000,000 | 211 s | 374 MiB |
| 330 MB Thursday, stream reassembly plus protocol evidence and DeviceProfile snapshots, 96 MiB aggregate budget | 782,254 | 34.4 s | 936 MiB |
| 1.80 GB MACCDC, stream reassembly plus protocol evidence and DeviceProfile snapshots every million packets, 96 MiB aggregate budget | 10,000,000 | 551.48 s | 1,817 MiB |

All three runs reported zero queue drops. The full-stream replay met the 620 s
target on a quiet machine. A run under heavy load timed out after 1,000 s.

`TestStoredHostsPreserveNativeDPI` and `TestStoredDevicesPreserveNativeDPI`
compare native-DPI snapshots with the in-memory path. Deferred samples preserve
capture timestamps, logical interfaces, tunnel scope and FCS metadata.
`TestStoredContactSamplingMatchesBoundedMemoryPolicy` checks the existing
65,536-key tracking limit and 4,096-contact sample across 67,000 distinct contacts.
Identity seeding visits one DeviceProfile at a time through `WalkDeviceProfiles`.

`TestStoredServicesPreserveRepresentativeAndFlowMembership` checks 5,000 distinct
flow references against the in-memory implementation, including banner selection
and application labels. `TestServiceProbeCanReenterAggregateStore` checks that a
service signature can emit a software lookup that accesses the same store.

| Software check | Coverage |
| --- | --- |
| `TestStoredSoftwareMatchesMemoryWithFlowChurnAndCallbacks` | 5,000 flows, duplicate observations, ordered lists, callback replacement, host/role identity and tiny-cache equivalence; hot rows contain no accumulated memberships |
| `TestStoredSoftwareConcurrentMembershipAndSnapshotIsolation` | Concurrent flow/CID updates, detached snapshots and reset |
| `TestStoredSoftwareLookupCanReenterBackingStore` | CVE callbacks run outside backing-store and row locks; lookup snapshots retain their original evidence |
| `TestStoredPassiveSoftwareDoesNotInvokeCVELookups` | SSH fingerprint observations retain their existing no-lookup policy and use the same bounded store |
| `TestAggregateSoftwarePreservesCaptureAuditSets` | All audit hashes agree for 48 HTTP transactions and 49 Software records in memory, with a 1-byte cache and with four packet workers |
| `TestAggregateSoftwareStartsFreshAcrossSequentialCaptures` | Opening a new backing store clears legacy maps and per-capture counters, including library callers that do not use CLI reset helpers |
| `TestStoredVulnerabilityDedupMatchesMemoryAndReset` / `TestStoredExploitDedupMatchesMemoryAndReset` | 5,000 host-scoped observations per type retain identical records through eviction and reset; keys use the shared cache instead of growing global sets |

`MarkSeen` atomically reserves deduplication keys before emitting a record;
callbacks run after the backing-store lock is released. With backing enabled,
vulnerability/exploit writer failures fail the store and therefore the capture.

UDP datagrams use restartable, capture-time-ordered storage. All 10 eligible
stream readers consume one datagram at a time, and stream-evidence spans are
spooled rather than accumulated in a slice. `TestStoredUDPDoesNotRetainConversationPayload`
retains 61,072 bytes of Go heap for 32 MiB of UDP payload with a 65,536-byte cache;
the backing database occupies 44,056,576 bytes. `TestAggregateUDPReplyFirstAndPayloadEvidence`
compares reply-first audits, raw conversation bytes and directional manifests
against the in-memory path. Separate datagrams are not concatenated for HTTP,
MQTT-SN or Protobuf parsing.

Network-layer conversations retain no payload state unless `-conns` is enabled.
When enabled, `TestStoredNetworkPreservesLegacyConversationBytes` checks the
restartable backing path against the legacy files. Capture time and ingress
ordinal determine ordering; metadata and directions survive repeated reads.
`TestAggregateNetworkPreservesCaptureAuditSetsAndPayloads` compares ICMPv4/ICMPv6
audits and raw conversation bytes with 1 and 4 workers. Network output errors
fail the capture and prevent readiness (`TestAggregateNetworkOutputFailurePreventsReady`).

### TCP control-state storage

With aggregate backing enabled, each assembler pool targets at most 4,096
candidates, reduced to `max(1, stateLimit / workers / 8192)` under a finite state
budget, spilling the least-recently-used candidate. Shared-pool
assemblers can temporarily add their in-flight streams before publication.
`ControlStorageHealth` distinguishes resident controls, total resident connections
and stored controls. Synchronous payload readers keep fragments in the same
backing store until decoder completion (`tcp/retained_store.go`).

| Contract | Implementation and check |
| --- | --- |
| Eligibility | No materialized reader fragments, incremental parser, pending FIN callback, mutable discard marker or retained reassembly pages. Ordinary synchronous readers with backed payload remain eligible |
| Recovery | Preserve network/transport/scope keys, TCP FSM, MSS/window options, sequence/ACK/FIN state, directions, first/last timestamps and capture metadata. Restore before processing a later packet; `TestColdControlsPreserveLateHandshakeAndCaptureAudits` compares every audit hash across a 5,000-flow pressure fixture |
| Lifecycle | EOF merges resident and stored streams in the existing key order without allocating one pool slot per historical flow. Repeated flushes and expiry preserve semantics; `TestColdPayloadFlowsPreserveEOFOrderAndCaptureAudits` compares 5,000 request/response flows with 1 and 4 workers |
| Deadlines and sharing | Disk indexes use strict last-seen cutoffs; scope keys remain direction-independent. `TestColdTCPIdleExpiryUsesStrictRestoredLastSeen` and `TestColdTCPSharedPoolPreservesScopeAndConcurrentGenerations` run under the race detector |
| Failure | Invalid snapshots fail and cancel the backing store instead of starting a new TCP incarnation (`TestColdTCPRestoreCorruptionCancelsBackingStore`) |
| Limits | Backed fragments reserve encoded size plus 256 bytes each when materialized, and raw payload bytes against the payload budget. Pool/connection credits remain separate from page allocation. Unbudgeted pool allocation batches stop growing at 4,096 slots; none is an RSS cap |

`TestStoredTCPReaderPayloadDoesNotAccumulateBeforeCompletion` stores 32 MiB in
32,768 fragments without a resident fragment list, using a 64-KiB encoded cache;
the test requires retained heap growth below 8 MiB. Materialization is bounded
and can abort a capture that previously fitted on disk.
The Linux/amd64 2-CPU fixture measured an 82,128-byte post-GC heap delta and a
52,936,704-byte database; this is retained heap, not peak RSS.
`TestBackedTCPMaterializationFailurePreventsReadiness` checks both state and
payload exhaustion against the capture manifest and readiness marker.
`TestStoredTCPPayloadPreservesUltimateCaptureAuditSets` compares all audit hashes
for the available Ultimate capture. Parser-created copies, merged byte buffers,
packet-context allocations and native libraries remain outside these credits.

On the Linux/amd64 2-CPU, 8-GiB fixture, 200,000 SYN flows with a 1-MiB encoded
cache retained 44,090,648 bytes of Go heap at 280,322,048-byte peak RSS, taking
58.25 seconds including finalization. The database occupied 650,346,496 bytes.
The preceding matched aggregate-only spill run retained 422,654,640 bytes at
1,171,546,112-byte peak RSS in 28.25 seconds. These are synthetic resource results;
the original evaluator corpus remains unavailable.

For 200,000 generated SYN tuples, each comparison used one Linux/amd64 test
binary, 2 CPUs, an 8 GiB container and a 1 MiB encoded cache. Runtime includes
finalization; values below compare each spill mode to its matched in-memory run.

| Spill scope | Retained Go heap, bytes | Peak RSS, bytes | Runtime, seconds |
| --- | --- | --- | --- |
| Connection | 701,100,008 → 458,418,520 | 2,244,902,912 → 1,247,657,984 | 11.314 → 16.259 |
| Connection + Host + DeviceProfile | 701,017,776 → 422,588,384 | 2,318,585,856 → 1,207,033,856 | 10.715 → 26.203 |

These synthetic measurements do not close DS-12/DS-14 or qualify the unavailable
large corpus; see `internal/collector/testdata/recheck-v0166.json`.

## Operational tuning

1. Measure the input packet rate and the decoders and enrichment you need.
2. Keep a representative benign capture and its expected output counts or hashes.
3. Change one budget at a time and replay the same capture into a fresh directory.
4. Check the error, drop and completeness files and the native context statistics.
5. Test live capture separately. Reading a file does not show kernel drops, capture privileges or the behavior of a production SPAN port.

Do not disable limits or drop record types to make a benchmark look faster. [Testing](tests.md) explains how worker invariance is checked.
