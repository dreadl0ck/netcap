# Live capture

List the interfaces Netcap can see, then capture from one of them:

```sh
net util -interfaces
net capture -iface en0 -out live-audit -dpi=false -http 127.0.0.1:8080
```

`en0` is the usual Wi-Fi or Ethernet interface on a Mac. On Linux it is often `eth0` or `enp3s0`; use the name `net util -interfaces` prints. Live capture needs the platform capture driver and enough privileges to open the interface. Reading a PCAP file does not.

| Platform | Requirements                                                               |
| -------- | -------------------------------------------------------------------------- |
| Linux    | libpcap or a packet socket. Run as root or grant the capture capabilities. |
| macOS    | Read access to the BPF devices (`/dev/bpf*`).                              |
| Windows  | A compatible Npcap install for live capture and interface listing.         |

You only see traffic that reaches the interface. On a switched network that means your own traffic and broadcasts unless the port is a SPAN/mirror port or a TAP, and promiscuous mode does not change that. Before you conclude that something is missing, note the interface, VLAN, snaplen, BPF filter and clock of the capture host.

## Run and stop

Write to a new output directory and stop with Ctrl-C so Netcap can flush streams and aggregates. Killing the process leaves partial files. `-http` keeps the web interface running while you capture. Bind it to loopback, as described under [hosting](web-interface.md#hosting-boundary).

The default snaplen is 1,514 bytes, so larger frames (jumbo frames, or offloaded segments on some NICs) are truncated unless you raise `-snaplen`. Watch Netcap's own admission and drop counters and the kernel's statistics separately. If the kernel does not report drops, that is not the same as zero drops. Test a live capture's loss rate on your own link. Replaying a file tells you nothing about it.

To collect from remote sensors, see [distributed collection](distributed-collection.md). To save a packet-preserving subset, see [evidence export](evidence.md).

## Read records during capture

`net capture -iface en0 -out live-audit -live-flush-interval=2s` publishes complete
protobuf records every two seconds. Owned WebUI captures use this interval
automatically. Each `*.ncap.gz.commit.json` checkpoint names the complete gzip
prefix; readers ignore bytes beyond that offset until the next flush.

| API | Behaviour |
| --- | --- |
| `GET /api/audit/DNS/stream` | Read one committed snapshot using the existing filter and pagination parameters. |
| `GET /api/audit/DNS/follow` | Follow new records as SSE; accepts `filter`, `cursor` and `from=now`. Use the usual `sessionId` or `inputFile` selector. |
| `Last-Event-ID` | Resume after the last delivered record, including midway through a compressed member. Takes precedence over `cursor`. |
| `record`, `heartbeat`, `complete` | Record data, a 15-second keepalive, and finalized capture output. |
| `gap` | The file or checkpoint generation changed; select the new capture before resuming. |
| `X-Netcap-Follow` | Request header for compact follow: `connection-proto-v1` (Connection) or `http-proto-v1` (HTTP) sends each record as base64 protobuf in an event of that name. `http-context-v1` sends only the HTTP exchange identity, parent observation, scope and status code. Records are batched up to 64 KiB per checkpoint; a changed file drops the unsent batch and sends `gap`. |

Connections and Hosts show the latest observed snapshot instead of counting
periodic snapshots as separate hosts or flows. An explicit connection
`observationId` plus `snapshotSequence` still reads the older evidence snapshot.
`follow` waits up to 30 seconds for the first checkpoint; CSV/JSON outputs do not
publish these protobuf checkpoints. A live flush rewrites only Connection, Host
and DeviceProfile entries changed since the previous flush; the final close
writes complete state.

## Continuous WebUI capture

`POST /api/live-capture` with `"continuous": true` runs until stopped. One owned
live capture runs at a time, in its own helper lane beside offline analysis.

| Field | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `partMinutes` | 15 | 1..1440 | Close the part after this time |
| `partMB` | 512 | 16..65536 | Close the part when its directory exceeds this size |
| `totalMB` | 4096 | `partMB`..1048576 | Delete the oldest finished parts above this total |
| `retentionMB` | min(512, `partMB`) | 1..512 | Retained packet budget per part |

Each part (`live-<id>/part-NNNN`) is a capture input named `Live en0 · part N`;
the session ID selects the running part. Parts evaluate the enabled YAML rules
(`live-rules.yml`, without `after_type` joins unless `capture_time` is set) and,
when enabled, behavioral monitoring against a per-interface baseline in
`.live-behavior/`. While a part runs, `/api/stats` and `/api/audit-stats` add
`live` counters from its `capture-manifest.json` checkpoint, and
`GET /api/live-capture` entries carry `packets`, `drops`, `bytes`, `pps` and
committed `recordCounts` per type.

`GET /api/alerts/stream?liveSource=<session>` follows every part in order and
emits `part` on each switch; its cursors read `p<N>.<partId>:<cursor>`.
`from=now` starts at the current end without replay. A rule action
`iptables_block` or `iptables_reject` without a firewall manager records its
intent in the alert's `response`.
