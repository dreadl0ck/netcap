# Database updates

Netcap enriches captures with local databases: NVD CVEs, geolocation, port names, user-agent signatures, HASSH and a domain popularity ranking. The updater downloads them as signed data and checks the signature against an Ed25519 root built into the binary. You do not need an API key.

## Install and update

```sh
net util -download-dbs
net util -update-dbs
```

Use the same `NC_CONFIG_ROOT` when you install and when you capture. The databases live in `~/.config/netcap/dbs`, or in `$NC_CONFIG_ROOT/dbs` if the variable is set. To replace an existing installation, run `net util -download-dbs -force`.

## Dataset capture

For numerical stream features in v0.17.1 use a separate capture:

```sh
net capture -read "$PCAP" -out "$OUT" -http '' -fileStorage '' -payload=false \
  -observation-profile numerical -protocol-evidence -reassemble-connections=true \
  -include Connection,DeviceProfile,DNS,NTP,HTTP,SSH,Modbus,SMB,TLSClientHello,TLSServerHello \
  -incremental-http -http-exchange-ids -connection-prefix 30 -connection-statistics \
  -connection-snapshot-packets 10000 -device-profile-snapshots
```

Use the protobuf records only for export. Keep the input, logs, manifests and scratch private. The six stream outputs omit message content and names. TCP records marked `stream-packet` become eligible at the triggering input ordinal; `capture-final` rows remain ineligible for earlier snapshots. Never link an empty parent by time alone.

Use the v0.17.0 `nodpi` binary and a dedicated, private configuration root. Install once before launching workers. Freeze that directory for every split and record the binary checksum, `net --version` and the SHA-256 of `dbs/RELEASE_MANIFEST.json`. Stop if any worker sees a different digest or lacks a required file. Check `/ready` and `/freshness` separately: an approved rollback can be downloadable while upstream data is stale. Record that limitation and exclude data newer than the prediction cutoff from causal features.

```sh
set -eu
export NC_CONFIG_ROOT=/absolute/private/path/netcap-config
net util -download-dbs
for f in RELEASE_MANIFEST.json netcap.sqlite service-names-port-numbers.csv regexes.yaml hasshdb.json dbip-city-lite.mmdb dbip-asn-lite.mmdb; do
  test -s "$NC_CONFIG_ROOT/dbs/$f" || exit 1
done
shasum -a 256 "$NC_CONFIG_ROOT/dbs/RELEASE_MANIFEST.json"
```

Run the following with `PCAP` and a new private `OUT` per input. Run a known public-address HTTPS fixture first and verify nonempty `ServerPortName`, GeoIP and ASN values in `net dump -read "$OUT/Connection.ncap.gz" -json`. Private-only traffic need not resolve. DHCP fingerprints and extended service signatures require separate reviewed catalogues; retain `enrichment-status.json` and `service-signatures-status.json`.

```sh
net capture -read "$PCAP" -out "$OUT" -http '' -quiet -dpi=false \
  -geoDB=true -geoProviders dbip -serviceDB=true -reverse-dns=false -local-dns=false \
  -entropy=true -dns-resolution-context -reassemble-connections=true \
  -protocol-evidence -http-exchange-ids -incremental-http \
  -connection-snapshot-packets 10000 -connection-prefix 30 -connection-statistics \
  -device-profile-snapshots -capture-evidence=true -payload=false -fileStorage ''
jq -es '.[0].status=="done" and .[0].queueDrops==0 and .[0].runId==.[1].runId and .[0].runId==.[2].runId and .[0].auditStagesGeneration==.[2].generation and (.[2].stages|length>0) and all(.[2].stages[]; .state=="sealed" and .coverage=="complete")' \
  "$OUT/capture-manifest.json" "$OUT/audit-output-ready.json" "$OUT/audit-output-stages.json"
```

Quarantine failed or partial runs. Keep one schedule per experiment; `-connection-snapshot-interval 2s` replaces the packet schedule. Use [protocol availability](flow-analysis.md#protocol-evidence) and [device checkpoints](device-profiles.md#timing-and-limits) for joins. For enriched MAC inventory run a separate pass without `-device-profile-snapshots`. Numerical output omits GeoIP. Treat full audits as sensitive even with payload export off.

## How an update works

The updater downloads into a staging area and verifies every file before it replaces anything. If an update fails, your previous installation stays in place. Data that has not changed is not downloaded again.

Installed data keeps working offline after an update expires. The expiry only stops the updater from accepting an old update as current.

## What the databases contain

| Data                                 | File or source                                |
| ------------------------------------ | --------------------------------------------- |
| CVEs                                 | NVD                                           |
| IP geolocation and ASN               | DB-IP Lite                                    |
| Port names                           | IANA                                          |
| Software and OS signatures           | UA-parser                                     |
| SSH client and server identification | pinned BSD HASSH catalogue                    |
| Domain popularity                    | NetAPI Top 1M (`netapi-top1m.csv`, CC BY 4.0) |

Exploit-DB payloads, Nmap probes, macaddress.io data, the Alexa list and JA3 identification lists are not included. NVD reference URLs are stored as links, and Netcap does not download the pages behind them.

## Private publisher

If you host your own databases, give the updater both the registry path and its SHA-256 pin. Get both from a source you verified independently.

## Troubleshooting

| Symptom                                | What to do                                                                                                 |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| HTTP 410, or no refreshes arrive       | Your `net` executable is too old for the download protocol. Upgrade `net`.                                 |
| SQLite schema 1                        | Download the databases again to get schema 2.                                                              |
| Update expired                         | Check the system clock and whether the publisher is still publishing.                                      |
| Registry mismatch                      | Remove any private-publisher override you did not intend, or supply the correct registry and pin together. |
| Lock unavailable                       | Check that no other updater is running, then remove the stale `.dbs-install.lock`.                         |
| No enrichment in the output            | Check the configuration root and the resolver flags.                                                       |
| Missing GeoLite2                       | Community data uses DB-IP. GeoLite2 needs a MaxMind account and licence. See [Resolvers](resolvers.md).    |
| CVE listed without a confirmed version | See [Vulnerability applicability](vulnerability-analysis.md).                                              |

Check [readiness](https://dbs.netcap.io/ready) to see whether the database server is up, and [freshness](https://dbs.netcap.io/freshness) for failed or stuck refreshes and renewal warnings. The [publisher runbook](https://github.com/dreadl0ck/netcap/blob/master/internal/dbs/README.md) covers source policies, key rotation and rollback.
