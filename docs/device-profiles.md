# Device profiles

A `DeviceProfile` summarises the traffic seen for one MAC address. `Host` and `Connection` records describe the addresses and conversations around it. A hostname or manufacturer shown in a profile comes from the traffic. It is not a verified asset inventory.

To profile the devices on a home or office network, capture its traffic and dump the profiles:

```sh
net capture -read home-network.pcap -out inventory-audit -dpi=false
net dump -read inventory-audit/DeviceProfile.ncap.gz -fields
net dump -read inventory-audit/DeviceProfile.ncap.gz -json
net triage -read inventory-audit -json
```

## Read the layers separately

| Evidence                  | What it tells you                                                            |
| ------------------------- | ---------------------------------------------------------------------------- |
| MAC / OUI                 | The link-layer address and the vendor assigned to its prefix                 |
| Device IPs                | Addresses seen with the device. NAT, relays and lease changes blur ownership |
| OS                        | The Windows release the device states itself (NTLM Version, SMB1 server NativeOS, NetBIOS browser announcement, `Microsoft-CryptoAPI` user agent, UPnP server string), labelled with its source. Repeated, consistent Windows NT browser claims are a fallback for locally bound clients. Otherwise a CDP or LLDP description, UPnP server string or DHCP vendor class; `MSFT 5.0` alone does not identify a release. |
| Contacts and counters     | A summary of peers and traffic, not the full history                         |
| Applications              | Classifier and decoder output available in this build                        |
| Hostname/account bindings | See `Hosts.json` for provenance and conflicts                                |
| Behavior baseline         | State you reviewed and approved, separate from the observed profile          |

What a profile contains depends on the link type and where you captured. Routed traffic shows the gateway's MAC for remote addresses, so don't assign all of those addresses to one physical device.

## Timing and limits

By default, offline captures write enriched MAC profiles at the end of the run. Use `-device-profile-snapshots` for packet-derived features at Connection checkpoints:

```sh
net capture -read trace.pcap -out audit -include Connection,DeviceProfile \
  -connection-snapshot-packets 10000 -device-profile-snapshots
```

This mode writes changed endpoint profiles at each checkpoint and a final snapshot for every endpoint. `DeviceID` identifies an address, address kind and `NetworkScope`; it is not a hardware or asset identifier. An `ip-endpoint` row puts its observed IP in `DeviceIPs`. A `link-endpoint` row counts Ethernet traffic through its `MacAddr`, with no inferred ownership of the IPs it carried. Do not sum the two kinds: each describes a different view of the same traffic.

`Timestamp` and `TimestampLast` are the earliest and latest known packet times in the input prefix. Use `HasTimestamps` to check availability. Sent and received packet and byte counters are cumulative. For a Connection at input ordinal *n*, join the latest non-final IP profile in the same scope with `Checkpoint.InputPacketOrdinal <= n`. Do not backfill from a final row. Hostnames, OS, DPI labels and other legacy inventory enrichment are excluded from these snapshots.

Add `-observation-profile numerical` to pseudonymize device IDs, MACs, IPs and scope. The IP and scope pseudonyms match the numerical Connection output for that run.

Contact lists are sampled: a profile keeps at most 4,096 contacts and 65,536 deduplication keys. Check `ContactObservations`, `ContactCountLowerBound` and `ContactsTruncated` instead of counting the displayed list.

Field definitions are in `types/netcap.proto`. Next, check [identity](host-identity.md) for names and accounts, or [behavior](behavioral-monitoring.md) for baselines.
