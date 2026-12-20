package collector

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func TestOfflineDeviceSnapshotsSeparateRoutedEndpoints(t *testing.T) {
	wire, path := newBookCapture(t)
	const a, b, server = "192.0.2.10", "192.0.2.11", "198.51.100.10"
	// The capture helper gives all packets the same source MAC, as at a router.
	wire.udp(a, server, 45000, 55555, []byte("one"))
	wire.udp(b, server, 45000, 55555, []byte("two"))
	wire.offset = -time.Second // Late timestamp lives in the later input prefix.
	wire.udp(server, a, 55555, 45000, []byte("three"))
	var reference []string
	for _, setup := range []struct {
		workers int
		budget  int64
		private bool
	}{{1, 0, false}, {4, 1, false}, {4, 1, true}} {
		t.Run(fmt.Sprintf("%d/%d/%t", setup.workers, setup.budget, setup.private), func(t *testing.T) {
			out := t.TempDir()
			cfg := ultimateCaptureConfig(out, setup.workers, 0)
			cfg.DecoderConfig.IncludeDecoders = "Connection,DeviceProfile"
			cfg.DecoderConfig.MaxAggregateStateBytes = setup.budget
			cfg.DecoderConfig.DeviceProfileSnapshots = true
			cfg.ConnectionSnapshotPackets = 1
			cfg.ReassembleConnections = false
			if setup.private {
				cfg.DecoderConfig.ObservationProfile = "numerical"
			}
			if err := New(cfg).CollectPcap(path); err != nil {
				t.Fatal(err)
			}
			rows := bookRecords(t, out, "DeviceProfile", func() *types.DeviceProfile { return new(types.DeviceProfile) })
			connections := bookRecords(t, out, "Connection", func() *types.Connection { return new(types.Connection) })
			marks, initial := map[uint64]*types.ConnectionCheckpoint{}, map[uint64]*types.ConnectionCheckpoint{}
			for _, c := range connections {
				// Initial rows are Connection-only; device rows follow the barriers.
				if c.Checkpoint.Reason == "initial" {
					initial[c.Checkpoint.InputPacketOrdinal] = c.Checkpoint
				} else if !c.Checkpoint.Final {
					marks[c.Checkpoint.InputPacketOrdinal] = c.Checkpoint
				}
			}
			byAddress := map[string][]*types.DeviceProfile{}
			lastSequence := map[string]uint64{}
			var serialized []string
			for _, r := range rows {
				checkpoint := r.GetCheckpoint()
				if !r.HasTimestamps || checkpoint.GetInputPacketOrdinal() == 0 || r.Timestamp > r.TimestampLast ||
					r.SnapshotSequence != lastSequence[r.DeviceID]+1 || r.Bytes != r.BytesSent+r.BytesReceived ||
					uint64(r.NumPackets) != r.PacketsSent+r.PacketsReceived {
					t.Fatalf("invalid snapshot: %v", r)
				}
				if !checkpoint.Final {
					c := marks[checkpoint.InputPacketOrdinal]
					if first := initial[checkpoint.InputPacketOrdinal]; c == nil && first != nil && first.WatermarkNS == checkpoint.WatermarkNS {
						c = checkpoint // an unchanged connection's only row at this barrier is its initial row
					}
					if c == nil || c.SnapshotAtNS != checkpoint.SnapshotAtNS || c.WatermarkNS != checkpoint.WatermarkNS || c.Reason != checkpoint.Reason {
						t.Fatalf("device and connection boundary differ: %v and %v", checkpoint, c)
					}
				}
				lastSequence[r.DeviceID] = r.SnapshotSequence
				address := r.MacAddr
				if r.IdentityKind == "ip-endpoint" {
					if address != "" || len(r.DeviceIPs) != 1 {
						t.Fatalf("IP profile inherited a link identity: %v", r)
					}
					address = r.DeviceIPs[0]
				} else if r.IdentityKind != "link-endpoint" || address == "" || len(r.DeviceIPs) != 0 {
					t.Fatalf("MAC profile inherited routed IPs: %v", r)
				}
				if setup.private && (!strings.HasPrefix(address, "anon:") || !strings.HasPrefix(r.DeviceID, "anon:") || !strings.HasPrefix(r.NetworkScope, "anon:")) {
					t.Fatalf("raw address or scope in numerical profile: %v", r)
				}
				byAddress[address] = append(byAddress[address], r)
				serialized = append(serialized, r.String())
			}
			if len(byAddress) != 5 || len(lastSequence) != 5 {
				t.Fatalf("want three independent IPs and two MACs; got %d addresses and %d IDs", len(byAddress), len(lastSequence))
			}
			if setup.private {
				for _, c := range connections {
					for _, addr := range []string{c.SrcIP, c.DstIP} {
						if profiles := byAddress[addr]; len(profiles) == 0 || profiles[0].NetworkScope != c.NetworkScope {
							t.Fatal("numerical Connection endpoint does not join its scoped DeviceProfile")
						}
					}
				}
				return
			}
			firstA, finalA := byAddress[a][0], byAddress[a][len(byAddress[a])-1]
			if firstA.Checkpoint.InputPacketOrdinal != 1 || firstA.PacketsSent != 1 || firstA.PacketsReceived != 0 || firstA.Timestamp != firstA.TimestampLast ||
				!finalA.Checkpoint.Final || finalA.PacketsSent != 1 || finalA.PacketsReceived != 1 || finalA.BytesSent == 0 || finalA.BytesReceived == 0 ||
				finalA.Timestamp >= firstA.Timestamp || finalA.TimestampLast != firstA.TimestampLast || byAddress[b][0].Checkpoint.InputPacketOrdinal != 2 {
				t.Fatalf("unexpected time/direction evolution: %v -> %v", firstA, finalA)
			}
			if reference != nil && !slices.Equal(reference, serialized) {
				t.Fatal("worker or spill changed DeviceProfile snapshots")
			}
			reference = serialized
		})
	}
}
