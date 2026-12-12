package packet

import (
	"fmt"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
)

// An observed Windows release replaces a missing OS or a DHCP vendor class,
// never a specific OS such as a CDP software version (V1623-2).
func TestObservedReleaseReplacesOnlyWeakOSHints(t *testing.T) {
	previous, previousInstance := conf, decoderconfig.Instance
	conf = &decoderconfig.Config{Quiet: true}
	decoderconfig.Instance = conf
	t.Cleanup(func() {
		conf.AggregateStore = nil
		ResetDeviceProfiles()
		conf, decoderconfig.Instance = previous, previousInstance
	})
	packets := connectionBenchmarkPackets(t, 3)
	macs := make([]string, len(packets))
	for i, p := range packets {
		mac := net.HardwareAddr{2, 0, 0, 0, 0, byte(i + 1)}
		p.LinkLayer().(*layers.Ethernet).SrcMAC = mac
		packets[i] = serializedEvidencePacket(t, p, p.Metadata().Timestamp)
		macs[i] = mac.String()
	}
	const label = "Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)"
	for _, limit := range []int64{0, 1, 2048, 1 << 20} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			conf.AggregateStore = nil
			ResetDeviceProfiles()
			if limit > 0 {
				store, err := aggregate.Open(t.TempDir(), limit, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				conf.AggregateStore = store
				defer func() { conf.AggregateStore = nil }()
			}
			for _, p := range []gopacket.Packet{packets[0], packets[1], packets[2]} {
				deviceProfileDecoder.Handler(p)
			}
			for i, os := range []string{"MSFT 5.0", "Cisco IOS Software, C2960", ""} {
				DeviceProfiles.FindByMAC(macs[i]).EnrichFromDiscovery(nil, nil, nil, os)
			}
			for _, mac := range macs {
				DeviceProfiles.FindByMAC(mac).ApplyOSRelease(label)
			}
			w := &deviceTestWriter{}
			if err := deviceProfileDecoder.DeInit(&Decoder{Writer: w}); err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range w.records {
				got[r.MacAddr] = r.OS
			}
			if got[macs[0]] != label || got[macs[1]] != "Cisco IOS Software, C2960" || got[macs[2]] != label {
				t.Fatalf("profiles %v", got)
			}
		})
	}
}
