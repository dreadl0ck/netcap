package packet

import (
	"encoding/hex"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestShortNTPPayloadsDecodeWithoutTruncation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		frame   string
		mode    layers.NTPMode
		version layers.NTPVersion
		payload string
	}{
		{
			name:    "mode4-4byte",
			frame:   "005056907febfc5b3989411008004540002000004000331141d56a68243a67ff0f17007b007b000cdd271c0000000000000000000000000000000000",
			mode:    4,
			version: 3,
			payload: "1c000000",
		},
		{
			name:    "mode7-8byte",
			frame:   "0050569025cdfc5b398941100800454800241bf240002911487c67910ded67ff0f96a9dc007b00104e391700032a0000000000000000000000000000",
			mode:    7,
			version: 2,
			payload: "1700032a00000000",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := hex.DecodeString(tc.frame)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) != 60 {
				t.Fatalf("frame length %d, want 60", len(data))
			}
			p := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
			if p.ErrorLayer() != nil {
				t.Fatalf("short NTP became a decode failure: %v", p.ErrorLayer().Error())
			}
			if p.Metadata().Truncated {
				t.Fatal("short NTP on a complete frame was marked truncated")
			}
			layer := p.Layer(layers.LayerTypeNTP)
			if layer == nil {
				t.Fatal("NTP layer missing")
			}
			ntp := layer.(*layers.NTP)
			if ntp.Mode != tc.mode || ntp.Version != tc.version {
				t.Fatalf("mode/version = %d/%d, want %d/%d", ntp.Mode, ntp.Version, tc.mode, tc.version)
			}
			want, err := hex.DecodeString(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			if got := ntp.LayerContents(); string(got) != string(want) {
				t.Fatalf("NTP payload %x, want %x", got, want)
			}
		})
	}
}
