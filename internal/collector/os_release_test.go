package collector

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/osrelease"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/types"
)

func netbiosName(name string, suffix byte) []byte {
	raw := []byte("                ")
	copy(raw, name)
	raw[15] = suffix
	out := []byte{32}
	for _, b := range raw {
		out = append(out, 'A'+b>>4, 'A'+b&15)
	}
	return append(out, 0)
}

// hostAnnouncement is a NetBIOS browser host announcement datagram.
func hostAnnouncement(name string, major, minor byte, serverType uint32) []byte {
	header := make([]byte, 14)
	header[0], header[1] = 0x11, 2
	header = append(header, netbiosName(name, 0)...)
	header = append(header, netbiosName("WORKGROUP", 0x1d)...)
	smb := make([]byte, 67)
	copy(smb, []byte{0xff, 'S', 'M', 'B', 0x25})
	smb[32] = 17
	smb = append(smb, []byte("\\MAILSLOT\\BROWSE\x00")...)
	offset := len(smb)
	body := make([]byte, 32)
	body[0] = 1
	copy(body[6:], name)
	body[22], body[23] = major, minor
	binary.LittleEndian.PutUint32(body[24:], serverType)
	binary.LittleEndian.PutUint16(smb[55:], uint16(len(body)))
	binary.LittleEndian.PutUint16(smb[57:], uint16(offset))
	return append(header, append(smb, body...)...)
}

func osReleaseFrame(t *testing.T, mac net.HardwareAddr, src, dst net.IP, sport, dport layers.UDPPort, payload gopacket.SerializableLayer) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 128, Protocol: layers.IPProtocolUDP, SrcIP: src.To4(), DstIP: dst.To4()}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{255, 255, 255, 255, 255, 255}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, payload); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// A DHCP vendor class names no release; a host's own browser announcement
// does, and the device profile takes it, reaching a profile without bound
// IPs through the link-source binding (V1623-2).
func TestObservedWindowsReleaseNamesTheDeviceProfile(t *testing.T) {
	broadcast := net.IPv4(192, 168, 1, 255)
	hosts := []struct {
		mac          net.HardwareAddr
		ip           net.IP
		major, minor byte
		serverType   uint32
		want         string
	}{
		{net.HardwareAddr{2, 0, 0, 0, 0, 0x0a}, net.IPv4(192, 168, 1, 20), 6, 1, 0x00011003, "Windows 7 / Server 2008 R2 (NT 6.1; NetBIOS browser announcement)"},
		{net.HardwareAddr{2, 0, 0, 0, 0, 0x0b}, net.IPv4(192, 168, 1, 21), 10, 0, 0x00011003, "Windows 10 or later (NT 10.0; NetBIOS browser announcement)"},
		{net.HardwareAddr{2, 0, 0, 0, 0, 0x0c}, net.IPv4(192, 168, 1, 22), 6, 1, 0x00849a03, "MSFT 5.0"}, // Samba
	}
	var frames [][]byte
	for i, h := range hosts {
		dhcp := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: uint32(i + 1), ClientIP: h.ip, ClientHWAddr: h.mac, Options: layers.DHCPOptions{
			{Type: layers.DHCPOptMessageType, Length: 1, Data: []byte{byte(layers.DHCPMsgTypeInform)}},
			{Type: layers.DHCPOptClassID, Length: 8, Data: []byte("MSFT 5.0")},
		}}
		frames = append(frames, osReleaseFrame(t, h.mac, h.ip, broadcast, 68, 67, dhcp))
		// Browsers announce periodically; three frames make the link source dominant.
		for range 3 {
			frames = append(frames, osReleaseFrame(t, h.mac, h.ip, broadcast, 138, 138, gopacket.Payload(hostAnnouncement("HOST"+string(rune('A'+i)), h.major, h.minor, h.serverType))))
		}
	}
	input := filepath.Join(t.TempDir(), "releases.pcap")
	if err := os.WriteFile(input, huntPCAP(layers.LinkTypeEthernet, frames...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{0, 1} {
		packet.ResetDeviceProfiles()
		out := t.TempDir()
		dc := config.DefaultConfig.Clone()
		dc.Out, dc.Source, dc.Quiet, dc.MaxAggregateStateBytes = out, input, true, limit
		dc.ExcludeDecoders = "Software,Exploit,Vulnerability"
		c := New(Config{Workers: 1, PacketBufferSize: 100, ReassembleConnections: true, BaseLayer: layers.LayerTypeEthernet, DecodeOptions: gopacket.Default, DecoderConfig: dc, ResolverConfig: resolvers.Config{}, NoPrompt: true, NoSignalHandling: true, OutDirPermission: 0o700})
		if err := c.CollectPcap(input); err != nil {
			t.Fatal(err)
		}
		reader, err := netio.Open(filepath.Join(out, "DeviceProfile.ncap.gz"), 4096)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ReadHeader(); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for {
			var record types.DeviceProfile
			if err := reader.Next(&record); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			got[record.MacAddr] = record.OS
		}
		reader.Close()
		for _, h := range hosts {
			if got[h.mac.String()] != h.want {
				t.Errorf("limit %d: %s OS %q, want %q", limit, h.mac, got[h.mac.String()], h.want)
			}
		}
	}
}

// Windows' certificate engine names its release in its user agent; only
// requests describe their sender.
func TestCryptoAPIRequestsReportTheClientRelease(t *testing.T) {
	c := &Collector{osReleases: map[string]osrelease.Release{}}
	c.observeRecordOSRelease(&types.HTTP{Method: "GET", SrcIP: "10.0.0.5", UserAgent: "Microsoft-CryptoAPI/6.1"})
	c.observeRecordOSRelease(&types.HTTP{SrcIP: "10.0.0.80", UserAgent: "Microsoft-CryptoAPI/10.0"})
	c.observeRecordOSRelease(&types.HTTP{Method: "GET", SrcIP: "10.0.0.6", UserAgent: "Mozilla/5.0 (Windows NT 6.1)"})
	if len(c.osReleases) != 1 || c.osReleases["10.0.0.5"].Label() != "Windows 7 / Server 2008 R2 (NT 6.1; CryptoAPI user agent)" {
		t.Fatalf("releases %v", c.osReleases)
	}
	// Stronger evidence replaces a weaker one; a newer claim of the same rank wins.
	c.observeOSRelease("10.0.0.5", osrelease.Release{Major: 10, Source: "NTLM AUTHENTICATE", Rank: osrelease.RankClaimed})
	c.observeOSRelease("10.0.0.5", osrelease.Release{Major: 6, Minor: 1, Source: "SMB1 NativeOS", Rank: osrelease.RankAnnounced})
	c.observeOSRelease("::ffff:10.0.0.5", osrelease.Release{Major: 6, Minor: 0, Source: "NTLM AUTHENTICATE", Rank: osrelease.RankClaimed})
	if r := c.osReleases["10.0.0.5"]; r.Source != "SMB1 NativeOS" || len(c.osReleases) != 1 {
		t.Fatalf("best evidence %+v of %v", r, c.osReleases)
	}
}

func TestBrowserWindowsClaimsRequireRepeatedConsistentScopedRequests(t *testing.T) {
	c := &Collector{browserOSReleases: map[string]browserOSClaim{}}
	scope := recordScope{Key: "scope", NetworkScope: "if:1"}
	const ip = "192.168.1.20"
	h := &types.HTTP{SrcIP: ip, Timestamp: 1, UserAgent: "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 Chrome/109.0 Safari/537.36"}
	c.observeBrowserOSRelease(h, scope) // response-only
	if len(c.browserOSReleases) != 0 {
		t.Fatal("credited a response")
	}
	h.Method = "GET"
	c.observeBrowserOSRelease(h, scope)
	c.observeBrowserOSRelease(h, scope)
	if c.browserOSReleases[ip].repeated {
		t.Fatal("credited a duplicate request timestamp")
	}
	h.Timestamp++
	c.observeBrowserOSRelease(h, scope)
	claim := c.browserOSReleases[ip]
	if !claim.repeated || claim.conflicting || claim.release.Major != 6 || claim.release.Minor != 1 || claim.release.Better(osrelease.Release{Major: 10, Rank: osrelease.RankClaimed}) {
		t.Fatalf("unexpected claim: %+v", claim)
	}
	h.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/109.0 Safari/537.36"
	c.observeBrowserOSRelease(h, scope)
	if !c.browserOSReleases[ip].conflicting {
		t.Fatal("conflicting claim did not disqualify browser evidence")
	}
	h.SrcIP = "192.168.1.21"
	c.observeBrowserOSRelease(h, scope)
	scope.NetworkScope = "if:2"
	h.Timestamp++
	c.observeBrowserOSRelease(h, scope)
	if !c.browserOSReleases[h.SrcIP].conflicting {
		t.Fatal("claims were pooled across scopes")
	}
}

func TestBrowserWindowsProfileFromOfflineCapture(t *testing.T) {
	const legacy = "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 Chrome/109.0 Safari/537.36"
	const modern = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/109.0 Safari/537.36"
	for _, tc := range []struct {
		name   string
		agents []string
		want   bool
	}{
		{"repeated", []string{legacy, legacy}, true},
		{"single", []string{legacy}, false},
		{"conflicting", []string{legacy, legacy, modern}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, input := newBookCapture(t)
			for i, ua := range tc.agents {
				b.conversation("192.168.1.20", "198.51.100.5", uint16(40000+i), 80, false,
					bookMessage{false, "GET / HTTP/1.1\r\nHost: fixture.invalid\r\nUser-Agent: " + ua + "\r\n\r\n"},
					bookMessage{true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
			}
			dc := config.DefaultConfig.Clone()
			dc.Out, dc.Source, dc.Quiet = t.TempDir(), input, true
			dc.IncludeDecoders = "DeviceProfile,HTTP,Connection"
			c := New(Config{Workers: 1, PacketBufferSize: 100, ReassembleConnections: true, BaseLayer: layers.LayerTypeEthernet, DecodeOptions: gopacket.Default, DecoderConfig: dc, ResolverConfig: resolvers.Config{}, NoPrompt: true, NoSignalHandling: true, OutDirPermission: 0o700})
			if err := c.CollectPcap(input); err != nil {
				t.Fatal(err)
			}
			profiles := bookRecords(t, dc.Out, "DeviceProfile", func() *types.DeviceProfile { return new(types.DeviceProfile) })
			found := false
			for _, profile := range profiles {
				found = found || profile.OS == "Windows 7 / Server 2008 R2 (NT 6.1; browser user agent claim)"
			}
			if found != tc.want {
				t.Fatalf("browser evidence present=%t, want %t; profiles %v", found, tc.want, profiles)
			}
		})
	}
}
