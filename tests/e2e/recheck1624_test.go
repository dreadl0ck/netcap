//go:build e2e

package e2e

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/types"
)

// v0.16.23 recheck follow-up at the CLI level: a ClientHello split across
// segments fills Connection.Ja4 and the sender's Host (V1623-1), and legacy
// Windows hosts are named from their own traffic, not the DHCP vendor class
// (V1623-2).
func TestRecheck1624CLI(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	binary := filepath.Join(temp, "net")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-tags=nodpi,noyara,nomagika", "-o", binary, "./cmd/net")
	build.Dir = root
	build.Env = append(os.Environ(), "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	capture := func(t *testing.T, input string, rules bool) string {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		args := []string{"capture", "--read", input, "--out", out, "--quiet", "-y", "-http", "", "--geoDB=false"}
		if rules {
			args = append(args, "--rules", "embedded")
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = append(os.Environ(), "NC_CONFIG_ROOT="+filepath.Join(temp, "config"))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("capture %s: %v\n%s", input, err, output)
		}
		return out
	}

	t.Run("split ClientHello", func(t *testing.T) {
		hello := clientHelloRecord(t)
		if len(hello) <= 1460 {
			t.Fatalf("hello is %d bytes; it must span two segments", len(hello))
		}
		client, server := net.IPv4(10, 0, 0, 5).To4(), net.IPv4(198, 51, 100, 7).To4()
		base := time.Unix(1700000000, 0)
		segment := func(i int, src, dst net.IP, sport, dport uint16, seq, ack uint32, syn, isAck bool, payload []byte) timedPacket {
			ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
			tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), Seq: seq, Ack: ack, SYN: syn, ACK: isAck, PSH: len(payload) > 0, Window: 64240}
			if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
			return serializeAt(t, base.Add(time.Duration(i)*time.Millisecond), ip, tcp, gopacket.Payload(payload))
		}
		packets := []timedPacket{
			segment(0, client, server, 50002, 443, 1000, 0, true, false, nil),
			segment(1, server, client, 443, 50002, 9000, 1001, true, true, nil),
			segment(2, client, server, 50002, 443, 1001, 9001, false, true, nil),
			segment(3, client, server, 50002, 443, 1001, 9001, false, true, hello[:1448]),
			segment(4, server, client, 443, 50002, 9001, 2449, false, true, nil),
			segment(5, client, server, 50002, 443, 2449, 9001, false, true, hello[1448:]),
		}
		input := filepath.Join(temp, "split-hello.pcap")
		writeRawPCAP(t, input, packets)
		out := capture(t, input, false)
		var hellos []*types.TLSClientHello
		readAudit(t, filepath.Join(out, "TLSClientHello.ncap.gz"), func() proto.Message { return &types.TLSClientHello{} }, func(m proto.Message) { hellos = append(hellos, m.(*types.TLSClientHello)) })
		var conns []*types.Connection
		readAudit(t, filepath.Join(out, "Connection.ncap.gz"), func() proto.Message { return &types.Connection{} }, func(m proto.Message) { conns = append(conns, m.(*types.Connection)) })
		var hosts []*types.Host
		readAudit(t, filepath.Join(out, "Host.ncap.gz"), func() proto.Message { return &types.Host{} }, func(m proto.Message) { hosts = append(hosts, m.(*types.Host)) })
		if len(hellos) != 1 || hellos[0].Ja4 == "" || len(conns) != 1 {
			t.Fatalf("hellos %v, connections %d", hellos, len(conns))
		}
		if conns[0].Ja4 != hellos[0].Ja4 || conns[0].Sni != "split.example" {
			t.Fatalf("Connection Ja4=%q Sni=%q, TLSClientHello Ja4=%q", conns[0].Ja4, conns[0].Sni, hellos[0].Ja4)
		}
		for _, h := range hosts {
			credited := slices.Contains(h.Ja4Fingerprints, hellos[0].Ja4) && h.SNIs["split.example"] == 1
			if credited != (h.Addr == "10.0.0.5") {
				t.Fatalf("host %s: Ja4 %v SNIs %v", h.Addr, h.Ja4Fingerprints, h.SNIs)
			}
		}
	})

	// The try.netcap.io showcase captures, when present in pcaps/: WannaCry's
	// three Windows 7 SMB servers (not its two Server 2012 R2 hosts), the Vista
	// server of smb.pcap and the Windows 7 and XP browsers of snort.log are
	// legacy; The Ultimate PCAP has none.
	for _, c := range []struct {
		path string
		want int
	}{
		{"pcaps/malware-traffic-analysis.net/2017-05-18-WannaCry-ransomware-using-EnternalBlue-exploit.pcap", 3},
		{"pcaps/testfiles/smb.pcap", 1},
		{"pcaps/snort.log.1426118407.pcap", 2},
		{"pcaps/testfiles/ultimate-PCAP-v20250325.pcapng", 0},
	} {
		t.Run(filepath.Base(c.path), func(t *testing.T) {
			input := filepath.Join(root, c.path)
			if _, err := os.Stat(input); err != nil {
				t.Skip("showcase capture not present:", err)
			}
			if got := alertCounts(t, capture(t, input, true))["Legacy Windows OS Detected"]; got != c.want {
				t.Fatalf("Legacy Windows OS Detected fired %d times, want %d", got, c.want)
			}
		})
	}
}

// clientHelloRecord returns the TLS record of a Go ClientHello, which carries
// a post-quantum key share.
func clientHelloRecord(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = tls.Client(client, &tls.Config{ServerName: "split.example", InsecureSkipVerify: true}).Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

func readAudit(t *testing.T, path string, init func() proto.Message, visit func(proto.Message)) {
	t.Helper()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	reader := delimited.NewReader(gz)
	if _, err := reader.Next(); err != nil { // header
		t.Fatal(err)
	}
	for {
		frame, err := reader.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		m := init()
		if err := proto.Unmarshal(frame, m); err != nil {
			t.Fatal(err)
		}
		visit(m)
	}
}
