package collector

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/tcp"
	"github.com/dreadl0ck/netcap/types"
)

func TestOfflineProtocolEvidenceAndCheckpointCounts(t *testing.T) {
	wire, path := newBookCapture(t)
	query := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'p', 'r', 'i', 'v', 'a', 't', 'e', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}
	wire.udp("192.0.2.10", "198.51.100.53", 48000, 53, query)
	next := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(next, 8)
	wire.udp("192.0.2.10", "198.51.100.53", 48000, 53, next)
	wire.conversation("192.0.2.10", "198.51.100.20", 48001, 22, false,
		bookMessage{false, "SSH-2.0-fixture-client\r\n"}, bookMessage{true, "SSH-2.0-fixture-server\r\n"})
	ntp := make([]byte, 48)
	ntp[0] = 4<<3 | 3
	wire.udp("192.0.2.10", "198.51.100.123", 48000, 123, ntp)
	enip := make([]byte, 24)
	binary.LittleEndian.PutUint16(enip, 0x0063)
	copy(enip[12:], "private!")
	wire.udp("192.0.2.10", "198.51.100.10", 48000, 44818, enip)
	var reference string
	for _, setup := range []struct {
		workers int
		budget  int64
		private bool
	}{{1, 0, false}, {4, 1, false}, {4, 1, true}} {
		t.Run(fmt.Sprintf("%d/%d/%t", setup.workers, setup.budget, setup.private), func(t *testing.T) {
			out := t.TempDir()
			cfg := ultimateCaptureConfig(out, setup.workers, 0)
			cfg.DecoderConfig.ProtocolEvidence = true
			cfg.DecoderConfig.MaxAggregateStateBytes = setup.budget
			cfg.ConnectionSnapshotPackets = 1
			cfg.DecoderConfig.IncludeDecoders = "Connection,DNS,SSH,ENIP,NTP"
			if setup.private {
				cfg.DecoderConfig.IncludeDecoders = "Connection,DNS,ENIP,NTP"
				cfg.DecoderConfig.ObservationProfile = "numerical"
			}
			if err := New(cfg).CollectPcap(path); err != nil {
				t.Fatal(err)
			}
			dns := bookRecords(t, out, "DNS", func() *types.DNS { return new(types.DNS) })
			ntps := bookRecords(t, out, "NTP", func() *types.NTP { return new(types.NTP) })
			enips := bookRecords(t, out, "ENIP", func() *types.ENIP { return new(types.ENIP) })
			conns := bookRecords(t, out, "Connection", func() *types.Connection { return new(types.Connection) })
			if len(ntps) != 1 || len(enips) != 1 || len(enips[0].SenderContext) != 0 {
				t.Fatalf("NTP/ENIP: %v / %v", ntps, enips)
			}
			for _, r := range []interface {
				GetCommunityID() string
				GetEvidence() *types.ProtocolEvidence
				GetSrcIP() string
			}{ntps[0], enips[0]} {
				seen := false
				for _, c := range conns {
					seen = seen || c.Checkpoint.Final && c.ObservationID == r.GetEvidence().GetParentObservationID() && c.CommunityID == r.GetCommunityID()
				}
				if !seen || r.GetCommunityID() == "" || setup.private != strings.HasPrefix(r.GetSrcIP(), "anon:") {
					t.Fatalf("NTP/ENIP ownership: %v", r)
				}
			}
			if len(dns) != 2 {
				t.Fatalf("DNS count: %d", len(dns))
			}
			for i, d := range dns {
				e := d.GetEvidence()
				if e.GetAvailability() != "packet" || e.GetInputPacketOrdinal() != uint64(i+1) || e.GetTransportProtocol() != 17 || e.GetParentObservationID() == "" {
					t.Fatalf("DNS evidence: %v", e)
				}
				if setup.private && (!strings.HasPrefix(d.SrcIP, "anon:") || len(d.Questions) != 0 || len(d.RawMessage) != 0 || !strings.HasPrefix(e.NetworkScope, "anon:")) {
					t.Fatal("numerical DNS retained input identifiers or content")
				}
				seen := false
				for _, c := range conns {
					if c.ObservationID == e.ParentObservationID && c.Checkpoint.InputPacketOrdinal == uint64(i+1) {
						counts := c.GetProtocolCounts().GetPacket()
						if len(counts) != 1 || counts[0].RecordType != types.Type_NC_DNS || counts[0].Count != uint64(i+1) || c.ProtocolCounts.CaptureFinalAvailable {
							t.Fatalf("DNS checkpoint: %v", c.ProtocolCounts)
						}
						if got := counts[0].Metrics; len(got) != 1 || got[0].Name != "query" || got[0].Samples != uint64(i+1) {
							t.Fatalf("DNS query metrics: %v", got)
						}
						seen = true
					}
				}
				if !seen {
					t.Fatal("DNS parent/checkpoint missing")
				}
			}
			if setup.private {
				return
			}
			if reference != "" && reference != dns[0].Evidence.String() {
				t.Fatalf("worker or spill changed evidence: %s vs %s", reference, dns[0].Evidence)
			}
			reference = dns[0].Evidence.String()
			sshs := bookRecords(t, out, "SSH", func() *types.SSH { return new(types.SSH) })
			if len(sshs) != 2 {
				t.Fatalf("SSH count: %d", len(sshs))
			}
			for _, s := range sshs {
				e := s.GetEvidence()
				if e.GetParentObservationID() == "" || e.GetAvailability() != "capture-final" || e.GetTransportProtocol() != 6 || s.SrcIP == "" || s.DstIP == "" || s.SrcPort == 0 || s.DstPort == 0 || s.CommunityID == "" {
					t.Fatalf("SSH evidence: %v", s)
				}
				seen := false
				for _, c := range conns {
					if c.ObservationID != e.ParentObservationID {
						continue
					}
					counts := c.GetProtocolCounts().GetCaptureFinal()
					if !c.Checkpoint.Final && len(counts) != 0 {
						t.Fatal("stream counts were available before final checkpoint")
					}
					if c.Checkpoint.Final {
						if !c.ProtocolCounts.CaptureFinalAvailable || len(counts) != 1 || counts[0].RecordType != types.Type_NC_SSH || counts[0].Count != 2 {
							t.Fatalf("final SSH count: %v", c.ProtocolCounts)
						}
						seen = true
					}
				}
				if !seen {
					t.Fatal("SSH parent missing")
				}
			}
		})
	}
}

func TestProtocolEvidenceSeparatesReusedHTTPConnection(t *testing.T) {
	wire, path := newBookCapture(t)
	for i, resource := range []string{"/one", "/two"} {
		reusedTuple(wire, uint32(1000+i*100000), "GET "+resource+" HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}
	for _, budget := range []int64{0, 1} {
		cfg := ultimateCaptureConfig(t.TempDir(), 4, 0)
		cfg.DecoderConfig.IncludeDecoders = "Connection,HTTP"
		cfg.DecoderConfig.ProtocolEvidence = true
		cfg.DecoderConfig.HTTPExchangeIDs = true
		cfg.DecoderConfig.MaxAggregateStateBytes = budget
		if err := New(cfg).CollectPcap(path); err != nil {
			t.Fatal(err)
		}
		parents := map[string]uint64{}
		for _, c := range bookRecords(t, cfg.DecoderConfig.Out, "Connection", func() *types.Connection { return new(types.Connection) }) {
			parents[c.ObservationID] = c.GetCheckpoint().GetObservationGeneration()
		}
		rows := bookRecords(t, cfg.DecoderConfig.Out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
		if len(rows) != 2 || len(parents) != 2 || rows[0].ExchangeID == rows[1].ExchangeID {
			t.Fatalf("expected two exchanges on two Connection generations, got %d/%d", len(rows), len(parents))
		}
		for _, r := range rows {
			want := uint64(0)
			if strings.Contains(r.URL, "/two") {
				want = 1
			}
			parent := r.GetEvidence().GetParentObservationID()
			if gen, ok := parents[parent]; !ok || gen != want || r.ParentObservationID != parent {
				t.Fatalf("exchange %q: %v generation %d, want %d", r.URL, r.Evidence, gen, want)
			}
			if want == 0 && (r.Evidence.Availability != "stream-packet" || r.Evidence.InputPacketOrdinal != 9) || want == 1 && (r.Evidence.Availability != "capture-final" || r.Evidence.InputPacketOrdinal != 0) {
				t.Fatalf("expected first exchange at tuple reuse and second at EOF: %v", r.Evidence)
			}
		}
	}
}

func TestNumericalStreamEvidence(t *testing.T) {
	wire, path := newBookCapture(t)
	wire.conversation("192.0.2.10", "198.51.100.20", 48001, 80, false,
		bookMessage{false, "GET /private-test HTTP/1.1\r\nHost: private-test.invalid\r\n\r\n"},
		bookMessage{true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
	wire.conversation("192.0.2.10", "198.51.100.20", 48002, 22, false,
		bookMessage{false, "SSH-2.0-private-test\r\n"}, bookMessage{true, "SSH-2.0-private-test\r\n"})
	cfg := ultimateCaptureConfig(t.TempDir(), 4, 0)
	d := cfg.DecoderConfig
	d.IncludeDecoders = "Connection,HTTP,SSH,Modbus,SMB,TLSClientHello,TLSServerHello"
	d.ProtocolEvidence, d.HTTPExchangeIDs, d.ObservationProfile = true, true, "numerical"
	if err := New(cfg).CollectPcap(path); err != nil {
		t.Fatal(err)
	}
	conns := bookRecords(t, d.Out, "Connection", func() *types.Connection { return new(types.Connection) })
	parents := map[string]string{}
	for _, c := range conns {
		parents[c.ObservationID] = c.CommunityID
	}
	h := bookRecords(t, d.Out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
	s := bookRecords(t, d.Out, "SSH", func() *types.SSH { return new(types.SSH) })
	if len(h) != 1 || len(s) != 2 || h[0].StatusCode != 200 || h[0].ParentObservationID != h[0].GetEvidence().GetParentObservationID() {
		t.Fatal("missing numerical stream data")
	}
	for _, row := range []interface {
		String() string
		GetEvidence() *types.ProtocolEvidence
		GetCommunityID() string
	}{h[0], s[0], s[1]} {
		id := row.GetEvidence().GetParentObservationID()
		if !strings.HasPrefix(id, "anon:") || parents[id] != row.GetCommunityID() || strings.Contains(row.String(), "private-test") || strings.Contains(row.String(), "192.0.2.") {
			t.Fatal("unlinked or unredacted numerical stream record")
		}
	}
}

func TestIncrementalHTTPEvidenceUsesCompletionPacket(t *testing.T) {
	wire, path := newBookCapture(t)
	wire.conversation("192.0.2.10", "198.51.100.20", 48001, 80, false,
		bookMessage{false, "GET / HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n"},
		bookMessage{true, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"},
		bookMessage{true, "cd"})
	cfg := ultimateCaptureConfig(t.TempDir(), 4, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection,HTTP"
	cfg.DecoderConfig.ProtocolEvidence = true
	cfg.DecoderConfig.IncrementalHTTP = true
	cfg.DecoderConfig.MaxRetainedTCPStateBytes = 1 << 20
	cfg.ConnectionSnapshotPackets = 1
	if err := New(cfg).CollectPcap(path); err != nil {
		t.Fatal(err)
	}
	rows := bookRecords(t, cfg.DecoderConfig.Out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
	health := bookJSON[tcp.IncrementalHealth](t, filepath.Join(cfg.DecoderConfig.Out, "TCPIncrementalHealth.json"))
	if health.CompletedTransactions != 1 {
		t.Fatalf("fixture did not exercise incremental HTTP: %+v", health)
	}
	if len(rows) != 1 || rows[0].GetEvidence().GetParentObservationID() == "" || rows[0].GetEvidence().GetAvailability() != "stream-packet" || rows[0].GetEvidence().GetInputPacketOrdinal() != 6 {
		t.Fatalf("expected HTTP to become available on response completion: %v", rows)
	}
	conns := bookRecords(t, cfg.DecoderConfig.Out, "Connection", func() *types.Connection { return new(types.Connection) })
	seen := false
	for _, c := range conns {
		if c.ObservationID != rows[0].Evidence.ParentObservationID || c.Checkpoint.Final {
			continue
		}
		if c.Checkpoint.InputPacketOrdinal < 6 && len(c.GetProtocolCounts().GetPacket()) != 0 {
			t.Fatalf("HTTP count leaked before response completion: %v", c)
		}
		if c.Checkpoint.InputPacketOrdinal == 6 {
			counts := c.GetProtocolCounts().GetPacket()
			seen = len(counts) == 1 && counts[0].RecordType == types.Type_NC_HTTP && counts[0].Count == 1
		}
	}
	if !seen {
		t.Fatal("HTTP metrics missing from response completion checkpoint")
	}
}
