package collector

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/exitcode"
	"github.com/dreadl0ck/netcap/internal/packetview/testutil"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func writeCaptureFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func collectFixture(t *testing.T, path string, allowPartial bool) (*Collector, string, error) {
	t.Helper()
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.AllowPartialInput = allowPartial
	c := New(cfg)
	return c, out, c.CollectPcap(path)
}

func ethernetUDP(payload []byte, src, dst layers.UDPPort) []byte {
	udp := &layers.UDP{SrcPort: src, DstPort: dst}
	return testutil.Ethernet(testutil.IP(false, false, layers.IPProtocolUDP, testutil.Serialize(udp, gopacket.Payload(payload))))
}

func TestHikariShortNTPCompleteFramesSucceed(t *testing.T) {
	order := binary.LittleEndian
	for _, tc := range []struct {
		name  string
		frame string
		mode  int32
	}{
		{"mode4-4byte", "005056907febfc5b3989411008004540002000004000331141d56a68243a67ff0f17007b007b000cdd271c0000000000000000000000000000000000", 4},
		{"mode7-8byte", "0050569025cdfc5b398941100800454800241bf240002911487c67910ded67ff0f96a9dc007b00104e391700032a0000000000000000000000000000", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame, err := hex.DecodeString(tc.frame)
			if err != nil {
				t.Fatal(err)
			}
			if len(frame) != 60 {
				t.Fatalf("incl_len fixture is %d, want 60", len(frame))
			}
			input := inputPCAPHeader(order, false, 65535, layers.LinkTypeEthernet)
			input = append(input, inputPCAPRecord(order, 1, 0, 60, 60, frame)...)
			path := writeCaptureFixture(t, tc.name+".pcap", input)
			c, out, err := collectFixture(t, path, false)
			if err != nil {
				t.Fatalf("capture failed: %v", err)
			}
			if code := exitcode.Code(err); code != 0 {
				t.Fatalf("exit=%d, want 0", code)
			}
			if !c.captureComplete {
				t.Fatal("capture marked incomplete")
			}
			var report CaptureInputReport
			readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
			if report.Status != "complete" || report.SnapshotTruncated != 0 || report.DecodeErrors != 0 || report.ReadErrors != 0 || report.ProcessedPackets != 1 || !report.ReachedEOF {
				t.Fatalf("short NTP classified as partial input: %+v", report)
			}
			records := bookRecords(t, out, "NTP", func() *types.NTP { return &types.NTP{} })
			if len(records) != 1 || records[0].Mode != tc.mode {
				t.Fatalf("NTP records=%+v", records)
			}
		})
	}
}

func TestShortLayerDecodeOnCompleteFrameIsNotSnapshotTruncation(t *testing.T) {
	order := binary.LittleEndian
	frame := ethernetUDP([]byte{1, 2, 3, 4}, 53000, 53)
	input := inputPCAPHeader(order, false, 65535, layers.LinkTypeEthernet)
	input = append(input, inputPCAPRecord(order, 1, 0, uint32(len(frame)), uint32(len(frame)), frame)...)
	path := writeCaptureFixture(t, "short-dns.pcap", input)
	_, out, err := collectFixture(t, path, false)
	if err != nil {
		t.Fatalf("complete short DNS frame failed capture: %v", err)
	}
	var report CaptureInputReport
	readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
	if report.Status != "complete" || report.SnapshotTruncated != 0 || report.DecodeErrors != 1 || report.ProcessedPackets != 1 {
		t.Fatalf("short DNS on a complete frame misclassified: %+v", report)
	}
}

func TestTruncatedTrailingPCAPRecordContracts(t *testing.T) {
	order := binary.LittleEndian
	good := rawPacketFixture(t, false, 64)
	valid := inputPCAPRecord(order, 1, 0, uint32(len(good)), uint32(len(good)), good)
	trailing := inputPCAPRecord(order, 2, 0, uint32(len(good)), uint32(len(good)), good)
	input := append(inputPCAPHeader(order, false, 262144, layers.LinkTypeEthernet), valid...)
	input = append(input, trailing[:len(trailing)-21]...)
	path := writeCaptureFixture(t, "truncated-eof.pcap", input)

	t.Run("default-strict", func(t *testing.T) {
		_, out, err := collectFixture(t, path, false)
		var coverage *CaptureInputError
		if !errors.As(err, &coverage) || coverage.ExitCode() != 2 {
			t.Fatalf("truncated EOF lost strict rc=2: %v", err)
		}
		if exitcode.Code(err) != 2 {
			t.Fatalf("exit=%d, want 2", exitcode.Code(err))
		}
		var report CaptureInputReport
		readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
		if report.Status != "partial" || report.ReadErrors != 1 || report.ProcessedPackets != 1 || report.ReachedEOF {
			t.Fatalf("default truncated EOF report: %+v", report)
		}
		if udp := bookRecords(t, out, "UDP", func() *types.UDP { return &types.UDP{} }); len(udp) != 1 {
			t.Fatalf("valid prefix lost: %d UDP records", len(udp))
		}
	})

	t.Run("allow-partial-input", func(t *testing.T) {
		c, out, err := collectFixture(t, path, true)
		if err != nil {
			t.Fatalf("tolerant EOF capture failed: %v", err)
		}
		if exitcode.Code(err) != 0 || !c.captureComplete {
			t.Fatalf("tolerant EOF did not complete: err=%v complete=%t", err, c.captureComplete)
		}
		var report CaptureInputReport
		readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
		if report.Status != "complete" || report.ReadErrors != 0 || report.ProcessedPackets != 1 || !report.ReachedEOF {
			t.Fatalf("tolerant EOF report: %+v", report)
		}
		found := false
		for _, issue := range report.Issues {
			if issue.Kind == "truncated-eof" {
				found = true
			}
		}
		if !found {
			t.Fatalf("tolerant EOF omitted warning issue: %+v", report.Issues)
		}
		if udp := bookRecords(t, out, "UDP", func() *types.UDP { return &types.UDP{} }); len(udp) != 1 {
			t.Fatalf("tolerant EOF lost valid prefix: %d UDP records", len(udp))
		}
	})
}

func TestAllowPartialInputKeepsSnapshotTruncationStrict(t *testing.T) {
	frame := rawPacketFixture(t, true, 64)
	input := append(inputPCAPHeader(binary.LittleEndian, false, 65535, 1), inputPCAPRecord(binary.LittleEndian, 1, 0, 64, 128, frame)...)
	path := writeCaptureFixture(t, "snapshot.pcap", input)
	_, out, err := collectFixture(t, path, true)
	var coverage *CaptureInputError
	if !errors.As(err, &coverage) || coverage.ExitCode() != 2 {
		t.Fatalf("allow-partial-input hid snapshot truncation: %v", err)
	}
	var report CaptureInputReport
	readInputJSON(t, filepath.Join(out, "capture-input.json"), &report)
	if report.Status != "partial" || report.SnapshotTruncated != 1 {
		t.Fatalf("snapshot truncation report: %+v", report)
	}
}
