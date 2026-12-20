//go:build !linux

package collector

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/exitcode"
	"github.com/dreadl0ck/netcap/internal/reassembly"
)

// replayAsLive serves a capture file through CollectLive's libpcap handle.
func replayAsLive(t *testing.T, input string) {
	t.Helper()
	previous := openLiveHandle
	openLiveHandle = func(string, int, bool, time.Duration, int) (*pcap.Handle, error) { return pcap.OpenOffline(input) }
	t.Cleanup(func() { openLiveHandle = previous })
}

func TestOpenPcapLiveKernelBuffer(t *testing.T) {
	iface := loopbackInterface(t)
	reference, err := pcap.OpenLive(iface, 1514, false, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
	for _, size := range []int{0, 32 << 20} {
		handle, err := openPcapLive(iface, 1514, false, 50*time.Millisecond, size)
		if err != nil {
			t.Fatal(size, err)
		}
		if handle.LinkType() != reference.LinkType() || handle.SnapLen() != reference.SnapLen() {
			t.Fatal("handle settings differ", size, handle.LinkType(), handle.SnapLen())
		}
		handle.Close()
	}
	// A failure on the buffered path reports what pcap_open_live reports.
	_, direct := pcap.OpenLive("netcap-missing0", 1514, false, 50*time.Millisecond)
	_, buffered := openPcapLive("netcap-missing0", 1514, false, 50*time.Millisecond, 32<<20)
	if direct == nil || buffered == nil || buffered.Error() != direct.Error() {
		t.Fatal(direct, buffered)
	}
}

func TestLiveReassemblyPageBudgetLocalLoss(t *testing.T) {
	for _, mode := range []string{"local", "strict", "incremental"} {
		t.Run(mode, func(t *testing.T) {
			wire, input := newBookCapture(t)
			// Each flow queues one page behind a sequence hole; four exceed two.
			for index := range 4 {
				src, port := fmt.Sprintf("192.0.2.%d", index+1), uint16(45000+index)
				wire.openTCP(src, "198.51.100.1", port, 65000, false)
				wire.packet(src, "198.51.100.1", &layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 65000, Seq: 1011, Ack: 5001, ACK: true, PSH: true, Window: 65535}, strings.Repeat("x", 64), false)
			}
			replayAsLive(t, input)
			out := t.TempDir()
			cfg := ultimateCaptureConfig(out, 2, 0)
			cfg.CaptureEvidence = true
			cfg.LiveMaintenanceInterval = -1 // replayed timestamps are old; wall-clock expiry would race the budget
			cfg.DecoderConfig.IncludeDecoders = "TCP,Connection"
			cfg.DecoderConfig.MaxRetainedReassemblyBytes = 2 * reassembly.PageAllocationBytes
			cfg.DecoderConfig.LocalReassemblyPageLoss = mode != "strict"
			cfg.DecoderConfig.IncrementalHTTP = mode == "incremental"
			err := New(cfg).CollectLive("replay0", "", context.Background())
			if mode == "incremental" {
				if err == nil || !strings.Contains(err.Error(), "incremental HTTP disabled") {
					t.Fatal("live page loss admitted incremental HTTP", err)
				}
				return
			}
			manifest := bookJSON[evidence.CaptureManifest](t, filepath.Join(out, "capture-manifest.json"))
			health := bookJSON[reassembly.PageBudgetHealth](t, filepath.Join(out, "TCPReassemblyPageBudget.json"))
			if !errors.Is(err, reassembly.ErrPageBudget) || !health.Exceeded || health.PeakBytes > health.LimitBytes || manifest.Config.Kind != "live" {
				t.Fatal(err, health, manifest.Config.Kind)
			}
			if mode == "strict" {
				if exitcode.Code(err) != 1 || manifest.Status != "error" {
					t.Fatalf("strict live page budget did not abort: code=%d status=%s", exitcode.Code(err), manifest.Status)
				}
				return
			}
			var partial *localReassemblyCoverageError
			if !errors.As(err, &partial) || exitcode.Code(err) != 2 || manifest.Status != "partial" || manifest.Error != "" || manifest.CoverageError == "" || manifest.AuditStagesGeneration == "" || !manifest.Config.LocalReassemblyPageLoss || manifest.AdmittedPackets != 16 {
				t.Fatalf("live page refusal did not degrade locally: code=%d err=%v manifest=%+v", exitcode.Code(err), err, manifest)
			}
		})
	}
}
