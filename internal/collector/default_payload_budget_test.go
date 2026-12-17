package collector

import (
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/tcp"
	"github.com/dreadl0ck/netcap/types"
)

// E8: with the default payload budget and local loss (the CLI default for
// -read), an ordinary capture completes and reports the bound it ran under.
// TestLocalRetainedPayloadLossPreservesUnrelatedHTTP covers exhaustion.
func TestDefaultRetainedPayloadBudgetReportsBound(t *testing.T) {
	wire, input := newBookCapture(t)
	wire.conversation("192.0.2.2", "198.51.100.1", 45001, 80, false, bookMessage{text: "GET /healthy HTTP/1.1\r\nHost: fixture.test\r\n\r\n"}, bookMessage{server: true, text: "HTTP/1.1 204 No Content\r\n\r\n"})
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "TCP,Connection,HTTP"
	cfg.DecoderConfig.MaxRetainedTCPBytes = defaults.MaxRetainedTCPBytes
	cfg.DecoderConfig.LocalRetainedPayloadLoss = true
	if err := New(cfg).CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	records := bookRecords(t, out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
	if len(records) != 1 || records[0].StatusCode != 204 {
		t.Fatal(records)
	}
	health := bookJSON[tcp.ReassemblyHealth](t, filepath.Join(out, "TCPReassemblyHealth.json")).RetainedPayload
	if health == nil || health.LimitBytes != defaults.MaxRetainedTCPBytes || health.Policy != "discard-or-defer-affected-flow" || health.Exceeded || health.PeakBytes > health.LimitBytes || health.RetainedBytes != 0 {
		t.Fatalf("%+v", health)
	}
}
