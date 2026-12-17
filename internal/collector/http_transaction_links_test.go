package collector

import (
	"fmt"
	"path/filepath"
	"sort"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

// TestHTTPTransactionLinks checks NC03: keep-alive exchanges on one
// packet-owned connection are verified links with distinct transactions.
func TestHTTPTransactionLinks(t *testing.T) {
	wire, path := newBookCapture(t)
	request := func(resource string) string { return "GET " + resource + " HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n" }
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	reusedTuple(wire, 1000, request("/a")+request("/b"), response+response)
	for _, budget := range []int64{0, 1} {
		for _, incremental := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/%t", budget, incremental), func(t *testing.T) {
				cfg := ultimateCaptureConfig(t.TempDir(), 4, 0)
				cfg.DecoderConfig.IncludeDecoders = "Connection,HTTP"
				cfg.DecoderConfig.ProtocolEvidence = true
				cfg.DecoderConfig.HTTPExchangeIDs = true
				cfg.DecoderConfig.IncrementalHTTP = incremental
				cfg.DecoderConfig.MaxAggregateStateBytes = budget
				cfg.CaptureEvidence = true
				if err := New(cfg).CollectPcap(path); err != nil {
					t.Fatal(err)
				}
				manifest := bookJSON[struct {
					Capabilities []struct {
						Name    string
						Enabled bool
					}
				}](t, filepath.Join(cfg.DecoderConfig.Out, "capture-manifest.json"))
				enabled := map[string]bool{}
				for _, c := range manifest.Capabilities {
					enabled[c.Name] = c.Enabled
				}
				if !enabled["http-transaction-links"] || !enabled["protocol-evidence"] || enabled["connection-snapshot-initial"] {
					t.Fatalf("manifest capabilities: %v", manifest.Capabilities)
				}
				parents := map[string]bool{}
				for _, c := range bookRecords(t, cfg.DecoderConfig.Out, "Connection", func() *types.Connection { return new(types.Connection) }) {
					parents[c.ObservationID] = true
				}
				rows := bookRecords(t, cfg.DecoderConfig.Out, "HTTP", func() *types.HTTP { return new(types.HTTP) })
				sort.Slice(rows, func(i, j int) bool { return rows[i].URL < rows[j].URL })
				if len(rows) != 2 || rows[0].TransactionID == rows[1].TransactionID {
					t.Fatalf("want two transactions: %v", rows)
				}
				for i, r := range rows {
					if !parents[r.ParentObservationID] || r.LinkStatus != "verified" || r.LinkSource != "net-capture" ||
						r.TransactionID == "" || r.TransactionID != r.ExchangeID || r.TransactionSequence != uint32(i+1) {
						t.Fatalf("exchange %q: parent %q link %q/%q transaction %q/%d", r.URL, r.ParentObservationID, r.LinkStatus, r.LinkSource, r.TransactionID, r.TransactionSequence)
					}
				}
			})
		}
	}
	// Legacy output without exchange IDs carries no link or transaction fields.
	cfg := ultimateCaptureConfig(t.TempDir(), 1, 0)
	cfg.DecoderConfig.IncludeDecoders = "Connection,HTTP"
	if err := New(cfg).CollectPcap(path); err != nil {
		t.Fatal(err)
	}
	for _, r := range bookRecords(t, cfg.DecoderConfig.Out, "HTTP", func() *types.HTTP { return new(types.HTTP) }) {
		if r.LinkStatus != "" || r.LinkSource != "" || r.TransactionID != "" || r.TransactionSequence != 0 {
			t.Fatalf("legacy exchange: %q %q %q", r.LinkStatus, r.LinkSource, r.TransactionID)
		}
	}
}
