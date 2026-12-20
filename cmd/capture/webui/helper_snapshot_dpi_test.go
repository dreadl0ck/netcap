package webui

import (
	"testing"

	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/internal/ja4plusadapter"
)

// The snapshot records whether this build could run DPI, so a session reports
// what its analysis actually did even when the server later changes.
func TestJobSettingsRecordDPIAvailability(t *testing.T) {
	for _, requested := range []bool{false, true} {
		s := &Server{dpiConfigured: requested}
		snapshot, err := s.snapshotJobSettings()
		if err != nil {
			t.Fatal(err)
		}
		if snapshot.DPI != requested || snapshot.DPISupported == nil || *snapshot.DPISupported != dpi.HasDPISupport() {
			t.Fatalf("requested=%v: snapshot dpi=%v supported=%v", requested, snapshot.DPI, snapshot.DPISupported)
		}
		if snapshot.JA4PlusSupported == nil || *snapshot.JA4PlusSupported != ja4plusadapter.Enabled {
			t.Fatal("JA4+ availability not captured")
		}
	}
}
