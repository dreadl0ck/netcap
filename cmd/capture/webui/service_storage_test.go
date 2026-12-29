//go:build !appstore

package webui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
	"gopkg.in/yaml.v2"
)

func init() {
	// A helper that fills the disk until it is stopped.
	if out := os.Getenv("NETCAP_TEST_DISK_FILLER"); out != "" {
		for i := 0; i < 600; i++ {
			_ = os.WriteFile(filepath.Join(out, "files", "part-"+time.Now().Format("150405.000000000")), make([]byte, 64<<10), 0o600)
			time.Sleep(50 * time.Millisecond)
		}
		os.Exit(0)
	}
}

func TestStorageLimitStopsARunningAnalysis(t *testing.T) {
	old := storageCheckInterval
	storageCheckInterval = 20 * time.Millisecond
	t.Cleanup(func() { storageCheckInterval = old })
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxStorageBytes: 1 << 20}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	t.Setenv("NETCAP_TEST_DISK_FILLER", session.OutputDir)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	s.runOfflineCaptureHelper(&AnalysisJob{SessionID: session.SessionID, InputFile: session.InputFile, OutputDir: session.OutputDir}, executable, nil, 0)
	if time.Since(started) > 20*time.Second {
		t.Fatal("the helper ran to its end")
	}
	got, _ := s.sessionManager.GetSession(session.SessionID)
	if got.Status != StatusFailed || !strings.Contains(got.ErrorMessage, "Storage limit") {
		t.Fatalf("status %s %q", got.Status, got.ErrorMessage)
	}
	if _, err := os.Stat(filepath.Join(session.OutputDir, "files")); !os.IsNotExist(err) {
		t.Fatalf("output still uses the disk: %v", err)
	}
}

func TestVisitorExtractionIsLimited(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxExtractedBytes: 1000, MaxExtractedFiles: 7}, nil)
	limits := func(id string) file.SizeLimitsConfig {
		t.Helper()
		raw, err := snapshotArtifactConfig()
		if err != nil {
			t.Fatal(err)
		}
		job := &AnalysisJob{SessionID: id, ArtifactConfig: raw}
		if err := s.limitExtraction(job); err != nil {
			t.Fatal(err)
		}
		var cfg file.Config
		if err := yaml.UnmarshalStrict(job.ArtifactConfig, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.FileExtraction.SizeLimits
	}
	hostedCapture(t, s, hostedID("1"), "a", 0)
	if got := limits(hostedID("1")); got.MaxTotalBytes != 1000 || got.MaxFilesPerSession != 7 {
		t.Fatalf("visitor limits %+v", got)
	}
	s.sessionManager.AddSession(&SessionInfo{SessionID: hostedID("2"), IP: "system", IsPreloaded: true})
	if got := limits(hostedID("2")); got.MaxTotalBytes != 0 || got.MaxFilesPerSession != 0 {
		t.Fatalf("demo limits %+v", got)
	}
}

func TestHostedRecordScanEnds(t *testing.T) {
	old := hostedAuditTimeout
	hostedAuditTimeout = -time.Second
	t.Cleanup(func() { hostedAuditTimeout = old })
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	w := send(h, http.MethodGet, "/api/audit/HTTP/stream?sessionId="+session.SessionID, "", asVisitor("a"))
	if strings.Contains(w.Body.String(), "event: record") || strings.Contains(w.Body.String(), "event: complete") || !strings.Contains(w.Body.String(), "event: error") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
