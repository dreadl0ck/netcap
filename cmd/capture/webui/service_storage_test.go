//go:build !appstore

package webui

import (
	"bytes"
	"log"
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

func TestIssueReportsHaveTheirOwnStorageLimit(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxStorageBytes: 1 << 20, MaxIssueStorageBytes: 256 << 10}, nil)
	report := func(id string) int {
		return send(h, http.MethodPost, "/api/report-issue", `{"sessionId":"`+id+`","description":"x"}`, asVisitor("a")).Code
	}
	first, second := hostedCapture(t, s, hostedID("1"), "a", 0), hostedCapture(t, s, hostedID("2"), "a", 0)
	if code := report(first.SessionID); code != http.StatusOK {
		t.Fatal(code)
	}
	if err := os.WriteFile(filepath.Join(s.serviceConfig.DataDir, issuesDir, "large"), make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.checkStorage(0); err != nil {
		t.Fatalf("reports block uploads: %v", err)
	}
	before := len(storedEntries(t, s, issuesDir))
	if code := report(second.SessionID); code != http.StatusServiceUnavailable {
		t.Fatalf("report over the limit answered %d", code)
	}
	if len(storedEntries(t, s, issuesDir)) != before {
		t.Fatal("a refused report was stored")
	}
}

func TestIssueReportCountsItsCopiedRecords(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxIssueStorageBytes: 64 << 10}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	if err := s.checkIssueStorage(session); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(session.OutputDir, "TCP.ncap.gz"), make([]byte, 64<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.checkIssueStorage(session) == nil {
		t.Fatal("the copied records are not counted")
	}
}

func TestFirstCleanupLogsBeforeRemoving(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60, CleanupInterval: 60}, nil)
	expired := hostedCapture(t, s, hostedID("1"), "a", 3*time.Hour)
	issue := filepath.Join(s.serviceConfig.DataDir, issuesDir, "old")
	if err := os.MkdirAll(issue, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-40 * 24 * time.Hour)
	if err := os.Chtimes(issue, old, old); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	s.logFirstCleanup()
	for _, want := range []string{"removing 1 expired sessions, age 3h0m0s to 3h0m0s", "0 stale entries in uploads", "removing 1 stale entries in issues, age 960h0m0s"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log lacks %q: %s", want, out.String())
		}
	}
	if !storedEntries(t, s, "uploads")[expired.SessionID] || !storedEntries(t, s, issuesDir)["old"] {
		t.Fatal("logging removed something")
	}

	close(s.shutdownChan) // the routine makes one pass
	s.wg.Add(1)
	out.Reset()
	s.cleanupRoutine()
	announced, removed := strings.Index(out.String(), "First cleanup: removing 1 expired sessions"), strings.Index(out.String(), "Cleaned up 1 expired sessions")
	if announced < 0 || removed < announced {
		t.Fatalf("removal was not announced first: %s", out.String())
	}
}
