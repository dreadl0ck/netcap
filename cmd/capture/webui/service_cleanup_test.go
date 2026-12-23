//go:build !appstore

package webui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func storedEntries(t *testing.T, s *Server, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.serviceConfig.DataDir, dir))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	return names
}

func TestExpiredSessionsLoseUploadAndDerivedOutput(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	expired, running, fresh := hostedCapture(t, s, hostedID("1"), "a", 2*time.Hour), hostedCapture(t, s, hostedID("2"), "a", 2*time.Hour), hostedCapture(t, s, hostedID("3"), "a", 0)
	if err := s.sessionManager.UpdateSessionStatus(running.SessionID, StatusProcessing, "", ""); err != nil {
		t.Fatal(err)
	}
	s.rememberFailedReproduction(&AnalysisJob{SessionID: expired.SessionID}, "failed")
	timelineCache.Lock()
	timelineCache.entries[expired.OutputDir] = &timelineIndexEntry{state: timelineStateReady}
	timelineCache.Unlock()

	s.removeExpiredSessions()
	for _, dir := range storageDirs {
		names := storedEntries(t, s, dir)
		if names[expired.SessionID] {
			t.Errorf("%s keeps the expired session", dir)
		}
		if !names[running.SessionID] || !names[fresh.SessionID] {
			t.Errorf("%s lost a session in use: %v", dir, names)
		}
	}
	if _, ok := s.sessionManager.GetSession(expired.SessionID); ok {
		t.Error("the expired session is still listed")
	}
	timelineCache.Lock()
	cached := timelineCache.entries[expired.OutputDir] != nil
	timelineCache.Unlock()
	if cached || len(s.failedReproductions) != 0 {
		t.Error("memory keeps data of the expired session")
	}

	// The analysis has ended, so the next pass removes its files too.
	if err := s.sessionManager.UpdateSessionStatus(running.SessionID, StatusFailed, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	s.removeExpiredSessions()
	if storedEntries(t, s, "uploads")[running.SessionID] || storedEntries(t, s, "results")[running.SessionID] {
		t.Error("the ended session kept its files")
	}
}

func TestStartRemovesStaleFilesOfEarlierRuns(t *testing.T) {
	earlier, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	stale, recent := hostedCapture(t, earlier, hostedID("1"), "a", 2*time.Hour), hostedCapture(t, earlier, hostedID("2"), "a", time.Minute)
	uploads := filepath.Join(earlier.serviceConfig.DataDir, "uploads")
	spool := filepath.Join(uploads, "netcap-upload-1")
	if err := os.WriteFile(spool, []byte("interrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	for _, path := range []string{spool, filepath.Join(uploads, stale.SessionID)} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}

	config := *earlier.serviceConfig
	config.CleanupInterval = 60
	s := NewServer("127.0.0.1:0", config.DataDir, nil, "", false, false, true, &config, nil, false)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Stop(ctx); err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		left, results := storedEntries(t, s, "uploads"), storedEntries(t, s, "results")
		if !left[recent.SessionID] || !results[recent.SessionID] {
			t.Fatal("files within the retention time were removed")
		}
		if len(left) == 1 && len(results) == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stale files remain: uploads=%v results=%v", left, results)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A long cleanup does not hold up the end of the server; the next start
// continues it.
func TestCleanupEndsWithTheServer(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	stale := filepath.Join(s.serviceConfig.DataDir, "results", "stale")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.removeStaleFiles()
	if !storedEntries(t, s, "results")["stale"] {
		t.Error("cleanup continued after the server had stopped")
	}
}

// Cleanup removes symlinks themselves and leaves their targets alone.
func TestCleanupStaysInsideTheStorageDirectories(t *testing.T) {
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	outside := t.TempDir()
	target := filepath.Join(outside, "kept.txt")
	if err := os.WriteFile(target, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(base, name, to string) {
		if err := os.MkdirAll(base, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, filepath.Join(base, name)); err != nil {
			t.Skip(err)
		}
	}
	for _, dir := range storageDirs {
		base := filepath.Join(s.serviceConfig.DataDir, dir)
		link(base, "linked-directory", outside)
		link(base, "linked-file", target)
		link(filepath.Join(base, "stale"), "nested", outside)
		link(filepath.Join(base, hostedID("1")), "nested", outside)

		if removed, errs := s.deleteSessionFiles(hostedID("1")); len(errs) != 0 || len(removed) != len(storageDirs) {
			t.Fatal(removed, errs)
		}
		root, err := os.OpenRoot(base)
		if err != nil {
			t.Fatal(err)
		}
		if removed := s.removeStaleEntries(root, time.Now().Add(time.Hour)); removed != 3 {
			t.Errorf("%s: removed %d entries, want 3", dir, removed)
		}
		root.Close()
		if names := storedEntries(t, s, dir); len(names) != 0 {
			t.Errorf("%s keeps %v", dir, names)
		}
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "kept" {
		t.Fatal("cleanup followed a symlink", err)
	}
}

func TestOwnerDeletionRemovesTheWholeUpload(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	if w := send(h, "DELETE", "/api/try/session/"+session.SessionID, "", asVisitor("a")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, dir := range storageDirs {
		if names := storedEntries(t, s, dir); len(names) != 0 {
			t.Errorf("%s keeps %v", dir, names)
		}
	}
}
