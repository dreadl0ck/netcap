//go:build !appstore

package webui

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// uploadNamed uploads a capture as visitor a and returns its session.
func uploadNamed(t *testing.T, h http.Handler, name string) (sessionID string) {
	t.Helper()
	w := uploadCapture(t, h, name, asVisitor("a"))
	var answer struct {
		SessionID string `json:"sessionId"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer.SessionID == "" {
		t.Fatalf("upload of %q: %d %s", name, w.Code, w.Body)
	}
	return answer.SessionID
}

func recordedUploads(t *testing.T, s *Server) (uploads []uploadMetadata) {
	t.Helper()
	path := filepath.Join(s.serviceConfig.DataDir, uploadMetadataFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	for line := range strings.Lines(string(data)) {
		var m uploadMetadata
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		uploads = append(uploads, m)
	}
	return uploads
}

func TestOriginalFilenameOutlivesTheCapture(t *testing.T) {
	config := *DefaultServiceConfig()
	s, _, h := hostedServer(t, config, nil)
	s.jobQueue = make(chan *AnalysisJob, 10)

	names := []string{"Büro Wien, 3. Stock (März).pcap", `"Quotes" & <tags>.pcapng`}
	ids := []string{uploadNamed(t, h, names[0]), uploadNamed(t, h, names[1])}

	check := func(when string) {
		t.Helper()
		uploads := recordedUploads(t, s)
		if len(uploads) != len(names) {
			t.Fatalf("%s: %d entries, want %d", when, len(uploads), len(names))
		}
		for i, m := range uploads {
			if m.OriginalFilename != names[i] || m.SessionID != ids[i] || m.Size != 4 || time.Since(m.UploadedAt) > time.Minute {
				t.Errorf("%s: entry %d is %+v", when, i, m)
			}
		}
	}
	check("after the upload")
	for _, id := range ids {
		s.sessionManager.sessions[id].Status = StatusCompleted
	}

	if w := send(h, "DELETE", "/api/try/session/"+ids[0], "", asVisitor("a")); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	s.sessionManager.sessions[ids[1]].UploadTimestamp = time.Now().Add(-48 * time.Hour)
	s.removeExpiredSessions()
	for _, dir := range storageDirs {
		if names := storedEntries(t, s, dir); len(names) != 0 {
			t.Errorf("%s keeps %v", dir, names)
		}
	}
	check("after the captures are gone")
}

// The visitor sees the reduced name only, and nobody can fetch the list.
func TestUploadMetadataIsNotServed(t *testing.T) {
	s, mux, h := hostedServer(t, *DefaultServiceConfig(), nil)
	s.jobQueue = make(chan *AnalysisJob, 10)
	id := uploadNamed(t, h, "secret plan.pcap")
	for _, pattern := range mux.patterns {
		for _, query := range []string{"?sessionId=" + id, "?sessionId=" + id + "&path=../../" + uploadMetadataFile + "&file=../../" + uploadMetadataFile} {
			if w := send(h, http.MethodGet, routeTarget(pattern)+query, "", asVisitor("a")); strings.Contains(w.Body.String(), "secret plan.pcap") {
				t.Errorf("GET %s shows the original name", pattern)
			}
		}
	}
}

func TestUploadMetadataLimits(t *testing.T) {
	dir := t.TempDir()
	if err := recordUpload(dir, uploadMetadata{OriginalFilename: strings.Repeat("ü", 1000) + "\xff.pcap"}); err != nil {
		t.Fatal(err)
	}
	s := &Server{serviceConfig: &ServiceConfig{DataDir: dir}}
	if got := recordedUploads(t, s)[0].OriginalFilename; got != strings.Repeat("ü", maxOriginalFilename) {
		t.Errorf("stored name has %d bytes", len(got))
	}
	if err := os.Truncate(filepath.Join(dir, uploadMetadataFile), maxUploadMetadataBytes+1); err != nil {
		t.Fatal(err)
	}
	if err := recordUpload(dir, uploadMetadata{}); err == nil {
		t.Error("the list grows without a limit")
	}
}
