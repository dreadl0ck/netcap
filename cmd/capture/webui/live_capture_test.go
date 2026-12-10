package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/reassembly"
)

func TestLiveReassemblyArgs(t *testing.T) {
	rc := RuntimeConfig{MaxRetainedTCPBytes: liveTCPBytes, MaxRetainedReassemblyBytes: liveReassemblyBytes}
	for _, workers := range []int{0, 1, 10, 64} {
		args := liveReassemblyArgs(rc, workers)
		n := max(1, workers)
		perWorker := int64(liveReassemblyBytes) * 3 / 4 / (int64(n) * reassembly.PageAllocationBytes)
		for _, want := range []string{"-workers=" + strconv.Itoa(n), "-close-pending-timeout=5s", "-close-inactive-timeout=2m0s",
			"-max-buffered-pages-total=" + strconv.FormatInt(perWorker, 10), "-max-buffered-pages-per-conn=" + strconv.FormatInt(min(1024, perWorker/2), 10),
			"-local-reassembly-page-loss=true", "-local-retained-payload-loss=true"} {
			if !slices.Contains(args, want) {
				t.Fatalf("workers=%d: missing %s in %v", workers, want, args)
			}
		}
		// Every worker reaches pressure delivery before the shared budget refuses.
		if int64(n)*perWorker*reassembly.PageAllocationBytes > liveReassemblyBytes*3/4 {
			t.Fatalf("workers=%d: %d pages per worker exceed the pressure share", workers, perWorker)
		}
	}
	rc.IncrementalHTTP = true
	if args := strings.Join(liveReassemblyArgs(rc, 4), " "); strings.Contains(args, "-local-") {
		t.Fatal("loss modes passed with incremental HTTP, which the helper rejects:", args)
	}
}

type helperExit int

func (e helperExit) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e helperExit) ExitCode() int { return int(e) }

// runFakeLiveCapture completes an owned live capture whose helper wrote a
// manifest with status and exited with code.
func runFakeLiveCapture(t *testing.T, status string, code int) (*Server, string) {
	t.Helper()
	interfaces, err := liveInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Skip("no interface discovery available")
	}
	nic := interfaces[0].Name
	t.Setenv("NC_LIVE_INTERFACES", nic)
	s := NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, nil, false)
	s.liveRunner = func(_ context.Context, _ []string, out string) (func() error, error) {
		return func() error {
			manifest := evidence.CaptureManifest{Version: 1, RunID: "live-run", Status: status, AuditStagesGeneration: "stages", IngressPackets: 64885}
			if status == "partial" {
				manifest.CoverageError = "partial TCP reassembly: TCP reassembly page budget exceeded: limit=67108864 bytes"
			} else {
				manifest.Error = "TCP reassembly page budget exceeded: limit=67108864 bytes"
			}
			data, err := json.Marshal(manifest)
			if err == nil {
				err = os.WriteFile(filepath.Join(out, "capture-manifest.json"), data, 0600)
			}
			if err != nil || code == 0 {
				return err
			}
			return helperExit(code)
		}, nil
	}
	w := httptest.NewRecorder()
	body := fmt.Sprintf(`{"interface":%q,"durationSeconds":30,"retentionMB":2}`, nic)
	s.handleOwnedLiveCapture(w, httptest.NewRequest(http.MethodPost, "/api/live-capture", strings.NewReader(body)))
	if w.Code != http.StatusAccepted {
		t.Fatalf("live admission: %d %s", w.Code, w.Body)
	}
	var started struct {
		ID string `json:"session_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	s.wg.Wait()
	return s, started.ID
}

func liveCaptureViews(t *testing.T, s *Server, id string) (ownedLiveCapture, FileInfo) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleOwnedLiveCapture(w, httptest.NewRequest(http.MethodGet, "/api/live-capture?sessionId="+id, nil))
	var live struct {
		Capture ownedLiveCapture `json:"capture"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &live) != nil {
		t.Fatalf("live status: %d %s", w.Code, w.Body)
	}
	listed := httptest.NewRecorder()
	s.handleInputFiles(listed, httptest.NewRequest(http.MethodGet, "/api/files/input", nil))
	var files []FileInfo
	if err := json.Unmarshal(listed.Body.Bytes(), &files); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.ID == id {
			return live.Capture, file
		}
	}
	t.Fatalf("live capture %s not listed: %s", id, listed.Body)
	return ownedLiveCapture{}, FileInfo{}
}

func TestOwnedLiveCapturePartialCoverageCompletesWithWarning(t *testing.T) {
	s, id := runFakeLiveCapture(t, "partial", 2)
	capture, file := liveCaptureViews(t, s, id)
	if !capture.Completed || capture.Error != "" || capture.Warning != liveCoverageWarning || !strings.HasPrefix(capture.Coverage, "partial TCP reassembly:") || capture.Packets == nil || *capture.Packets != 64885 {
		t.Fatalf("partial live capture did not complete with a warning: %+v", capture)
	}
	if !file.IsCompleted || file.Error != nil || file.Coverage != capture.Coverage {
		t.Fatalf("listing hides the coverage warning or reports a failure: %+v", file)
	}
	if err := s.captureReadAdmission(captureSelection{InputFile: capture.InputFile}, false); err != nil {
		t.Fatal("partial live capture is unreadable:", err)
	}
	deleted := httptest.NewRecorder()
	s.handleOwnedLiveCapture(deleted, httptest.NewRequest(http.MethodDelete, "/api/live-capture?sessionId="+id, nil))
	if deleted.Code != http.StatusOK || s.fileCoverage[capture.InputFile] != "" {
		t.Fatalf("delete kept coverage state: %d %s", deleted.Code, deleted.Body)
	}
}

func TestOwnedLiveCaptureFailuresStillError(t *testing.T) {
	for _, tc := range []struct {
		status string
		code   int
	}{{"error", 2}, {"partial", 1}, {"partial", 3}} {
		t.Run(fmt.Sprintf("%s/exit=%d", tc.status, tc.code), func(t *testing.T) {
			s, id := runFakeLiveCapture(t, tc.status, tc.code)
			capture, file := liveCaptureViews(t, s, id)
			if !capture.Completed || !strings.Contains(capture.Error, "exit status "+strconv.Itoa(tc.code)) || capture.Warning != "" || capture.Coverage != "" {
				t.Fatalf("failed live capture was accepted: %+v", capture)
			}
			if file.IsCompleted || file.Error == nil || file.Coverage != "" {
				t.Fatalf("listing hides the failure: %+v", file)
			}
			if err := s.captureReadAdmission(captureSelection{InputFile: capture.InputFile}, false); err == nil {
				t.Fatal("failed live capture became readable")
			}
		})
	}
}
