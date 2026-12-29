//go:build !appstore

package webui

import (
	"bytes"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func uploadCapture(t *testing.T, h http.Handler, filename string, prepare ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	return uploadBytes(t, h, filename, 4, prepare...)
}

// uploadBytes uploads a capture file of the given size.
func uploadBytes(t *testing.T, h http.Handler, filename string, size int, prepare ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(append([]byte{0xd4, 0xc3, 0xb2, 0xa1}, make([]byte, size-4)...)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return send(h, http.MethodPost, "/api/upload", body.String(), append(prepare, func(r *http.Request) {
		r.Header.Set("Content-Type", form.FormDataContentType())
	})...)
}

func fromAddress(address string) func(*http.Request) {
	return func(r *http.Request) { r.RemoteAddr = address + ":4321" }
}

func TestVisitorsShareTheAnalysisQueue(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60, MaxActivePerVisitor: 2, MaxActiveAnalyses: 3}, nil)
	// Queued captures of the demo itself do not count.
	for _, id := range []string{"7", "8", "9"} {
		s.sessionManager.AddSession(&SessionInfo{SessionID: hostedID(id), IP: "system", IsPreloaded: true, Status: StatusQueued})
	}
	upload := func(visitor, address string, want int) {
		t.Helper()
		if w := uploadCapture(t, h, "x.pcap", asVisitor(visitor), fromAddress(address)); w.Code != want {
			t.Fatalf("visitor %s from %s: %d %s, want %d", visitor, address, w.Code, w.Body, want)
		} else if want != http.StatusOK && (w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"error":"`)) {
			t.Fatalf("refusal without a hint: %v %s", w.Header(), w.Body)
		}
	}
	upload("a", "192.0.2.1", http.StatusOK)
	upload("a", "192.0.2.2", http.StatusOK)
	upload("a", "192.0.2.3", http.StatusTooManyRequests) // same token
	upload("b", "192.0.2.4", http.StatusOK)
	upload("c", "192.0.2.5", http.StatusServiceUnavailable) // all visitors together
	if names := storedEntries(t, s, "uploads"); len(names) != 3 {
		t.Fatalf("refused uploads left files: %v", names)
	}

	job := <-s.jobQueue
	job.processingDone()
	s.recordAnalysisFailure(job, "ended", "")
	upload("d", "192.0.2.1", http.StatusOK)
	(<-s.jobQueue).processingDone()
	s.sessionManager.maxActiveAnalyses = 0
	upload("e", "192.0.2.4", http.StatusOK)
	upload("f", "192.0.2.4", http.StatusTooManyRequests) // same address
	s.sessionManager.maxActivePerVisitor = 0
	upload("f", "192.0.2.4", http.StatusOK)
}

func TestHostedUploadSizeIsLimited(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60}, nil)
	for _, size := range []int{1025, 1 << 20} {
		if w := uploadBytes(t, h, "x.pcap", size, asVisitor("a")); w.Code != http.StatusBadRequest {
			t.Errorf("%d bytes: %d %s", size, w.Code, w.Body)
		}
	}
	for _, dir := range storageDirs {
		if names := storedEntries(t, s, dir); len(names) != 0 {
			t.Errorf("refused uploads left %v in %s", names, dir)
		}
	}
	if w := uploadBytes(t, h, "x.pcap", 1024, asVisitor("a")); w.Code != http.StatusOK {
		t.Errorf("1024 bytes: %d %s", w.Code, w.Body)
	}
	(<-s.jobQueue).processingDone()
}

func TestReanalysisCountsTowardsVisitorLimits(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxAnalysisHour: 100, SessionExpiry: 60, MaxActivePerVisitor: 1, AnalysisTimeout: time.Minute}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	reanalyze := func(want int, prepare ...func(*http.Request)) {
		t.Helper()
		if w := send(h, http.MethodPost, "/api/reanalyze", `{"sessionId":"`+session.SessionID+`"}`, append([]func(*http.Request){asVisitor("a")}, prepare...)...); w.Code != want {
			t.Fatalf("%d %s, want %d", w.Code, w.Body, want)
		}
	}
	reanalyze(http.StatusOK)
	reanalyze(http.StatusTooManyRequests)
	if names := storedEntries(t, s, "results"); len(names) != 2 {
		t.Fatalf("refused reanalysis left files: %v", names)
	}
	reanalyze(http.StatusOK, asAdministrator)
	for range 2 {
		job := <-s.jobQueue
		if job.timeLimit != time.Minute {
			t.Fatalf("time limit %s", job.timeLimit)
		}
		job.processingDone()
		s.recordAnalysisFailure(job, "ended", "")
	}
	// The hourly number covers the parent and both children.
	s.sessionManager.maxAnalysisHour = 3
	reanalyze(http.StatusTooManyRequests)
}

// An hourly number of 0 means unlimited, for uploads and for reanalysis.
func TestHourlyLimitCanBeDisabled(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, SessionExpiry: 60}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	for range 2 {
		if w := uploadCapture(t, h, "x.pcap", asVisitor("a")); w.Code != http.StatusOK {
			t.Fatalf("upload: %d %s", w.Code, w.Body)
		}
		if w := send(h, http.MethodPost, "/api/reanalyze", `{"sessionId":"`+session.SessionID+`"}`, asVisitor("a")); w.Code != http.StatusOK {
			t.Fatalf("reanalysis: %d %s", w.Code, w.Body)
		}
	}
	for range 4 {
		(<-s.jobQueue).processingDone()
	}
}

func TestOnlyVisitorAnalysesHaveATimeLimit(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 10, SessionExpiry: 60, AnalysisTimeout: time.Minute}, nil)
	demo := filepath.Join(s.serviceConfig.DataDir, "pcaps")
	if err := os.MkdirAll(demo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(demo, "demo.pcap"), []byte("demo"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.loadPreloadedPcaps()
	if w := uploadCapture(t, h, "x.pcap", asVisitor("a")); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, want := range []time.Duration{0, time.Minute} {
		job := <-s.jobQueue
		job.processingDone()
		if job.timeLimit != want {
			t.Errorf("%s: time limit %s, want %s", filepath.Base(job.InputFile), job.timeLimit, want)
		}
	}
}

func TestAnalysisStopsAtItsTimeLimit(t *testing.T) {
	t.Setenv("NETCAP_TEST_CAPTURE_PROCESS_CHILD", "1")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	job := &AnalysisJob{SessionID: session.SessionID, InputFile: session.InputFile, OutputDir: session.OutputDir, timeLimit: 250 * time.Millisecond}
	started := time.Now()
	s.runOfflineCaptureHelper(job, executable, []string{"-test.run=^TestCaptureProcessShutdownOwnsRunningHelper$", "--"}, time.Minute)
	stored, _ := s.sessionManager.GetSession(session.SessionID)
	if stored.Status != StatusFailed || !strings.Contains(stored.ErrorMessage, "exceeded its 250ms time limit") || time.Since(started) > 20*time.Second {
		t.Fatalf("after %s: %+v", time.Since(started), stored)
	}
	if s.captureProcesses[captureOffline] != nil {
		t.Fatal("the stopped helper kept its slot")
	}
}

func TestRuleEvaluationStopsAtTheTimeLimit(t *testing.T) {
	dir := t.TempDir()
	writeTimelineAuditFile(t, dir, "HTTP", types.Type_NC_HTTP, []proto.Message{&types.HTTP{Timestamp: 1, Method: "GET"}})
	pack := &rules.Config{Rules: []*rules.Rule{{Name: "get", Type: "HTTP", Expression: `Method == "GET"`, Severity: "medium", Enabled: true}}}
	s := &Server{shutdownChan: make(chan struct{})}
	job := &AnalysisJob{OutputDir: dir, SessionID: "fixture", settings: &jobSettings{Rules: pack}, timeLimit: time.Nanosecond}
	if err := s.executeRulesForJob(job); err == nil || !strings.Contains(err.Error(), "exceeded the 1ns time limit") {
		t.Fatalf("expired limit: %v", err)
	}
	job.timeLimit = time.Minute
	if err := s.executeRulesForJob(job); err != nil {
		t.Fatalf("within the limit: %v", err)
	}
}

// Uploads are stored under their session ID; the given name is only a label.
func TestUploadNamesStayInsideTheUploadDirectory(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60}, nil)
	// Uploads are received below the data directory, where cleanup finds
	// interrupted ones; the system's temporary directory is not used.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	for _, name := range []string{"plain.pcap", "../../up.pcap", `..\..\up.pcap`, "/etc/up.pcapng", "a/../../../up.pcapng", ".hidden.pcap"} {
		w := uploadCapture(t, h, name, asVisitor("a"))
		if w.Code != http.StatusOK {
			t.Fatalf("%q: %d %s", name, w.Code, w.Body)
		}
		job := <-s.jobQueue
		job.processingDone()
		session, _ := s.sessionManager.GetSession(job.SessionID)
		want := filepath.Join(s.serviceConfig.DataDir, "uploads", job.SessionID, "input"+filepath.Ext(name))
		if session.InputFile != want || session.InputFilename != filepath.Base(session.InputFilename) || strings.ContainsAny(session.InputFilename, `/\`) {
			t.Errorf("%q stored as %q, named %q", name, session.InputFile, session.InputFilename)
		}
		if err := os.Remove(want); err != nil {
			t.Error(err)
		}
	}
	err := filepath.WalkDir(filepath.Dir(s.serviceConfig.DataDir), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.Contains(entry.Name(), "pcap") {
			t.Errorf("unexpected file %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVisitorTokenIsAPrivateCookie(t *testing.T) {
	_, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60}, nil)
	seen := map[string]bool{}
	for range 2 {
		w := uploadCapture(t, h, "x.pcap", fromAddress(hostedAddress), func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") })
		cookies := w.Result().Cookies()
		if w.Code != http.StatusOK || len(cookies) != 1 {
			t.Fatalf("%d %v", w.Code, cookies)
		}
		token := cookies[0]
		if token.Name != "__Host-"+visitorCookie || len(token.Value) != 64 || !token.HttpOnly || !token.Secure || token.SameSite != http.SameSiteLaxMode {
			t.Fatalf("cookie %+v", token)
		}
		if seen[token.Value] || strings.Contains(w.Body.String(), token.Value) {
			t.Fatal("the token is reused or shown")
		}
		seen[token.Value] = true
		// The same address without the token sees nothing.
		if w := send(h, http.MethodGet, "/api/try/sessions", "", fromAddress(hostedAddress)); strings.Contains(w.Body.String(), "sessionId") {
			t.Fatalf("listed without a token: %s", w.Body)
		}
		if w := send(h, http.MethodGet, "/api/try/sessions", "", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https"); r.AddCookie(token) }); strings.Count(w.Body.String(), `"sessionId"`) != 1 {
			t.Fatalf("owner list: %s", w.Body)
		}
	}
}
