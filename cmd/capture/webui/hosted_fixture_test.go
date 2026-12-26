//go:build !appstore

package webui

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// recordingMux remembers every registered pattern. With a stub it serves the
// stub instead of the registered handlers.
type recordingMux struct {
	*http.ServeMux
	stub     http.Handler
	patterns []string
}

func (m *recordingMux) Handle(pattern string, handler http.Handler) {
	m.patterns = append(m.patterns, pattern)
	if m.stub != nil {
		handler = m.stub
	}
	m.ServeMux.Handle(pattern, handler)
}

func (m *recordingMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(handler))
}

// routeTarget returns a path that a registered pattern serves.
func routeTarget(pattern string) string {
	if _, path, ok := strings.Cut(pattern, " "); ok {
		pattern = path
	}
	return strings.ReplaceAll(pattern, "{id}", "x")
}

const hostedAdminToken = "fixture-administrator-token"

// hostedServer returns a service-mode server with every route registered,
// including the MCP endpoint. It does not listen and starts no workers.
func hostedServer(t *testing.T, config ServiceConfig, stub http.Handler) (*Server, *recordingMux, http.Handler) {
	t.Helper()
	t.Setenv("NC_CONFIG_ROOT", t.TempDir())
	t.Setenv(EnvMCPAdminToken, hostedAdminToken)
	config.DataDir = t.TempDir()
	s := NewServer("127.0.0.1:0", config.DataDir, nil, "", false, false, true, &config, nil, false)
	mux := &recordingMux{ServeMux: http.NewServeMux(), stub: stub}
	s.registerRoutes(mux)
	t.Cleanup(func() {
		if s.mcpCleanup != nil {
			s.mcpCleanup()
		}
	})
	return s, mux, s.middleware(mux.ServeMux)
}

// Every fixture visitor shares one address, so only the token tells them apart.
const hostedAddress = "192.0.2.1"

func asVisitor(digit string) func(*http.Request) {
	return func(r *http.Request) {
		r.RemoteAddr = hostedAddress + ":4321"
		setTestVisitor(r, digit)
	}
}

func asAdministrator(r *http.Request) { r.Header.Set("Authorization", "Bearer "+hostedAdminToken) }

// streamRecorder ends an event stream shortly after its first event.
type streamRecorder struct {
	*httptest.ResponseRecorder
	end context.CancelFunc
}

func (w streamRecorder) Flush() {
	w.ResponseRecorder.Flush()
	if strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
		time.AfterFunc(100*time.Millisecond, w.end)
	}
}

func send(h http.Handler, method, target, body string, prepare ...func(*http.Request)) *httptest.ResponseRecorder {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx)
	for _, p := range prepare {
		p(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(streamRecorder{w, cancel}, r)
	return w
}

// storageDirs are the directories that hold a visitor's files.
var storageDirs = []string{"uploads", "results"}

func hostedID(digit string) string { return strings.Repeat(digit, 32) }

// hostedCapture stores a finished analysis as an upload leaves it. Its files
// carry the text "content of <id>".
func hostedCapture(t *testing.T, s *Server, id, visitor string, age time.Duration) *SessionInfo {
	t.Helper()
	content := "content of " + id
	out := filepath.Join(s.serviceConfig.DataDir, "results", id)
	session := &SessionInfo{
		SessionID: id, IP: hostedAddress, visitorHash: testVisitorHash(visitor), UploadTimestamp: time.Now().Add(-age),
		InputFile: filepath.Join(s.serviceConfig.DataDir, "uploads", id, "input.pcap"), InputFilename: "capture-" + id + ".pcap",
		OutputDir: out, Status: StatusCompleted, ResultsReady: true, ShareUrl: "/view/" + id,
	}
	for _, path := range []string{
		session.InputFile,
		filepath.Join(out, "netcap.log"),
		filepath.Join(out, "errors.log"),
		filepath.Join(out, "files", "text", "plain", "artifact.txt"),
		filepath.Join(out, "tcp", "http", "192.0.2.10-1000--192.0.2.20-80.bin"),
		filepath.Join(out, "network", "icmpv4", "192.0.2.10---192.0.2.20-.bin"),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTimelineAuditFile(t, out, "HTTP", types.Type_NC_HTTP, []proto.Message{&types.HTTP{Timestamp: 1, Method: "GET", URL: content, SrcIP: "192.0.2.10", DstIP: "192.0.2.20"}})
	writeTimelineAuditFile(t, out, "Alert", types.Type_NC_Alert, []proto.Message{&types.Alert{Timestamp: 1, Name: content, RuleName: content, Severity: "high"}})
	s.sessionManager.AddSession(session)
	if err := s.sessionManager.SaveSessionMetadata(id); err != nil {
		t.Fatal(err)
	}
	return session
}

// showsCapture reports whether a response carries content or the ID of a capture.
func showsCapture(w *httptest.ResponseRecorder, id string) bool {
	content := "content of " + id
	for _, form := range []string{id, content, hex.EncodeToString([]byte(content)), base64.StdEncoding.EncodeToString([]byte(content))} {
		if strings.Contains(w.Body.String(), form) {
			return true
		}
	}
	return false
}
