package webui

import (
	"net/http"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
)

func yaraScopeRouter(s *Server) http.Handler {
	mux := http.NewServeMux()
	s.handleAPI(mux, "/api/yara/status", s.handleYaraStatus)
	s.handleAPI(mux, "/api/yara/rules", s.handleYaraRules)
	s.handleAPI(mux, "/api/yara/scan", s.handleYaraScan)
	s.handleAPI(mux, "/api/yara/scan-file", s.handleYaraScanFile)
	return s.captureSelectionMiddleware(mux)
}

func TestYaraStatusAndRulesAcceptMultiCaptureScope(t *testing.T) {
	f := newMultiFixture(t)
	f.h = yaraScopeRouter(f.s)
	status := get(t, f.h, "/api/yara/status?scope=all")
	if status.Code != http.StatusOK {
		t.Fatalf("status scope=all: %d %s", status.Code, status.Body.String())
	}
	body := decodeBody(t, status)
	if body["available"] != file.YaraAvailable() {
		t.Fatalf("status available = %v, YaraAvailable = %v", body["available"], file.YaraAvailable())
	}
	rules := get(t, f.h, "/api/yara/rules?scope="+f.idA+"&scope="+f.idB)
	if rules.Code != http.StatusOK {
		t.Fatalf("rules capture set: %d %s", rules.Code, rules.Body.String())
	}
}

func TestYaraScanMultiCaptureIsNotRejectedAsSingleCapture(t *testing.T) {
	f := newMultiFixture(t)
	f.h = yaraScopeRouter(f.s)
	w := postJSON(t, f.h, "/api/yara/scan?scope=all", nil)
	if w.Code == http.StatusConflict {
		t.Fatalf("scan scope=all was rejected as single-capture: %s", w.Body.String())
	}
	if file.YaraAvailable() {
		if w.Code != http.StatusOK && w.Code != http.StatusBadRequest {
			t.Fatalf("scan scope=all: %d %s", w.Code, w.Body.String())
		}
		return
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("noyara scan scope=all: %d %s", w.Code, w.Body.String())
	}
}
