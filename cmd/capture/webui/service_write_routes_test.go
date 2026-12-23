//go:build !appstore

package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var reached = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })

func refusedWrite(w *httptest.ResponseRecorder) bool {
	var body map[string]string
	return w.Code == http.StatusForbidden && strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") &&
		json.Unmarshal(w.Body.Bytes(), &body) == nil && len(body) == 1 && body["error"] != ""
}

var writeMethods = []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// Every registered route must refuse writes in service mode unless
// serviceWriteRoutes lists the method and pattern.
func TestServiceModeRefusesWritesOutsideTheAllowlist(t *testing.T) {
	_, mux, h := hostedServer(t, ServiceConfig{}, reached)
	if len(mux.patterns) < 150 {
		t.Fatalf("only %d routes registered", len(mux.patterns))
	}
	served := map[string]bool{}
	for _, pattern := range mux.patterns {
		target := routeTarget(pattern)
		for _, method := range append(writeMethods, "PROPFIND") {
			w := send(h, method, target, "{}")
			route := method + " " + target
			if serviceWriteRoutes[route] {
				served[route] = true
				if w.Code != http.StatusTeapot {
					t.Errorf("%s is allowlisted but answered %d", route, w.Code)
				}
			} else if !refusedWrite(w) {
				t.Errorf("%s is neither on serviceWriteRoutes nor refused with a JSON 403: %d %q", route, w.Code, w.Body)
			}
		}
		if w := send(h, http.MethodGet, target, ""); w.Code != http.StatusTeapot {
			t.Errorf("GET %s answered %d", target, w.Code)
		}
	}
	for route := range serviceWriteRoutes {
		if !served[route] {
			t.Errorf("serviceWriteRoutes lists %s, which is not registered", route)
		}
	}
}

// Settings that all visitors share stay read-only for them.
func TestServiceModeSharedSettingsAreReadOnly(t *testing.T) {
	_, mux, h := hostedServer(t, ServiceConfig{}, reached)
	for _, target := range []string{
		"/api/config/bpf", "/api/config/debug", "/api/config/payload", "/api/features", "/api/analysis/settings",
		"/api/decoders/config", "/api/decoders/config/load", "/api/decoders/config/upload", "/api/decoders/config/save-as",
		"/api/harvesters/config", "/api/harvesters/presets/load", "/api/proto/search-paths", "/api/proto/upload", "/api/proto/mappings",
		"/api/dashboards", "/api/dashboards/x", "/api/rules", "/api/rules/x", "/api/rule-sets/x", "/api/rules/execute-all",
		"/api/dbs/update", "/api/dbs/geoip", "/api/yara/rules/upload", "/api/yara/rules/x.yar",
		"/api/service-signatures/user", "/api/injection-rules", "/api/stop-capture", "/api/live-capture",
	} {
		if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, target, nil)); pattern == "" || pattern == "/" {
			t.Errorf("%s is not registered", target)
		}
		for _, method := range writeMethods {
			if w := send(h, method, target, "{}"); !refusedWrite(w) {
				t.Errorf("%s %s: %d %q", method, target, w.Code, w.Body)
			}
		}
	}
}

func TestWriteGateLeavesLocalModeAndAdministratorAlone(t *testing.T) {
	_, _, h := hostedServer(t, ServiceConfig{}, reached)
	if w := send(h, http.MethodPost, "/api/config/bpf", "{}", asAdministrator); w.Code != http.StatusTeapot {
		t.Fatalf("administrator: %d %q", w.Code, w.Body)
	}
	if w := send(h, http.MethodPost, "/api/config/bpf", "{}", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }); !refusedWrite(w) {
		t.Fatalf("unknown token: %d %q", w.Code, w.Body)
	}

	local := NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, nil, false)
	mux := http.NewServeMux()
	mux.Handle("/", reached)
	h = local.serviceWriteGate(mux, mux)
	for _, method := range writeMethods {
		if w := send(h, method, "/api/config/bpf", "{}"); w.Code != http.StatusTeapot {
			t.Fatalf("local %s: %d", method, w.Code)
		}
	}
}

// Reading a route must not change settings either: the shared files and
// switches are the same after every GET.
func TestServiceModeReadsKeepSharedSettings(t *testing.T) {
	s, mux, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	hostedCapture(t, s, hostedID("1"), "a", 0)
	settings := func() string {
		var state []string
		for _, root := range []string{os.Getenv("NC_CONFIG_ROOT"), s.serviceConfig.DataDir} {
			err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if name := entry.Name(); path == filepath.Join(s.serviceConfig.DataDir, "results") || path == filepath.Join(s.serviceConfig.DataDir, "uploads") {
					return filepath.SkipDir
				} else if !entry.IsDir() {
					data, readErr := os.ReadFile(path)
					state = append(state, name+"="+string(data))
					return readErr
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(state)
		s.mu.RLock()
		defer s.mu.RUnlock()
		current, err := json.Marshal(map[string]any{"files": state, "debug": s.debugLogging, "payload": s.payloadCapture, "dpi": s.dpiConfigured,
			"geo": s.geoProvidersOverride, "features": s.features.List(), "outDir": s.outDir, "active": s.activeInputFile, "proto": currentProtobufSettings()})
		if err != nil {
			t.Fatal(err)
		}
		return string(current)
	}
	before := settings()
	for _, pattern := range mux.patterns {
		send(h, http.MethodGet, routeTarget(pattern)+"?sessionId="+hostedID("1"), "", func(r *http.Request) { setTestVisitor(r, "a") })
		if after := settings(); after != before {
			t.Fatalf("GET %s changed shared settings:\n%s\n%s", pattern, before, after)
		}
	}
}

func TestVisitorRequestBodiesAreBounded(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	hostedCapture(t, s, hostedID("1"), "a", 0)
	visitor := func(r *http.Request) { setTestVisitor(r, "a") }
	report := func(size int) *httptest.ResponseRecorder {
		return send(h, http.MethodPost, "/api/report-issue", `{"sessionId":"`+hostedID("1")+`","description":"`+strings.Repeat("x", size)+`"}`, visitor)
	}
	if w := report(maxServiceRequestBytes); w.Code != http.StatusBadRequest {
		t.Fatalf("oversized report: %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(s.serviceConfig.DataDir, "issues")); !os.IsNotExist(err) {
		t.Fatal("oversized report was stored", err)
	}
	if w := report(100); w.Code != http.StatusOK {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
}
