//go:build !appstore

package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A capture is only served to the visitor whose token uploaded it. Both
// fixture visitors send the same address.
func TestCapturesStayWithTheirVisitorOnEveryRoute(t *testing.T) {
	s, mux, h := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxAnalysisHour: 100}, nil)
	own, other := hostedCapture(t, s, hostedID("1"), "a", 0), hostedCapture(t, s, hostedID("2"), "b", 0)
	visitor := asVisitor("a")
	refused := func(w *httptest.ResponseRecorder) bool {
		return (w.Code == http.StatusForbidden || w.Code == http.StatusNotFound) && !strings.Contains(w.Body.String(), "content of ")
	}

	for _, pattern := range mux.patterns {
		target := routeTarget(pattern)
		for _, query := range []string{"", "?scope=all", "?sessionId=" + own.SessionID} {
			if w := send(h, http.MethodGet, target+query, "", visitor); showsCapture(w, other.SessionID) {
				t.Errorf("GET %s%s shows the other capture: %d", target, query, w.Code)
			}
		}
		if strings.HasSuffix(target, "/") {
			if w := send(h, http.MethodGet, target+other.SessionID, "", visitor); strings.Contains(w.Body.String(), "content of ") {
				t.Errorf("GET %s<other> shows the other capture: %d", target, w.Code)
			}
		}
		if !strings.HasPrefix(target, "/api/") {
			continue
		}
		if w := send(h, http.MethodGet, target+"?sessionId="+other.SessionID, "", visitor); !refused(w) {
			t.Errorf("GET %s?sessionId=<other>: %d %.200s", target, w.Code, w.Body)
		}
		if w := send(h, http.MethodGet, target+"?scope="+own.SessionID+"&scope="+other.SessionID, "", visitor); !refused(w) && !scopeExemptPaths[target] && !strings.HasPrefix(target, "/api/status/") {
			t.Errorf("GET %s?scope=<own>&scope=<other>: %d %.200s", target, w.Code, w.Body)
		}
	}

	// Routes that carry the ID in the path, including downloads and streams.
	for _, target := range []string{
		"/view/%s", "/api/status/%s", "/api/progress/%s", "/api/error-log/%s", "/api/try/session/%s",
		"/api/download/%s", "/api/files/input/download/%s",
		"/api/extracted-files/download/text%%2Fplain%%2Fartifact.txt?sessionId=%s", "/api/extracted-files/download-all?sessionId=%s",
		"/api/audit/HTTP/stream?sessionId=%s", "/api/audit/HTTP/follow?sessionId=%s", "/api/alerts/stream?sessionId=%s",
	} {
		format := strings.ReplaceAll(target, "%%", "%")
		if w := send(h, http.MethodGet, strings.Replace(format, "%s", other.SessionID, 1), "", visitor); !refused(w) {
			t.Errorf("%s: %d %.200s", format, w.Code, w.Body)
		}
		if w := send(h, http.MethodGet, strings.Replace(format, "%s", other.SessionID, 1), "", asVisitor("b")); w.Code >= 400 {
			t.Errorf("owner %s: %d %.200s", format, w.Code, w.Body)
		}
	}

	// Allowlisted writes that select a capture in the query or the body.
	source := `{"sessionId":"` + other.SessionID + `","binding":{"runId":"","sourceSHA256":"","manifestSHA256":""}}`
	bodies := map[string]string{
		"POST /api/set-directory":         `{"inputFile":"` + other.InputFile + `"}`,
		"POST /api/reanalyze":             `{"sessionId":"` + other.SessionID + `"}`,
		"POST /api/report-issue":          `{"sessionId":"` + other.SessionID + `","description":"x"}`,
		"POST /api/rules/offline/execute": `{"sessionId":"` + other.SessionID + `","yaml":""}`,
		"POST /api/analyst/catalogue":     `{"sources":[` + source + `],"query":{"kind":"text","value":"content","types":["HTTP"]}}`,
		"POST /api/analyst/occurrences":   `{"source":` + source + `,"type":"HTTP"}`,
		"POST /api/analyst/resolve":       `{"source":` + source + `,"reference":{"version":1,"binding":{"runId":"","sourceSHA256":"","manifestSHA256":""},"type":"HTTP","file":"","fileSHA256":"","ordinal":"0","recordSHA256":"","timestampNs":"0"}}`,
		"POST /api/analyst/workspace":     `{"source":` + source + `,"expectedRevision":0}`,
		"POST /api/analyst/log-review":    `{"source":` + source + `,"file":"netcap.log","start":1,"end":1}`,
		"POST /api/analyst/inspect":       `{"source":` + source + `}`,
	}
	for route := range serviceWriteRoutes {
		method, target, _ := strings.Cut(route, " ")
		if !strings.HasPrefix(target, "/api/") {
			continue
		}
		if body, ok := bodies[route]; ok {
			if w := send(h, method, target, body, visitor); !refused(w) {
				t.Errorf("%s with the other capture in its body: %d %.200s", route, w.Code, w.Body)
			}
		}
		if method == http.MethodDelete {
			target += other.SessionID
		}
		if w := send(h, method, target+"?sessionId="+other.SessionID, "{}", visitor); !refused(w) {
			t.Errorf("%s?sessionId=<other>: %d %.200s", route, w.Code, w.Body)
		}
	}
	for _, path := range []string{other.InputFile, filepath.Join(other.OutputDir, "Alert.ncap.gz")} {
		if _, err := os.Stat(path); err != nil {
			t.Error("the other capture changed", err)
		}
	}
}

// Parameters that name a file inside the selected capture cannot select a file
// anywhere else.
func TestCaptureParametersStayInsideTheSelectedCapture(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	own, other := hostedCapture(t, s, hostedID("1"), "a", 0), hostedCapture(t, s, hostedID("2"), "b", 0)
	for _, path := range []string{"tcp", "network"} {
		if err := os.RemoveAll(filepath.Join(own.OutputDir, path)); err != nil {
			t.Fatal(err)
		}
	}
	peers := "&srcIP=192.0.2.10&srcPort=1000&dstIP=192.0.2.20&dstPort=80"
	conversation := func(route, protocol, id, visitor string) (bool, *httptest.ResponseRecorder) {
		w := send(h, http.MethodGet, "/api/connections/"+route+"?sessionId="+id+peers+"&protocol="+url.QueryEscape(protocol), "", asVisitor(visitor))
		var body struct {
			Exists bool `json:"exists"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("%s %q: %d %s", route, protocol, w.Code, w.Body)
		}
		return body.Exists, w
	}
	for route, protocols := range map[string][]string{
		"conversation":         {"../" + other.SessionID + "/tcp", "..", ".", "tcp/../../" + other.SessionID},
		"network-conversation": {"../../" + other.SessionID + "/network/icmpv4", "../..", ".."},
	} {
		for _, protocol := range protocols {
			if exists, w := conversation(route, protocol, own.SessionID, "a"); exists {
				t.Errorf("%s protocol=%q left the selected capture: %s", route, protocol, w.Body)
			}
		}
	}
	for route, protocol := range map[string]string{"conversation": "TCP", "network-conversation": "ICMPv4"} {
		if exists, w := conversation(route, protocol, other.SessionID, "b"); !exists || !showsCapture(w, other.SessionID) {
			t.Errorf("owner %s: %s", route, w.Body)
		}
	}
	for _, route := range []string{"/api/chart/fields?field=URL", "/api/chart/data?field=URL"} {
		for typ, status := range map[string]int{"../" + other.SessionID + "/HTTP": http.StatusBadRequest, "HTTP": http.StatusOK} {
			if w := send(h, http.MethodGet, route+"&sessionId="+own.SessionID+"&type="+url.QueryEscape(typ), "", asVisitor("a")); w.Code != status {
				t.Errorf("%s type=%q: %d %.200s", route, typ, w.Code, w.Body)
			}
		}
	}
}

func TestMCPEndpointNeedsTheAdministratorToken(t *testing.T) {
	_, mux, h := hostedServer(t, ServiceConfig{}, nil)
	endpoints := 0
	for _, pattern := range mux.patterns {
		if !strings.HasPrefix(pattern, "/mcp") {
			continue
		}
		endpoints++
		for _, method := range append(writeMethods, http.MethodGet) {
			for name, prepare := range map[string]func(*http.Request){
				"visitor":     asVisitor("a"),
				"other token": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+hostedAdminToken+"x") },
			} {
				if w := send(h, method, pattern, "{}", prepare); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
					t.Errorf("%s %s as %s: %d", method, pattern, name, w.Code)
				}
			}
		}
	}
	if endpoints != 3 {
		t.Fatalf("%d MCP endpoints", endpoints)
	}
	if w := send(h, http.MethodGet, "/mcp/metrics", "", asAdministrator); w.Code != http.StatusOK {
		t.Fatalf("administrator: %d", w.Code)
	}
}
