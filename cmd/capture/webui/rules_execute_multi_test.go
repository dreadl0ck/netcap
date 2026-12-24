package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func rulesMultiRouter(s *Server) http.Handler {
	mux := http.NewServeMux()
	s.handleAPI(mux, "/api/rules/execute", s.handleExecuteRule)
	s.handleAPI(mux, "/api/rules/execute-all", s.handleExecuteAllRules)
	s.handleAPI(mux, "/api/alerts", s.handleAlerts)
	return s.captureSelectionMiddleware(mux)
}

func postJSON(t *testing.T, h http.Handler, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(http.MethodPost, target, &buf)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func rulesMultiFixture(t *testing.T) *multiFixture {
	t.Helper()
	f := newMultiFixture(t)
	writeTimelineAuditFile(t, f.a, "HTTP", types.Type_NC_HTTP, []proto.Message{
		&types.HTTP{Method: "GET", SrcIP: "10.0.0.1", DstIP: "10.0.0.10"},
		&types.HTTP{Method: "GET", SrcIP: "10.0.0.2", DstIP: "10.0.0.10"},
		&types.HTTP{Method: "POST", SrcIP: "10.0.0.3", DstIP: "10.0.0.10"},
	})
	writeTimelineAuditFile(t, f.b, "HTTP", types.Type_NC_HTTP, []proto.Message{
		&types.HTTP{Method: "GET", SrcIP: "10.0.0.4", DstIP: "10.0.0.20"},
		&types.HTTP{Method: "POST", SrcIP: "10.0.0.5", DstIP: "10.0.0.20"},
	})
	f.s.rulesConfig = &rules.Config{Rules: []*rules.Rule{
		{Name: "http-get", Type: "HTTP", Expression: `Method == "GET"`, Enabled: true, Severity: "high"},
		{Name: "http-post", Type: "HTTP", Expression: `Method == "POST"`, Enabled: true, Severity: "medium"},
		{Name: "disabled", Type: "HTTP", Expression: `true`, Enabled: false, Severity: "low"},
	}}
	f.h = rulesMultiRouter(f.s)
	return f
}

func TestExecuteRuleAcrossAllCaptures(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute?scope=all", map[string]string{"ruleId": "http-get"})
	body := decodeBody(t, w)
	if w.Code != http.StatusOK {
		t.Fatalf("execute all captures: %d %s", w.Code, w.Body.String())
	}
	if body["alertsCount"].(float64) != 3 || body["recordsRead"].(float64) != 5 {
		t.Fatalf("combined counts = %v", body)
	}
	results := body["captureResults"].([]any)
	if len(results) != 2 {
		t.Fatalf("captureResults = %v", results)
	}
	byID := map[string]map[string]any{}
	for _, item := range results {
		row := item.(map[string]any)
		capture := row["capture"].(map[string]any)
		byID[capture["id"].(string)] = row
		if capture["name"] == "" {
			t.Fatalf("capture missing name: %v", capture)
		}
	}
	if byID[f.idA]["alertsCount"].(float64) != 2 || byID[f.idB]["alertsCount"].(float64) != 1 {
		t.Fatalf("per-capture alerts = %v", byID)
	}
	if _, err := os.Stat(filepath.Join(f.a, "Alert.ncap.gz")); err != nil {
		t.Fatalf("alerts not written for capture A: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.b, "Alert.ncap.gz")); err != nil {
		t.Fatalf("alerts not written for capture B: %v", err)
	}

	alerts := decodeBody(t, get(t, f.h, "/api/alerts?scope=all&ruleName=http-get"))
	if alerts["totalCount"].(float64) < 3 {
		t.Fatalf("merged alerts = %v", alerts)
	}
	seen := map[string]int{}
	for _, item := range alerts["alerts"].([]any) {
		row := item.(map[string]any)
		for _, id := range captureIDs(row) {
			seen[id]++
		}
	}
	if seen[f.idA] == 0 || seen[f.idB] == 0 {
		t.Fatalf("alerts missing capture attribution: %v", seen)
	}
}

func TestExecuteRuleAcrossCaptureSet(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute?scope="+f.idA+"&scope="+f.idB, map[string]string{"ruleId": "http-get"})
	body := decodeBody(t, w)
	if w.Code != http.StatusOK {
		t.Fatalf("execute capture set: %d %s", w.Code, w.Body.String())
	}
	if body["alertsCount"].(float64) != 3 || len(body["captureResults"].([]any)) != 2 {
		t.Fatalf("combined set counts = %v", body)
	}
}

func TestExecuteAllRulesAcrossAllCaptures(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute-all?scope=all", nil)
	body := decodeBody(t, w)
	if w.Code != http.StatusOK {
		t.Fatalf("execute-all all captures: %d %s", w.Code, w.Body.String())
	}
	if body["totalAlerts"].(float64) != 5 || len(body["captureResults"].([]any)) != 2 {
		t.Fatalf("combined execute-all = %v", body)
	}
}

func TestExecuteAllRulesAcrossCaptureSet(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute-all?scope="+f.idA+"&scope="+f.idB, nil)
	body := decodeBody(t, w)
	if w.Code != http.StatusOK {
		t.Fatalf("execute-all set: %d %s", w.Code, w.Body.String())
	}
	if body["totalAlerts"].(float64) != 5 {
		t.Fatalf("combined alerts = %v", body)
	}
	if len(body["ruleResults"].([]any)) != 2 {
		t.Fatalf("enabled rule results = %v", body["ruleResults"])
	}
	results := body["captureResults"].([]any)
	if len(results) != 2 {
		t.Fatalf("captureResults = %v", results)
	}
	for _, item := range results {
		row := item.(map[string]any)
		if row["success"] != true || len(row["ruleResults"].([]any)) != 2 {
			t.Fatalf("capture result = %v", row)
		}
	}
}

func TestExecuteRuleSingleCaptureOmitsCaptureResults(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute?scope="+f.idA, map[string]string{"ruleId": "http-get"})
	body := decodeBody(t, w)
	if w.Code != http.StatusOK || body["alertsCount"].(float64) != 2 {
		t.Fatalf("single capture execute: %d %v", w.Code, body)
	}
	if _, ok := body["captureResults"]; ok {
		t.Fatalf("single capture response should stay unchanged: %v", body)
	}
}

func TestExecuteRuleMultiCaptureUnknownRule(t *testing.T) {
	f := rulesMultiFixture(t)
	w := postJSON(t, f.h, "/api/rules/execute?scope=all", map[string]string{"ruleId": "missing"})
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing rule: %d %s", w.Code, w.Body.String())
	}
}
