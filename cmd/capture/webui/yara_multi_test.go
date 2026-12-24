//go:build !noyara

package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
)

func yaraMultiRouter(s *Server) http.Handler {
	mux := http.NewServeMux()
	s.handleAPI(mux, "/api/yara/status", s.handleYaraStatus)
	s.handleAPI(mux, "/api/yara/rules", s.handleYaraRules)
	s.handleAPI(mux, "/api/yara/scan", s.handleYaraScan)
	s.handleAPI(mux, "/api/yara/scan-file", s.handleYaraScanFile)
	return s.captureSelectionMiddleware(mux)
}

func yaraMultiFixture(t *testing.T) *multiFixture {
	t.Helper()
	configRoot := t.TempDir()
	t.Setenv("NC_CONFIG_ROOT", configRoot)
	file.ResetGlobalYaraScanner()
	t.Cleanup(file.ResetGlobalYaraScanner)

	rulesDir := filepath.Join(configRoot, "yara-rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rule := "rule eicar { strings: $a = \"eicar-test\" condition: $a }\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "eicar.yar"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}

	f := newMultiFixture(t)
	for _, dir := range []string{f.a, f.b} {
		files := filepath.Join(dir, "files")
		if err := os.MkdirAll(files, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.a, "files", "alpha.txt"), []byte("clean alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.b, "files", "bravo.txt"), []byte("payload eicar-test"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.a, "files", "shared.txt"), []byte("shared eicar-test"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.b, "files", "shared.txt"), []byte("shared clean"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.h = yaraMultiRouter(f.s)
	return f
}

func TestYaraStatusAndRulesIgnoreMultiCaptureScope(t *testing.T) {
	f := yaraMultiFixture(t)
	status := get(t, f.h, "/api/yara/status?scope=all")
	if status.Code != http.StatusOK {
		t.Fatalf("status scope=all: %d %s", status.Code, status.Body.String())
	}
	body := decodeBody(t, status)
	if body["available"] != true {
		t.Fatalf("YARA should be available in this build: %v", body)
	}
	rules := get(t, f.h, "/api/yara/rules?scope="+f.idA+"&scope="+f.idB)
	if rules.Code != http.StatusOK {
		t.Fatalf("rules capture set: %d %s", rules.Code, rules.Body.String())
	}
	listed := decodeBody(t, rules)["rules"].([]any)
	if len(listed) != 1 {
		t.Fatalf("rules = %v", listed)
	}
}

func TestYaraScanAcrossAllCaptures(t *testing.T) {
	f := yaraMultiFixture(t)
	w := postJSON(t, f.h, "/api/yara/scan?scope=all", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("scan all: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	if body["totalFiles"].(float64) != 4 {
		t.Fatalf("totalFiles = %v", body["totalFiles"])
	}
	seen := map[string]int{}
	matched := map[string]bool{}
	for _, item := range body["results"].([]any) {
		row := item.(map[string]any)
		ids := captureIDs(row)
		if len(ids) != 1 {
			t.Fatalf("result missing capture: %v", row)
		}
		seen[ids[0]]++
		if row["fileName"] == "bravo.txt" || row["fileName"] == "shared.txt" && ids[0] == f.idA {
			if len(row["matches"].([]any)) == 0 {
				t.Fatalf("expected match: %v", row)
			}
			matched[ids[0]+":"+row["fileName"].(string)] = true
		}
	}
	if seen[f.idA] != 2 || seen[f.idB] != 2 {
		t.Fatalf("per-capture files = %v", seen)
	}
	if !matched[f.idB+":bravo.txt"] || !matched[f.idA+":shared.txt"] {
		t.Fatalf("matches = %v", matched)
	}
}

func TestYaraScanFileAcrossCaptureSet(t *testing.T) {
	f := yaraMultiFixture(t)
	w := postJSON(t, f.h, "/api/yara/scan-file?scope="+f.idA+"&scope="+f.idB, map[string]string{"filePath": "shared.txt"})
	if w.Code != http.StatusOK {
		t.Fatalf("scan-file set: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	results := body["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("scan-file results = %v", results)
	}
	byID := map[string]map[string]any{}
	for _, item := range results {
		row := item.(map[string]any)
		byID[captureIDs(row)[0]] = row
	}
	matchesA, _ := byID[f.idA]["matches"].([]any)
	matchesB, _ := byID[f.idB]["matches"].([]any)
	if len(matchesA) == 0 || len(matchesB) != 0 {
		t.Fatalf("per-capture scan-file = %v", byID)
	}
}

func TestYaraScanSingleCaptureOmitsCaptureRefs(t *testing.T) {
	f := yaraMultiFixture(t)
	w := postJSON(t, f.h, "/api/yara/scan?scope="+f.idB, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("single scan: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	if _, ok := body["captures"]; ok {
		t.Fatalf("single capture scan should stay unchanged: %v", body)
	}
	for _, item := range body["results"].([]any) {
		row := item.(map[string]any)
		if _, ok := row["captures"]; ok {
			t.Fatalf("single capture result should stay unchanged: %v", row)
		}
	}
}

func TestYaraScanFileSingleCapture(t *testing.T) {
	f := yaraMultiFixture(t)
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(map[string]string{"filePath": "bravo.txt"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/yara/scan-file?scope="+f.idB, &buf)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("single scan-file: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	if body["fileName"] != "bravo.txt" || len(body["matches"].([]any)) == 0 {
		t.Fatalf("single scan-file = %v", body)
	}
}
