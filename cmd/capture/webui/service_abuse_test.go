//go:build !appstore

package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHelperEnvironmentHoldsNoSecrets(t *testing.T) {
	secrets := []string{"NETCAP_MCP_ADMIN_TOKEN", "NETCAP_ALERT_WEBHOOK_TOKEN", "NETCAP_GEOLITE_API_KEY", "NC_ELASTIC_PASS", "NC_KEY", "DATABASE_URL", "AWS_SECRET_ACCESS_KEY", "UNRELATED_SETTING"}
	kept := []string{"NC_CONFIG_ROOT", "NC_IOC_DIR", "LD_LIBRARY_PATH"}
	for _, name := range append(secrets, kept...) {
		t.Setenv(name, "synthetic-"+name)
	}
	got := strings.Join(helperEnvironment(), "\n")
	for _, name := range secrets {
		if strings.Contains(got, "synthetic-"+name) {
			t.Errorf("helper receives %s", name)
		}
	}
	for _, name := range append(kept, "PATH") {
		if !strings.Contains("\n"+got, "\n"+name+"=") {
			t.Errorf("helper misses %s", name)
		}
	}
}

func TestPlantedVisitorCookieIsIgnoredOnHTTPS(t *testing.T) {
	planted := strings.Repeat("a", 64)
	request := func(scheme, cookie string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Forwarded-Proto", scheme)
		r.AddCookie(&http.Cookie{Name: cookie, Value: planted})
		return r
	}
	if visitorDigest(request("https", "netcap_visitor")) != "" {
		t.Fatal("a cookie that another host can set was accepted")
	}
	if visitorDigest(request("https", "__Host-netcap_visitor")) == "" || visitorDigest(request("http", "netcap_visitor")) == "" {
		t.Fatal("own cookie was refused")
	}
	w := httptest.NewRecorder()
	ensureVisitor(w, request("https", "netcap_visitor"))
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-netcap_visitor" || !cookies[0].Secure || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatalf("cookies %v", cookies)
	}
}

func TestReportedCapturesExpire(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	report := func(id, visitor string) *httptest.ResponseRecorder {
		return send(h, http.MethodPost, "/api/report-issue", `{"sessionId":"`+id+`","description":"x"}`, asVisitor(visitor))
	}
	mine := hostedCapture(t, s, hostedID("1"), "a", 0)
	if w := report(mine.SessionID, "a"); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	issues := storedEntries(t, s, "issues")
	if len(issues) != 1 {
		t.Fatalf("issues %v", issues)
	}
	s.removeStaleFiles()
	if len(storedEntries(t, s, "issues")) != 1 {
		t.Fatal("a new report was removed")
	}
	old := time.Now().Add(-31 * 24 * time.Hour)
	for issue := range issues {
		if err := os.Chtimes(filepath.Join(s.serviceConfig.DataDir, "issues", issue), old, old); err != nil {
			t.Fatal(err)
		}
	}
	s.removeStaleFiles()
	if left := storedEntries(t, s, "issues"); len(left) != 0 {
		t.Fatalf("old report stays: %v", left)
	}
}

func TestReportingADemoDoesNotAffectOthers(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60, MaxIssueReportsPerDay: 10}, nil)
	demo := hostedCapture(t, s, hostedID("1"), "a", 0)
	s.sessionManager.mu.Lock()
	s.sessionManager.sessions[demo.SessionID].IsPreloaded = true
	s.sessionManager.mu.Unlock()
	for _, visitor := range []string{"b", "c"} {
		if w := send(h, http.MethodPost, "/api/report-issue", `{"sessionId":"`+demo.SessionID+`","description":"x"}`, asVisitor(visitor)); w.Code != http.StatusOK {
			t.Fatalf("visitor %s: %d %s", visitor, w.Code, w.Body)
		}
	}
	for issue := range storedEntries(t, s, "issues") {
		if _, err := os.Stat(filepath.Join(s.serviceConfig.DataDir, "issues", issue, "input.pcap")); err == nil {
			t.Fatal("demo capture was copied")
		}
	}
}

func TestHostedRecordFilterIsBounded(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{SessionExpiry: 60}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	query := func(path, filter string) *httptest.ResponseRecorder {
		return send(h, http.MethodGet, path+"?sessionId="+session.SessionID+"&filter="+url.QueryEscape(filter), "", asVisitor("a"))
	}
	const nested = `count(1..3, count(1..3, # > 0) > 0) > 0`
	for _, path := range []string{"/api/audit/HTTP/stream", "/api/audit/HTTP/follow", "/api/flows/query"} {
		if w := query(path, nested); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := query("/api/audit/HTTP/stream", `Method == "GET" && any(["a"], # == "a")`); w.Code != http.StatusOK || !showsCapture(w, session.SessionID) {
		t.Fatalf("plain filter: %d %s", w.Code, w.Body)
	}
}

func TestSlowUploadsOfOneAddressDoNotBlockOthers(t *testing.T) {
	_, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60}, nil)
	release := make(chan struct{})
	done := make(chan struct{}, 2)
	for range 2 {
		body := heldUploadBody{make(chan struct{}, 1), release}
		go func() {
			r := httptest.NewRequest(http.MethodPost, "/api/upload", io.Reader(body))
			r.Header.Set("Content-Type", "multipart/form-data; boundary=fixture")
			asVisitor("a")(r)
			h.ServeHTTP(httptest.NewRecorder(), r)
			done <- struct{}{}
		}()
		<-body.started
	}
	defer func() { close(release); <-done; <-done }()
	if w := uploadCapture(t, h, "x.pcap", asVisitor("a")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("third upload of the address: %d %s", w.Code, w.Body)
	}
	if w := uploadCapture(t, h, "x.pcap", asVisitor("b"), fromAddress("192.0.2.9")); w.Code != http.StatusOK {
		t.Fatalf("other visitor: %d %s", w.Code, w.Body)
	}
}

func TestLimitsCoverAnIPv6Network(t *testing.T) {
	s := &Server{}
	address := func(remote string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		return s.getUserIP(r)
	}
	if address("[2001:db8:1:2::1]:1000") != address("[2001:db8:1:2:ffff::9]:1000") {
		t.Error("a new address in the same network resets the limits")
	}
	if address("[2001:db8:1:2::1]:1000") == address("[2001:db8:1:3::1]:1000") || address("192.0.2.1:5") != "192.0.2.1" {
		t.Error("separate networks share limits")
	}
}

func TestStorageLimitRefusesNewWork(t *testing.T) {
	s, _, h := hostedServer(t, ServiceConfig{MaxFileSize: 1024, MaxAnalysisHour: 100, SessionExpiry: 60, MaxStorageBytes: 1 << 20}, nil)
	session := hostedCapture(t, s, hostedID("1"), "a", 0)
	if w := uploadCapture(t, h, "x.pcap", asVisitor("b")); w.Code != http.StatusOK {
		t.Fatalf("upload below the limit: %d %s", w.Code, w.Body)
	}
	(<-s.jobQueue).processingDone()
	filler := filepath.Join(session.OutputDir, "files", "filler")
	if err := os.WriteFile(filler, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := uploadCapture(t, h, "x.pcap", asVisitor("b")); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Storage limit") {
		t.Errorf("upload: %d %s", w.Code, w.Body)
	}
	for path, body := range map[string]string{
		"/api/reanalyze":    `{"sessionId":"` + session.SessionID + `"}`,
		"/api/report-issue": `{"sessionId":"` + session.SessionID + `","description":"x"}`,
	} {
		if w := send(h, http.MethodPost, path, body, asVisitor("a")); w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	// Demo captures do not use up the visitors' space.
	s.sessionManager.mu.Lock()
	s.sessionManager.sessions[session.SessionID].IsPreloaded = true
	s.sessionManager.mu.Unlock()
	if w := uploadCapture(t, h, "x.pcap", asVisitor("b")); w.Code != http.StatusOK {
		t.Errorf("upload beside a large demo: %d %s", w.Code, w.Body)
	}
}
