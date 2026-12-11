//go:build !appstore

package webui

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/servicesignatures"
)

func TestUserServiceSignatureEditing(t *testing.T) {
	t.Setenv("NC_ENRICHMENT_ROOT", filepath.Join(t.TempDir(), "absent-enrichment"))
	path := filepath.Join(t.TempDir(), servicesignatures.UserFileName)
	old := userSignaturePath
	userSignaturePath = func() string { return path }
	t.Cleanup(func() { userSignaturePath = old })
	s := &Server{}
	call := func(method, url, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		switch {
		case strings.HasPrefix(url, "/api/service-signatures/test"):
			s.handleTestServiceSignature(w, r)
		case strings.HasPrefix(url, "/api/service-signatures/user"):
			s.handleUserServiceSignatures(w, r)
		default:
			s.handleServiceSignatures(w, r)
		}
		return w
	}
	user := func() []servicesignatures.UserSignature {
		var got struct {
			User []servicesignatures.UserSignature `json:"user"`
		}
		if err := json.Unmarshal(call("GET", "/api/service-signatures", "").Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.User
	}
	if got := user(); got == nil || len(got) != 0 {
		t.Fatalf("empty user list must be [], got %+v", got)
	}
	redis := `{"id":"lab.redis","protocol":"redis","transport":"tcp","ports":[6379],"pattern":"^\\+PONG","product":"Redis"}`
	if w := call("POST", "/api/service-signatures/user", `{"signature":`+redis+`}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("POST", "/api/service-signatures/user", `{"signature":`+redis+`}`); w.Code != 400 {
		t.Fatal("duplicate id accepted", w.Code)
	}
	if w := call("POST", "/api/service-signatures/user", `{"signature":{"id":"lab.bad","protocol":"x","transport":"tcp","pattern":".*"}}`); w.Code != 400 || !strings.Contains(w.Body.String(), "empty greeting") {
		t.Fatal(w.Code, w.Body.String())
	}
	renamed := strings.Replace(redis, "lab.redis", "lab.redis2", 1)
	if w := call("POST", "/api/service-signatures/user", `{"replace":"lab.redis","signature":`+renamed+`}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if got := user(); len(got) != 1 || got[0].ID != "lab.redis2" {
		t.Fatalf("%+v", got)
	}
	if w := call("POST", "/api/service-signatures/user", `{"replace":"missing","signature":`+redis+`}`); w.Code != 404 {
		t.Fatal(w.Code)
	}
	w := call("POST", "/api/service-signatures/test", `{"signature":{"id":"lab.t","protocol":"ssh","transport":"tcp","pattern":"^SSH-2\\.0-OpenSSH_(\\S+)","product":"OpenSSH","version":"$1"},"banner":"SSH-2.0-OpenSSH_9.6\r\n"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"matched":true`) || !strings.Contains(w.Body.String(), `"version":"9.6"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("DELETE", "/api/service-signatures/user?id=lab.redis2", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call("DELETE", "/api/service-signatures/user?id=lab.redis2", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if got := user(); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	s.isServiceMode = true
	if w := call("POST", "/api/service-signatures/user", `{"signature":`+redis+`}`); w.Code != 403 {
		t.Fatal("service mode accepted a write", w.Code)
	}
}
