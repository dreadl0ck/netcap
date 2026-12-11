//go:build !appstore

package webui

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDisableInjectionAPIUnregistersRoutes(t *testing.T) {
	paths := []string{"/api/injection-rules", "/api/injection-rules/rule", "/api/injection-events", "/api/injection-events/clear", "/api/injection-stats", "/api/injection-actions"}
	for _, disabled := range []bool{false, true} {
		s := &Server{runtimeConfig: &RuntimeConfig{DisableInjectionAPI: disabled}}
		mux := http.NewServeMux()
		registerEditionRoutes(mux, s)
		for _, path := range paths {
			if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, path, nil)); (pattern == "") != disabled {
				t.Fatalf("disabled=%t: %s routed to %q", disabled, path, pattern)
			}
		}
		if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/api/stop-capture", nil)); pattern == "" {
			t.Fatal("other edition routes were dropped")
		}
	}
	mux := http.NewServeMux()
	registerEditionRoutes(mux, &Server{})
	if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/api/injection-rules", nil)); pattern == "" {
		t.Fatal("injection routes require explicit opt-out")
	}
}
