package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	mcplib "github.com/mark3labs/mcp-go/mcp"
)

// Both session tools report the DPI setting the analysis was admitted with,
// read from that session, not the server's current default.
func TestSessionToolsReportTheAdmittedDPISetting(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		dpi          map[string]any
		dpiError     bool
	}{
		{"ran", `{"admittedSettings":{"dpi":true,"dpiSupported":true}}`, map[string]any{"requested": true, "available": true, "enabled": true}, false},
		{"requested on a build without DPI", `{"admittedSettings":{"dpi":true,"dpiSupported":false}}`, map[string]any{"requested": true, "available": false, "enabled": false}, false},
		{"turned off", `{"admittedSettings":{"dpi":false,"dpiSupported":true}}`, map[string]any{"requested": false, "available": true, "enabled": false}, false},
		{"older snapshot", `{"admittedSettings":{"dpi":true}}`, map[string]any{"requested": true, "note": "recorded before DPI availability was stored; enabled is unknown"}, false},
		{"no snapshot", `{"options":[]}`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/files/input":
					io.WriteString(w, `[{"path":"/owned.pcap","isCompleted":true}]`)
				case "/api/config":
					if r.URL.Query().Get("inputFile") != "/owned.pcap" {
						t.Errorf("DPI setting read without the session selector: %s", r.URL)
					}
					io.WriteString(w, tc.config)
				case "/api/audit-stats", "/api/status":
					io.WriteString(w, `{}`)
				default:
					w.WriteHeader(404)
				}
			}))
			defer backend.Close()
			s, err := New(Options{BaseURL: backend.URL, CarveDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			req := mcplib.CallToolRequest{Params: mcplib.CallToolParams{Arguments: map[string]any{"session_id": "/owned.pcap", "timeout_seconds": 5}}}
			for name, handler := range map[string]func(context.Context, mcplib.CallToolRequest) (*mcplib.CallToolResult, error){
				"get_session_info": s.handleGetSessionInfo, "wait_for_session": s.handleWaitForSession,
			} {
				result, err := handler(context.Background(), req)
				if err != nil || result.IsError {
					t.Fatalf("%s: %v %s", name, err, contentText(result))
				}
				var out struct {
					DPI      map[string]any `json:"dpi"`
					DPIError string         `json:"dpi_error"`
				}
				if err := json.Unmarshal([]byte(contentText(result)), &out); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(out.DPI, tc.dpi) || (out.DPIError != "") != tc.dpiError {
					t.Fatalf("%s: dpi=%v dpi_error=%q", name, out.DPI, out.DPIError)
				}
			}
		})
	}
}
