package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	mcplib "github.com/mark3labs/mcp-go/mcp"
)

// orderBackend answers record queries and reports the sort it received. echo
// is the order its completion event claims; "" models a backend that predates sort.
type orderBackend struct {
	mu   sync.Mutex
	seen []url.Values
	echo string
}

func (b *orderBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.seen = append(b.seen, r.URL.Query())
	echo := b.echo
	b.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	order := ""
	if echo != "" {
		order = fmt.Sprintf(`,"order":%q`, echo)
	}
	count := 1
	if r.URL.Query().Get("countOnly") == "true" {
		count = 0
	} else {
		fmt.Fprint(w, "event: record\ndata: {\"Name\":\"a.example\"}\n\n")
	}
	fmt.Fprintf(w, "event: complete\ndata: {\"total\":1,\"scanned\":1,\"count\":%d,\"nextOffset\":%d,\"hasMore\":false%s}\n\n", count, count, order)
}

func (b *orderBackend) requests() []url.Values {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]url.Values(nil), b.seen...)
}

func TestQueryAuditRecordsRequestsAndVerifiesTheOrder(t *testing.T) {
	backend := &orderBackend{}
	ts := httptest.NewServer(backend)
	defer ts.Close()
	s, err := New(Options{BaseURL: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		args     map[string]any
		echo     string
		wantSort string // sort sent to the backend; "" means none
		wantErr  string
	}{
		{"default is ascending", map[string]any{}, "asc", "asc", ""},
		{"descending", map[string]any{"sort": "desc"}, "desc", "desc", ""},
		{"storage order on request", map[string]any{"sort": "storage"}, "storage", "storage", ""},
		{"older backends answer storage order unannounced", map[string]any{"sort": "storage"}, "", "storage", ""},
		{"count only has no order to verify", map[string]any{"count_only": true}, "", "", ""},
		{"backend ignored the sort", map[string]any{}, "", "asc", "storage order, not the requested asc"},
		{"backend applied another order", map[string]any{}, "storage", "asc", "storage order, not the requested asc"},
		{"descending answered ascending", map[string]any{"sort": "desc"}, "asc", "desc", "asc order, not the requested desc"},
		{"unknown order", map[string]any{"sort": "sideways"}, "asc", "", "sort must be asc, desc or storage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend.mu.Lock()
			backend.seen, backend.echo = nil, tc.echo
			backend.mu.Unlock()
			args := map[string]any{"session_id": "owned", "type": "DNS"}
			for k, v := range tc.args {
				args[k] = v
			}
			result, _ := s.handleQueryAuditRecords(t.Context(), mcplib.CallToolRequest{Params: mcplib.CallToolParams{Arguments: args}})
			text := contentText(result)
			if tc.wantErr != "" {
				if !result.IsError || !strings.Contains(text, tc.wantErr) {
					t.Fatalf("want error %q, got %v: %s", tc.wantErr, result.IsError, text)
				}
			} else if result.IsError {
				t.Fatalf("unexpected error: %s", text)
			}
			seen := backend.requests()
			if tc.wantSort == "" && len(seen) != 0 && tc.args["sort"] != nil {
				t.Fatalf("an invalid request reached the backend: %v", seen)
			}
			for _, q := range seen {
				if got := q.Get("sort"); got != tc.wantSort {
					t.Fatalf("backend received sort=%q, want %q (%v)", got, tc.wantSort, q)
				}
			}
			if tc.wantErr == "" {
				var out struct{ Summary struct{ Order string } }
				if err := json.Unmarshal([]byte(text), &out); err != nil {
					t.Fatal(err)
				}
				if tc.echo != "" && out.Summary.Order != tc.echo {
					t.Fatalf("summary.order = %q, want %q", out.Summary.Order, tc.echo)
				}
			}
		})
	}
}

func TestQueryAuditRecordsDescribesTheOrder(t *testing.T) {
	s, err := New(Options{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	tool := s.mcpSrv.GetTool("query_audit_records").Tool
	if strings.Contains(tool.Description, "not chronological. limit") || !strings.Contains(tool.Description, "sort=storage") {
		t.Fatalf("description still documents unordered results: %s", tool.Description)
	}
	property, ok := tool.InputSchema.Properties["sort"].(map[string]any)
	if !ok || fmt.Sprint(property["enum"]) != "[asc desc storage]" {
		t.Fatalf("sort property: %v", tool.InputSchema.Properties["sort"])
	}
}
