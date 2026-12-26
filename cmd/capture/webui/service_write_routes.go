package webui

import (
	"net/http"
	"strings"
)

// routeRegistrar is the part of http.ServeMux that route registration needs.
type routeRegistrar interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// serviceWriteRoutes lists every request other than GET, HEAD and OPTIONS that
// a hosted visitor may send. Each one works on the visitor's own capture, files
// an issue report or stores nothing. Settings shared by all visitors do not
// belong here.
var serviceWriteRoutes = map[string]bool{
	"POST /api/upload":                         true,
	"POST /api/reanalyze":                      true,
	"DELETE /api/try/session/":                 true,
	"POST /api/set-directory":                  true, // only looks up a session ID
	"POST /api/report-issue":                   true,
	"POST /api/alerts/clear":                   true,
	"POST /api/alerts/resolve":                 true,
	"POST /api/alerts/unresolve":               true,
	"POST /api/behavior/change":                true,
	"POST /api/rules/offline/validate":         true,
	"POST /api/rules/offline/execute":          true,
	"POST /api/analyst/catalogue":              true,
	"POST /api/analyst/occurrences":            true,
	"POST /api/analyst/resolve":                true,
	"POST /api/analyst/workspace":              true,
	"POST /api/analyst/log-review":             true,
	"POST /api/analyst/inspect":                true,
	"POST /api/investigation/interpret-stream": true,
	"POST /api/yara/scan":                      true,
	"POST /api/yara/scan-file":                 true,
	// The MCP endpoint checks the administrator token itself.
	"POST /mcp":    true,
	"DELETE /mcp":  true,
	"POST /mcp/":   true,
	"DELETE /mcp/": true,
}

// maxServiceRequestBytes bounds visitor requests other than uploads.
const maxServiceRequestBytes = 1 << 20

// serviceWriteGate refuses requests that can change state in service mode
// unless serviceWriteRoutes lists the route or the administrator sends them.
func (s *Server) serviceWriteGate(mux *http.ServeMux, next http.Handler) http.Handler {
	if !s.isServiceMode {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || captureAdminAuthorized(r) {
			next.ServeHTTP(w, r)
			return
		}
		_, pattern := mux.Handler(r)
		pattern = strings.TrimPrefix(pattern, r.Method+" ")
		if !serviceWriteRoutes[r.Method+" "+pattern] {
			RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Not available in service mode"})
			return
		}
		if pattern != "/api/upload" && !strings.HasPrefix(pattern, "/mcp") {
			r.Body = http.MaxBytesReader(w, r.Body, maxServiceRequestBytes)
		}
		next.ServeHTTP(w, r)
	})
}
