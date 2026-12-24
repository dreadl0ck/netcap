package webui

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/evidence"
)

type captureSelection struct {
	AnalysisID string
	SessionID  string
	InputFile  string
	OutputDir  string
	RunID      string
	// Sources lists every capture of a scope selection; more than one means
	// the request reads several captures and the single fields are empty.
	Sources []captureSource
}

func (c captureSelection) multi() bool { return len(c.Sources) > 1 }

type captureSelectionKey struct{}

type captureSelectionError struct {
	Status int
	Reason string
	// Code, when set, is sent as a JSON {"error": Code, "message": Reason} body.
	Code string
}

func (e *captureSelectionError) Error() string { return e.Reason }

func selectionError(status int, reason string) error {
	return &captureSelectionError{Status: status, Reason: reason}
}

// Resolve once per HTTP request so concurrent active-capture changes cannot mix sources.
func (s *Server) captureSelectionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if s.isServiceMode {
				w.Header().Set("Cache-Control", "private, no-store")
				if r.Method != http.MethodGet && (strings.HasPrefix(r.URL.Path, "/api/rule-sets") || r.URL.Path == "/api/rules" ||
					(strings.HasPrefix(r.URL.Path, "/api/rules/") && !strings.HasPrefix(r.URL.Path, "/api/rules/offline/"))) {
					http.Error(w, "Service detection rules are read-only", http.StatusForbidden)
					return
				}
			}
			if q := r.URL.Query(); q.Get("allowPartial") == "true" && !q.Has("sessionId") && !q.Has("inputFile") {
				writeSelectionError(w, selectionError(400, "Partial admission requires an explicit capture"))
				return
			}
			if scoped, handled := s.scopeSelection(w, r); handled {
				if scoped != nil {
					next.ServeHTTP(w, scoped)
				}
				return
			}
			selection, err := s.resolveCaptureSelection(r)
			q := r.URL.Query()
			explicit := q.Has("sessionId") || q.Has("inputFile") || q.Has("runId")
			if err != nil && (explicit || q.Has("allowPartial")) {
				writeSelectionError(w, err)
				return
			}
			if err == nil && q.Has("allowPartial") {
				partial, partialErr := preparePartialAudit(r, selection)
				if partialErr != nil {
					writeSelectionError(w, partialErr)
					return
				}
				if partial != nil {
					defer partial.close()
					r = withPartialAudit(r, partial)
					w.Header().Set("X-Netcap-Run-ID", partial.RunID)
					w.Header().Set("X-Netcap-Stage-Generation", partial.Generation)
					w.Header().Set("X-Netcap-Coverage", partial.Stage.Coverage)
				}
			}
			if err == nil && explicit && partialAuditContext(r) == nil && r.Method == http.MethodGet && r.URL.Path != "/api/status" && r.URL.Path != "/api/files/input" && r.URL.Path != "/api/investigation/reproduction" && !strings.HasPrefix(r.URL.Path, "/api/error-log/") {
				if err := s.captureReadAdmission(selection, r.URL.Path == "/api/audit-stats" || r.URL.Path == "/api/stats"); err != nil {
					writeSelectionError(w, err)
					return
				}
			}
			if err == nil {
				r = r.WithContext(context.WithValue(r.Context(), captureSelectionKey{}, selection))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Capture-independent routes keep ignoring scope.
var scopeExemptPaths = map[string]bool{"/api/status": true, "/api/files/input": true, "/api/version": true}

// YARA status and rule files live in the global config directory, not in a capture.
func yaraGlobalRoute(path string) bool {
	return path == "/api/yara/status" || path == "/api/yara/rules" || path == "/api/yara/rules/upload" || strings.HasPrefix(path, "/api/yara/rules/")
}

func scopeExempt(path string) bool {
	return scopeExemptPaths[path] || strings.HasPrefix(path, "/api/status/") || yaraGlobalRoute(path)
}

// scopeSelection resolves a scope=all / scope=<id> request. It reports
// handled=false for requests without a multi scope; on an error it writes the
// response and returns a nil request.
func (s *Server) scopeSelection(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	q := r.URL.Query()
	if !q.Has("scope") || scopeExempt(r.URL.Path) {
		return nil, false
	}
	values, err := scopeValues(q)
	if err == nil && values == nil {
		return nil, false
	}
	var sources []captureSource
	if err == nil {
		sources, err = s.resolveScopeValues(r, values)
	}
	if err != nil {
		writeSelectionError(w, err)
		return nil, true
	}
	selection := sources[0].selection
	if len(sources) > 1 {
		if !multiCaptureRoute(r.URL.Path) {
			writeSelectionError(w, errSingleCaptureRequired())
			return nil, true
		}
		selection = captureSelection{}
	}
	selection.Sources = sources
	return r.WithContext(context.WithValue(r.Context(), captureSelectionKey{}, selection)), true
}

func writeSelectionError(w http.ResponseWriter, err error) {
	if typed, ok := err.(*captureSelectionError); ok {
		if typed.Code != "" {
			RespondJSON(w, typed.Status, map[string]string{"error": typed.Code, "message": typed.Reason})
			return
		}
		http.Error(w, typed.Reason, typed.Status)
		return
	}
	http.Error(w, "Capture selection failed", http.StatusInternalServerError)
}

func (s *Server) resolveCaptureSelection(r *http.Request) (captureSelection, error) {
	if selected, ok := r.Context().Value(captureSelectionKey{}).(captureSelection); ok {
		if selected.multi() {
			return captureSelection{}, errSingleCaptureRequired()
		}
		return selected, nil
	}
	q := r.URL.Query()
	for _, field := range []string{"sessionId", "inputFile", "runId"} {
		if values, present := q[field]; present && (len(values) != 1 || strings.TrimSpace(values[0]) == "") {
			return captureSelection{}, selectionError(400, "Invalid or duplicate "+field)
		}
	}
	sid, input := q.Get("sessionId"), q.Get("inputFile")
	if scope := q.Get("scope"); scope != "" && scope != "current" && (sid != "" || input != "" || q.Has("runId")) {
		return captureSelection{}, selectionError(409, "Scope conflicts with explicit capture selection")
	}
	s.mu.RLock()
	service, manager := s.isServiceMode, s.sessionManager
	s.mu.RUnlock()
	var selected captureSelection
	if service {
		if sid == "" {
			if input != "" {
				return selected, selectionError(400, "Service capture selection requires sessionId")
			}
		}
		if manager == nil || sid == "" {
			return selected, selectionError(503, "No analysis selected")
		}
		manager.mu.RLock()
		session, exists := manager.sessions[sid]
		if exists {
			selected = captureSelection{AnalysisID: sid, SessionID: sid, InputFile: session.InputFile, OutputDir: session.OutputDir}
			if !sessionVisible(r, session) {
				manager.mu.RUnlock()
				return captureSelection{}, selectionError(403, "Access denied")
			}
		}
		manager.mu.RUnlock()
		if !exists {
			return selected, selectionError(404, "Unknown capture session")
		}
		if input != "" && input != selected.InputFile {
			return captureSelection{}, selectionError(409, "Input file conflicts with session")
		}
	} else {
		var err error
		selected, err = s.resolveLocalCapture(sid, input)
		if err != nil {
			return selected, err
		}
	}
	if selected.OutputDir == "" && selected.InputFile == "" {
		return selected, selectionError(503, "No analysis selected")
	}
	if expected := q.Get("runId"); expected != "" {
		if selected.OutputDir == "" {
			return captureSelection{}, selectionError(409, "Capture generation is unavailable")
		}
		var manifest evidence.CaptureManifest
		data, err := artifactio.Read(r.Context(), selected.OutputDir, "capture-manifest.json", 16<<20)
		if r.Context().Err() != nil {
			return captureSelection{}, selectionError(http.StatusRequestTimeout, "Capture selection canceled")
		}
		if err != nil || json.Unmarshal(data, &manifest) != nil || manifest.RunID != expected {
			return captureSelection{}, selectionError(409, "Capture generation is unavailable or stale")
		}
		selected.RunID = manifest.RunID
	}
	return selected, nil
}

func (s *Server) resolveLocalCapture(sid, input string) (selected captureSelection, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sid != "" {
		path, exists := s.fileIDToPath[sid]
		if !exists {
			return selected, selectionError(404, "Unknown analysis ID")
		}
		if input != "" && input != path {
			return selected, selectionError(409, "Input file conflicts with analysis ID")
		}
		input = path
		selected.AnalysisID = sid
	}
	if input == "" {
		selected.InputFile, selected.OutputDir = s.activeInputFile, s.outDir
		return selected, nil
	}
	if _, exists := s.fileOutputDirs[input]; !exists && !slices.Contains(s.inputFiles, input) {
		return selected, selectionError(404, "Unknown capture input")
	}
	selected.InputFile = input
	selected.OutputDir = s.outDirForKnownInputLocked(input)
	if child, exists := s.childAnalyses[input]; exists {
		selected.AnalysisID = child.AnalysisID
	}
	if upload, exists := s.localUploads[input]; exists {
		selected.AnalysisID = upload.AnalysisID
	}
	return selected, nil
}

func captureAdminAuthorized(r *http.Request) bool {
	token := os.Getenv(EnvMCPAdminToken)
	return token != "" && subtle.ConstantTimeCompare([]byte(bearerCredential(r)), []byte(token)) == 1
}

func bearerCredential(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimLeft(token, " ")
}

func (s *Server) outDirForKnownInputLocked(input string) string {
	if dir := s.fileOutputDirs[input]; dir != "" {
		return dir
	}
	if len(s.inputFiles) == 1 {
		return s.baseOutDir
	}
	base := filepath.Base(input)
	for _, ext := range []string{".pcap", ".pcapng", ".cap", ".dmp"} {
		if before, ok := strings.CutSuffix(base, ext); ok {
			base = before
			break
		}
	}
	if s.baseOutDir == "" {
		return ""
	}
	return filepath.Join(s.baseOutDir, base)
}

func (s *Server) resolveOutDirFromRequest(r *http.Request) (string, bool) {
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		return "", false
	}
	return selected.OutputDir, err == nil && selected.OutputDir != ""
}

func (s *Server) resolveInputFileFromRequest(r *http.Request) (string, bool) {
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		return "", false
	}
	return selected.InputFile, err == nil && selected.InputFile != ""
}

func (s *Server) selectedCapture(w http.ResponseWriter, r *http.Request) (captureSelection, bool) {
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		writeSelectionError(w, err)
		return captureSelection{}, false
	}
	if selected.OutputDir == "" {
		writeSelectionError(w, selectionError(503, "No output directory selected"))
		return captureSelection{}, false
	}
	return selected, true
}

func (s *Server) resolveBodyCapture(r *http.Request, input, session, run string) (captureSelection, error) {
	cloned := r.Clone(context.WithValue(r.Context(), captureSelectionKey{}, nil))
	q := cloned.URL.Query()
	for field, value := range map[string]string{"inputFile": input, "sessionId": session, "runId": run} {
		if value == "" {
			continue
		}
		if q.Has(field) && (len(q[field]) != 1 || q.Get(field) != value) {
			return captureSelection{}, selectionError(409, "Request body conflicts with query "+field)
		}
		q.Set(field, value)
	}
	cloned.URL.RawQuery = q.Encode()
	return s.resolveCaptureSelection(cloned)
}
