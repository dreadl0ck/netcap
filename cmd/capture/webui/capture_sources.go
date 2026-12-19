package webui

import (
	"cmp"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// captureSource is one capture taking part in a request: the single selection,
// or one member of a scope=all / scope=<id>&scope=<id> selection.
type captureSource struct {
	ID        string
	Name      string
	InputFile string
	OutputDir string
	selection captureSelection
}

// captureRef attributes a row of a multi-capture response to its captures.
type captureRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c captureSource) ref() captureRef { return captureRef{ID: c.ID, Name: c.Name} }

const maxScopeCaptures = 64

const singleCaptureRequired = "single_capture_required"

func errSingleCaptureRequired() error {
	return &captureSelectionError{Status: http.StatusConflict, Code: singleCaptureRequired,
		Reason: "This endpoint reads one capture; select a single capture with scope=<id>, sessionId or inputFile"}
}

// scopeValues returns the requested scope ids, ["all"], or nil for the
// current single capture.
func scopeValues(q url.Values) ([]string, error) {
	raw, ok := q["scope"]
	if !ok {
		return nil, nil
	}
	var values []string
	for _, v := range raw {
		v = strings.TrimSpace(v)
		if v == "" || slices.Contains(values, v) {
			continue
		}
		values = append(values, v)
	}
	switch {
	case len(values) == 0 || (len(values) == 1 && values[0] == "current"):
		return nil, nil
	case len(values) > 1 && (slices.Contains(values, "all") || slices.Contains(values, "current")):
		return nil, selectionError(http.StatusBadRequest, "scope=all and scope=current cannot be combined with other scopes")
	case len(values) > maxScopeCaptures:
		return nil, selectionError(http.StatusBadRequest, "Too many scope captures")
	}
	return values, nil
}

// selectedSources returns the captures the request reads, resolving them if
// the middleware has not.
func (s *Server) selectedSources(r *http.Request) ([]captureSource, error) {
	if selected, ok := r.Context().Value(captureSelectionKey{}).(captureSelection); ok && len(selected.Sources) > 0 {
		return selected.Sources, nil
	}
	return s.resolveCaptureSources(r)
}

// resolveCaptureSources resolves the request's scope. Without a multi scope it
// returns the single selection; scope=all returns every visible, readable
// capture; scope=<id> (repeatable) returns exactly those captures.
func (s *Server) resolveCaptureSources(r *http.Request) ([]captureSource, error) {
	values, err := scopeValues(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.resolveScopeValues(r, values)
}

func (s *Server) resolveScopeValues(r *http.Request, values []string) ([]captureSource, error) {
	if values == nil {
		selected, err := s.resolveCaptureSelection(r)
		if err != nil {
			return nil, err
		}
		if selected.OutputDir == "" {
			return nil, selectionError(http.StatusServiceUnavailable, "No output directory selected")
		}
		return []captureSource{s.sourceFromSelection(selected)}, nil
	}
	q := r.URL.Query()
	if q.Has("sessionId") || q.Has("inputFile") || q.Has("runId") {
		return nil, selectionError(http.StatusConflict, "Scope conflicts with explicit capture selection")
	}
	if len(values) == 1 && values[0] == "all" {
		return s.allCaptureSources(r)
	}
	sources := make([]captureSource, 0, len(values))
	for _, id := range values {
		src, err := s.captureSourceByID(r, id)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(sources, func(c captureSource) bool { return c.OutputDir == src.OutputDir }) {
			sources = append(sources, src)
		}
	}
	return sources, nil
}

func (s *Server) sourceFromSelection(selected captureSelection) captureSource {
	src := captureSource{ID: selected.AnalysisID, Name: filepath.Base(selected.InputFile), InputFile: selected.InputFile, OutputDir: selected.OutputDir, selection: selected}
	if selected.InputFile == "" {
		src.Name = filepath.Base(selected.OutputDir)
	}
	s.mu.RLock()
	service, manager := s.isServiceMode, s.sessionManager
	s.mu.RUnlock()
	if service && manager != nil && selected.SessionID != "" {
		if session, ok := manager.GetSession(selected.SessionID); ok && session.InputFilename != "" {
			src.Name = session.InputFilename
		}
	}
	return src
}

func (s *Server) sessionSource(session *SessionInfo) captureSource {
	name := session.InputFilename
	if name == "" {
		name = filepath.Base(session.InputFile)
	}
	sel := captureSelection{AnalysisID: session.SessionID, SessionID: session.SessionID, InputFile: session.InputFile, OutputDir: session.OutputDir}
	return captureSource{ID: session.SessionID, Name: name, InputFile: session.InputFile, OutputDir: session.OutputDir, selection: sel}
}

func (s *Server) allCaptureSources(r *http.Request) ([]captureSource, error) {
	s.mu.RLock()
	service, manager := s.isServiceMode, s.sessionManager
	inputs := slices.Clone(s.inputFiles)
	outDir, active := s.outDir, s.activeInputFile
	s.mu.RUnlock()
	var sources []captureSource
	seen := map[string]bool{}
	add := func(src captureSource) {
		if src.OutputDir == "" || seen[src.OutputDir] {
			return
		}
		seen[src.OutputDir] = true
		sources = append(sources, src)
	}
	if service {
		if manager == nil {
			return nil, selectionError(http.StatusServiceUnavailable, "Analysis state is unavailable")
		}
		// Own sessions plus the preloaded demos -- never another visitor's upload.
		sessions := s.visibleSessions(r)
		slices.SortFunc(sessions, func(a, b *SessionInfo) int {
			return cmp.Or(a.UploadTimestamp.Compare(b.UploadTimestamp), strings.Compare(a.SessionID, b.SessionID))
		})
		for _, session := range sessions {
			if session.Status == StatusCompleted {
				add(s.sessionSource(session))
			}
		}
	} else {
		for _, input := range inputs {
			selected, err := s.resolveLocalCapture("", input)
			if err != nil || s.captureReadAdmission(selected, false) != nil {
				continue
			}
			src := s.sourceFromSelection(selected)
			if src.ID == "" {
				src.ID = s.localCaptureID(input)
			}
			src.selection.AnalysisID = src.ID
			add(src)
		}
		if len(sources) == 0 && outDir != "" {
			sel := captureSelection{InputFile: active, OutputDir: outDir}
			src := s.sourceFromSelection(sel)
			if active != "" {
				src.ID = s.localCaptureID(active)
			} else {
				src.ID = filepath.Base(outDir)
			}
			add(src)
		}
	}
	if len(sources) == 0 {
		return nil, selectionError(http.StatusServiceUnavailable, "No completed captures available")
	}
	return sources, nil
}

// captureSourceByID resolves one scope id: the FileInfo.id from
// /api/files/input. Input paths and basenames are still accepted for
// dashboards built before ids were used.
func (s *Server) captureSourceByID(r *http.Request, id string) (captureSource, error) {
	s.mu.RLock()
	service, manager := s.isServiceMode, s.sessionManager
	s.mu.RUnlock()
	var src captureSource
	if service {
		if manager == nil {
			return src, selectionError(http.StatusServiceUnavailable, "Analysis state is unavailable")
		}
		session, ok := manager.GetSession(id)
		if ok && !sessionVisible(r, session) {
			return src, selectionError(http.StatusForbidden, "Access denied")
		}
		if !ok {
			// Only the visitor's own sessions match by path or basename, so a
			// guessed filename cannot reach another visitor's upload.
			base := filepath.Base(id)
			for _, candidate := range s.visibleSessions(r) {
				if candidate.InputFile == id || candidate.InputFilename == id || filepath.Base(candidate.InputFile) == base {
					session, ok = candidate, true
					break
				}
			}
		}
		if !ok {
			return src, selectionError(http.StatusNotFound, "Unknown capture: "+id)
		}
		if session.OutputDir == "" {
			return src, selectionError(http.StatusConflict, "Analysis is not ready; wait for completion before querying records")
		}
		src = s.sessionSource(session)
	} else {
		input, ok := s.localInputForID(id)
		if !ok {
			return src, selectionError(http.StatusNotFound, "Unknown capture: "+id)
		}
		selected, err := s.resolveLocalCapture("", input)
		if err != nil {
			return src, err
		}
		src = s.sourceFromSelection(selected)
		if src.ID == "" {
			src.ID = s.localCaptureID(input)
		}
		src.selection.AnalysisID = src.ID
		if src.OutputDir == "" {
			return src, selectionError(http.StatusServiceUnavailable, "No output directory selected")
		}
	}
	if err := s.captureReadAdmission(src.selection, false); err != nil {
		return captureSource{}, err
	}
	return src, nil
}

func (s *Server) localInputForID(id string) (string, bool) {
	s.mu.RLock()
	path, ok := s.fileIDToPath[id]
	inputs := slices.Clone(s.inputFiles)
	s.mu.RUnlock()
	if ok {
		return path, true
	}
	for _, input := range inputs {
		if input == id || filepath.Base(input) == id {
			return input, true
		}
	}
	// Ids are minted when /api/files/input lists the inputs; mint them now.
	for _, input := range inputs {
		if s.localCaptureID(input) == id {
			return input, true
		}
	}
	return "", false
}

type fileHashEntry struct {
	size    int64
	modTime time.Time
	hash    string
}

// localCaptureID returns the FileInfo.id /api/files/input reports for a local
// input and records it in fileIDToPath.
func (s *Server) localCaptureID(input string) string {
	s.mu.RLock()
	child, isChild := s.childAnalyses[input]
	live, isLive := s.liveInputs[input]
	upload, isUpload := s.localUploads[input]
	s.mu.RUnlock()
	var id string
	switch {
	case isUpload:
		id = upload.AnalysisID
	case isLive && live != nil:
		id = live.SessionID
	case isChild:
		id = child.AnalysisID
	default:
		id = s.cachedFileHash(input)
		if id == "" {
			id = filepath.Base(input)
		}
	}
	s.mu.Lock()
	if s.fileIDToPath == nil {
		s.fileIDToPath = make(map[string]string)
	}
	s.fileIDToPath[id] = input
	s.mu.Unlock()
	return id
}

// cachedFileHash is calculateFileHash memoized on size and modification time.
func (s *Server) cachedFileHash(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	s.mu.RLock()
	entry, ok := s.fileHashes[path]
	s.mu.RUnlock()
	if ok && entry.size == info.Size() && entry.modTime.Equal(info.ModTime()) {
		return entry.hash
	}
	hash := calculateFileHash(path)
	if hash == "" {
		return ""
	}
	s.mu.Lock()
	if s.fileHashes == nil {
		s.fileHashes = make(map[string]fileHashEntry)
	}
	s.fileHashes[path] = fileHashEntry{size: info.Size(), modTime: info.ModTime(), hash: hash}
	s.mu.Unlock()
	return hash
}
