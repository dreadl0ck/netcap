/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package webui

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap"
	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/types"
)

// handleStatus returns the current capture status
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	// Ensure inputFiles is never nil for JSON encoding
	inputFiles := s.inputFiles
	if inputFiles == nil {
		inputFiles = []string{}
	}

	// Get logo sub text from runtime config if available
	var logoSubText string
	if s.runtimeConfig != nil {
		logoSubText = s.runtimeConfig.LogoSubText
	}

	response := StatusResponse{
		ChildAnalysisVersion: 1,
		IsProcessing:         s.processingLocked(),
		OutputDir:            s.outDir,
		InputFiles:           inputFiles,
		ServerStarted:        serverStartTime,
		ActiveInputFile:      s.activeInputFile,
		IsMultiFile:          len(inputFiles) > 1,
		IsServiceMode:        s.isServiceMode,
		IsLiveMode:           s.isLiveMode || s.liveActiveLocked(),
		LogoSubText:          logoSubText,
	}
	if !response.IsServiceMode {
		response.Coverage = s.fileCoverage[response.ActiveInputFile]
	}
	s.mu.RUnlock()

	if response.IsServiceMode {
		response.OutputDir, response.ActiveInputFile, response.InputFiles, response.IsProcessing = "", "", []string{}, false
		id := r.URL.Query().Get("sessionId")
		if suffix, ok := strings.CutPrefix(r.URL.Path, "/api/status/"); ok && suffix != "" {
			if id != "" && id != suffix {
				http.Error(w, "Conflicting session selectors", http.StatusConflict)
				return
			}
			id = suffix
		}
		if id != "" {
			session, ok := s.visibleSession(r, id)
			if !ok {
				http.Error(w, "Session not found", http.StatusNotFound)
				return
			}
			response.SessionID, response.OutputDir, response.ActiveInputFile = id, session.OutputDir, session.InputFile
			response.Coverage, response.Status, response.ErrorMessage = session.Coverage, session.Status, session.ErrorMessage
			response.ReadOnly = session.IsPreloaded && !captureAdminAuthorized(r)
			response.IsProcessing = session.Status == StatusQueued || session.Status == StatusProcessing
		}
	}
	if response.OutputDir != "" && !response.IsProcessing {
		if data, err := artifactio.Read(r.Context(), response.OutputDir, "udp-stream-evidence.json", 4096); err == nil {
			var limit struct {
				Omitted int64 `json:"omittedFlows"`
			}
			if json.Unmarshal(data, &limit) == nil {
				response.UDPOmittedStreams = limit.Omitted
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

func (s *Server) handleInputReadiness(w http.ResponseWriter, r *http.Request) {
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		writeSelectionError(w, err)
		return
	}
	row := map[string]any{"id": selected.AnalysisID, "path": selected.InputFile}
	if selected.SessionID != "" && s.sessionManager != nil {
		session, ok := s.sessionManager.GetSession(selected.SessionID)
		if !ok || !sessionVisible(r, session) {
			http.Error(w, "Analysis unavailable", http.StatusNotFound)
			return
		}
		row["sessionId"] = session.SessionID
		row["isCompleted"] = session.Status == StatusCompleted
		row["status"] = session.Status
		if session.Coverage != "" {
			row["coverage"] = session.Coverage
		}
		if session.Status == StatusFailed {
			row["error"] = session.ErrorMessage
			row["errorLogPath"] = session.ErrorLogPath
		}
	} else {
		s.mu.RLock()
		complete := s.completedFiles[selected.InputFile]
		coverage := s.fileCoverage[selected.InputFile]
		failure, failed := s.fileErrors[selected.InputFile]
		_, child := s.childAnalyses[selected.InputFile]
		_, live := s.liveInputs[selected.InputFile]
		s.mu.RUnlock()
		if _, err := os.Stat(selected.InputFile); err != nil && !child && !live {
			RespondJSON(w, http.StatusOK, []any{})
			return
		}
		row["isCompleted"] = complete
		if coverage != "" {
			row["coverage"] = coverage
		}
		if failed {
			row["error"] = failure.Error
			row["errorLogPath"] = failure.ErrorLogPath
		}
	}
	RespondJSON(w, http.StatusOK, []any{row})
}

// handleInputFiles returns the list of input PCAP files.
func (s *Server) handleInputFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if q := r.URL.Query(); q.Get("view") == "readiness" && (q.Has("sessionId") || q.Has("inputFile")) {
		s.handleInputReadiness(w, r)
		return
	}

	// In service mode, return sessions as files
	if s.isServiceMode && s.sessionManager != nil {
		allSessions := s.visibleSessions(r)

		files := make([]FileInfo, 0)

		// First, add preloaded pcaps (visible to all users)
		for _, session := range allSessions {
			if !session.IsPreloaded {
				continue
			}

			fileInfo := FileInfo{
				ID:              session.SessionID, // Use session ID as file ID
				Name:            session.InputFilename,
				Path:            session.InputFile,
				Size:            session.InputFileSize,
				ModifiedTime:    session.UploadTimestamp.Unix(),
				IsCompleted:     session.Status == StatusCompleted,
				BPFFilter:       session.BPFFilter,
				ProcessingTime:  session.ProcessingTime,
				SessionID:       session.SessionID,
				ParentSessionID: session.ParentSessionID,
				ParentRunID:     session.ParentRunID, AnalysisSelector: session.AnalysisSelector, PacketSelection: session.PacketSelection,
				HasReportedIssue: session.HasReportedIssue,
				Coverage:         session.Coverage,
			}

			// Add error if failed
			if session.Status == StatusFailed && session.ErrorMessage != "" {
				fileInfo.Error = &session.ErrorMessage
				fileInfo.ErrorLogID = session.SessionID

				if session.ErrorLogPath != "" {
					fileInfo.ErrorLogPath = &session.ErrorLogPath
				}
			}

			files = append(files, fileInfo)
		}

		// Then add user's own uploaded files
		for _, session := range allSessions {
			if session.IsPreloaded {
				continue
			}

			fileInfo := FileInfo{
				ID:              session.SessionID, // Use session ID as file ID
				Name:            session.InputFilename,
				Path:            session.InputFile,
				Size:            session.InputFileSize,
				ModifiedTime:    session.UploadTimestamp.Unix(),
				IsCompleted:     session.Status == StatusCompleted,
				BPFFilter:       session.BPFFilter,
				ProcessingTime:  session.ProcessingTime,
				SessionID:       session.SessionID,
				ParentSessionID: session.ParentSessionID,
				ParentRunID:     session.ParentRunID, AnalysisSelector: session.AnalysisSelector, PacketSelection: session.PacketSelection,
				HasReportedIssue: session.HasReportedIssue,
				Coverage:         session.Coverage,
			}

			// Add error if failed
			if session.Status == StatusFailed && session.ErrorMessage != "" {
				fileInfo.Error = &session.ErrorMessage
				fileInfo.ErrorLogID = session.SessionID

				if session.ErrorLogPath != "" {
					fileInfo.ErrorLogPath = &session.ErrorLogPath
				}
			}

			files = append(files, fileInfo)
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(files); err != nil {
			http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		}
		return
	}

	// Local mode: return actual input files
	s.mu.RLock()
	completedFiles := make(map[string]bool)
	maps.Copy(completedFiles, s.completedFiles)
	inputFiles := slices.Clone(s.inputFiles)
	fileErrors := make(map[string]FileError)
	maps.Copy(fileErrors, s.fileErrors)
	fileBPFFilters := make(map[string]string)
	maps.Copy(fileBPFFilters, s.fileBPFFilters)
	fileProcessingTime := make(map[string]float64)
	maps.Copy(fileProcessingTime, s.fileProcessingTime)
	fileCoverage := maps.Clone(s.fileCoverage)
	reportedIssues := make(map[string]bool)
	maps.Copy(reportedIssues, s.reportedIssues)
	children := make(map[string]childAnalysis)
	maps.Copy(children, s.childAnalyses)
	liveInputs := map[string]ownedLiveCapture{}
	uploads := make(map[string]localUpload, len(s.localUploads))
	maps.Copy(uploads, s.localUploads)
	for path, state := range s.liveInputs {
		liveInputs[path] = *state
	}
	s.mu.RUnlock()

	files := make([]FileInfo, 0)
	for _, path := range inputFiles {
		info, err := os.Stat(path)
		child, isChild := children[path]
		live, isLive := liveInputs[path]
		if err != nil && !isChild && !isLive {
			continue
		}
		var size, modifiedTime int64
		if err == nil {
			size, modifiedTime = info.Size(), info.ModTime().Unix()
		} else if isChild {
			modifiedTime = child.CreatedAt.Unix()
		} else if isLive {
			modifiedTime = live.StartedAt.Unix()
		}

		// Calculate file hash - use this as the file ID
		hash := ""
		if err == nil {
			hash = s.cachedFileHash(path)
		}
		fileID := hash
		if fileID == "" {
			// Fallback to basename if hash calculation fails
			fileID = filepath.Base(path)
		}
		if child, ok := children[path]; ok {
			fileID = child.AnalysisID
		}
		if isLive {
			fileID = live.SessionID
		}
		if upload, ok := uploads[path]; ok {
			fileID = upload.AnalysisID
		}

		// Store the mapping from ID to path
		s.mu.Lock()
		s.fileIDToPath[fileID] = path
		s.mu.Unlock()

		fileInfo := FileInfo{
			ID:               fileID,
			Name:             filepath.Base(path),
			Path:             path,
			Size:             size,
			ModifiedTime:     modifiedTime,
			IsCompleted:      completedFiles[path],
			BPFFilter:        fileBPFFilters[path],
			ProcessingTime:   fileProcessingTime[path],
			Hash:             hash,
			HasReportedIssue: reportedIssues[hash],
			Coverage:         fileCoverage[path],
			ParentInputFile:  children[path].ParentInputFile,
			ParentRunID:      children[path].ParentRunID, AnalysisSelector: children[path].Selector, PacketSelection: children[path].PacketSelection,
		}
		if isLive {
			fileInfo.Name = "Live " + live.Interface
			if live.Continuous {
				fileInfo.Name += fmt.Sprintf(" · part %d", live.Part)
				fileInfo.LiveSession, fileInfo.LivePart = live.LiveSession, live.Part
			}
			fileInfo.SourceKind = "live-retained-segments"
			fileInfo.Live = !live.Completed
			fileInfo.CaptureInterface = live.Interface
		}
		if upload, ok := uploads[path]; ok {
			fileInfo.Name = upload.Filename
			fileInfo.SessionID = upload.AnalysisID
		}

		// Add error information if available
		if ferr, hasError := fileErrors[path]; hasError {
			fileInfo.Error = &ferr.Error
			// Local mode has no session, so the error log is addressed by the
			// file ID. Not by the path: an absolute path percent-encoded into
			// a URL segment decodes back to leading and embedded slashes,
			// which ServeMux then cleans, so the handler would receive a
			// mangled identifier. The ID is a hash and survives the round
			// trip unchanged.
			fileInfo.ErrorLogID = fileID

			if ferr.ErrorLogPath != "" {
				fileInfo.ErrorLogPath = &ferr.ErrorLogPath
			}
		}

		files = append(files, fileInfo)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(files); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// handleAuditFiles delegates to the shared handler
func (s *Server) handleAuditFiles(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	if scope != "" && scope != "current" {
		// Scoped variant: use shared resolver and union the union of audit
		// files across all returned directories. Record counts sum across
		// dirs, file size sums, modified time = max.
		sources, err := s.chartScopeSources(scope, r)
		if err != nil {
			writeSelectionError(w, err)
			return
		}
		multi := len(sources) > 1
		merged := map[string]*AuditFileInfo{}
		for _, src := range sources {
			files, err := listAuditFiles(r.Context(), src.OutputDir)
			if err != nil {
				if errors.Is(err, errAuditInventoryLimit) {
					http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
					return
				}
				if r.Context().Err() != nil {
					return
				}
				continue
			}
			for _, f := range files {
				if multi {
					f.Captures = []captureRef{src.ref()}
				}
				if existing, ok := merged[f.Type]; ok {
					existing.Captures = append(existing.Captures, f.Captures...)
					existing.RecordCount += f.RecordCount
					complete := existing.RecordCountComplete != nil && *existing.RecordCountComplete && f.RecordCountComplete != nil && *f.RecordCountComplete
					existing.RecordCountComplete = &complete
					existing.Size += f.Size
					if f.ModifiedTime > existing.ModifiedTime {
						existing.ModifiedTime = f.ModifiedTime
					}
				} else {
					copy := f // capture
					merged[f.Type] = &copy
				}
			}
		}
		out := make([]AuditFileInfo, 0, len(merged))
		for _, v := range merged {
			out = append(out, *v)
		}
		SortAuditFiles(out)
		RespondJSON(w, http.StatusOK, out)
		return
	}

	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return
	}
	HandleAuditFiles(selected.OutputDir)(w, r)
}

// handleAuditFilesFiltered delegates to the shared handler with community ID filtering
func (s *Server) handleAuditFilesFiltered(w http.ResponseWriter, r *http.Request) {
	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return
	}
	HandleAuditFilesFiltered(selected.OutputDir)(w, r)
}

// handleLogFiles supports the same dashboard scopes as handleAuditFiles.
func (s *Server) handleLogFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if scope := r.URL.Query().Get("scope"); scope != "" && scope != "current" {
		sources, err := s.chartScopeSources(scope, r)
		if err != nil {
			writeSelectionError(w, err)
			return
		}
		logs := []FileInfo{}
		for _, src := range sources {
			if r.Context().Err() != nil {
				return
			}
			files, err := listLogFiles(src.OutputDir)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) && scope == "all" {
					continue
				}
				RespondJSON(w, http.StatusInternalServerError, map[string]string{"error": "Cannot read analysis log directory"})
				return
			}
			for i := range files {
				if len(sources) > 1 {
					files[i].Captures = []captureRef{src.ref()}
				}
			}
			logs = append(logs, files...)
		}
		RespondJSON(w, http.StatusOK, logs)
		return
	}
	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return
	}
	HandleLogFiles(selected.OutputDir)(w, r)
}

// handleAuditRecords delegates to the shared handler
func (s *Server) handleAuditRecords(w http.ResponseWriter, r *http.Request) {
	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return
	}
	r, cancel, ok := s.boundAuditRequest(w, r)
	if !ok {
		return
	}
	defer cancel()
	HandleAuditRecords(selected.OutputDir)(w, r)
}

// handleLogContent delegates to the shared handler
func (s *Server) handleLogContent(w http.ResponseWriter, r *http.Request) {
	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return
	}
	HandleLogContent(selected.OutputDir)(w, r)
}

// handleDatabaseInfo returns information about the currently loaded databases
func (s *Server) handleDatabaseInfo(w http.ResponseWriter, r *http.Request) {
	log.Printf("[WebUI] handleDatabaseInfo called: method=%s", r.Method)

	if r.Method != http.MethodGet {
		log.Printf("[WebUI] handleDatabaseInfo: method not allowed: %s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Read database version
	configRoot := getConfigRootPath()
	versionFile := filepath.Join(configRoot, ".db-version")
	versionData, err := os.ReadFile(versionFile)
	version := "unknown"
	if err == nil {
		version = strings.TrimSpace(string(versionData))
		log.Printf("[WebUI] handleDatabaseInfo: version=%s", version)
	} else {
		log.Printf("[WebUI] handleDatabaseInfo: failed to read version file: %v", err)
	}

	// Get database folder path
	dbPath := getDataBaseFolderPath()
	log.Printf("[WebUI] handleDatabaseInfo: dbPath=%s", dbPath)

	// Check if database directory exists
	if _, err := os.Stat(dbPath); err != nil {
		log.Printf("[WebUI] handleDatabaseInfo: database directory does not exist or is inaccessible: %v", err)
		// Still return a valid response with empty files
	}

	// Scan database directory for files
	type DBFileInfo struct {
		Name         string `json:"name"`
		Path         string `json:"path"`
		Size         int64  `json:"size"`
		Type         string `json:"type"`
		ModifiedTime int64  `json:"modifiedTime"`
	}

	dbFiles := make([]DBFileInfo, 0)
	var totalSize int64

	files, err := os.ReadDir(dbPath)
	if err != nil {
		log.Printf("[WebUI] handleDatabaseInfo: failed to read database directory: %v", err)
		// Continue with empty files list
	} else {
		log.Printf("[WebUI] handleDatabaseInfo: found %d entries in database directory", len(files))
		for _, file := range files {
			name := file.Name()

			// Skip hidden files and metadata files
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "._") {
				continue
			}

			fullPath := filepath.Join(dbPath, name)
			var size int64
			var modTime time.Time

			if file.IsDir() {
				// Only process directories that are bleve indices
				if !strings.HasSuffix(name, ".bleve") && !strings.Contains(name, ".bleve") {
					continue
				}

				// Calculate directory size recursively for bleve indices
				size, err = calculateDirectorySize(fullPath)
				if err != nil {
					log.Printf("[WebUI] handleDatabaseInfo: failed to calculate directory size for %s: %v", name, err)
					continue
				}

				// Get directory modification time
				info, err := file.Info()
				if err != nil {
					log.Printf("[WebUI] handleDatabaseInfo: failed to get directory info for %s: %v", name, err)
					continue
				}
				modTime = info.ModTime()
			} else {
				// Regular file
				info, err := file.Info()
				if err != nil {
					log.Printf("[WebUI] handleDatabaseInfo: failed to get file info for %s: %v", name, err)
					continue
				}
				size = info.Size()
				modTime = info.ModTime()
			}

			// Determine database type
			dbType := "other"
			switch {
			case strings.HasSuffix(name, ".mmdb"):
				dbType = "mmdb"
			case strings.HasSuffix(name, ".sqlite"):
				dbType = "sqlite"
			case strings.HasSuffix(name, ".bleve") || strings.Contains(name, ".bleve"):
				// pre-v0.10 index, no longer read
				dbType = "bleve"
			case strings.HasSuffix(name, ".json"):
				dbType = "json"
			case strings.HasSuffix(name, ".csv"):
				dbType = "csv"
			case name == "hosts":
				dbType = "hosts"
			case name == "services":
				dbType = "services"
			}

			dbFiles = append(dbFiles, DBFileInfo{
				Name:         name,
				Path:         fullPath,
				Size:         size,
				Type:         dbType,
				ModifiedTime: modTime.Unix(),
			})

			totalSize += size
		}
		log.Printf("[WebUI] handleDatabaseInfo: returning %d database files, total size: %d bytes", len(dbFiles), totalSize)
	}

	response := map[string]any{
		"version":        version,
		"dbPath":         dbPath,
		"configRootPath": configRoot,
		"files":          dbFiles,
		"totalSize":      totalSize,
		"fileCount":      len(dbFiles),
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("[WebUI] handleDatabaseInfo: failed to encode response: %v", err)
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		return
	}

	log.Printf("[WebUI] handleDatabaseInfo: response sent successfully")
}

// getConfigRootPath returns the netcap config root path
func getConfigRootPath() string {
	configRoot := os.Getenv("NC_CONFIG_ROOT")
	if configRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join("/usr", "local", "etc", "netcap")
		}
		return filepath.Join(home, ".config", "netcap")
	}
	return configRoot
}

// getDataBaseFolderPath returns the database folder path
func getDataBaseFolderPath() string {
	return filepath.Join(getConfigRootPath(), "dbs")
}

// handleSetDirectory handles requests to change the active directory for multi-file mode
func (s *Server) handleSetDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		InputFile string `json:"inputFile"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid request: %v", err), http.StatusBadRequest)
		return
	}

	if req.InputFile == "" {
		http.Error(w, "Input file not specified", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Service mode: find session by input file path
	// This handles both preloaded pcaps and user-uploaded captures
	if s.isServiceMode && s.sessionManager != nil {
		allSessions := s.visibleSessions(r)
		var matchedSession *SessionInfo

		for _, session := range allSessions {
			if session.InputFile == req.InputFile {
				matchedSession = session
				break
			}
		}

		if matchedSession == nil {
			http.Error(w, "File not found or access denied", http.StatusNotFound)
			return
		}

		// Check if session is completed
		if matchedSession.Status != StatusCompleted {
			log.Printf("[WebUI] Session %s not completed yet (status: %s)", matchedSession.SessionID, matchedSession.Status)
			http.Error(w, fmt.Sprintf("Analysis not yet complete (status: %s)", matchedSession.Status), http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success":         true,
			"sessionId":       matchedSession.SessionID,
			"outputDir":       matchedSession.OutputDir,
			"activeInputFile": matchedSession.InputFile,
		})
		return
	}

	// Local mode: original logic
	// Find the input file in our list
	found := slices.Contains(s.inputFiles, req.InputFile)

	if !found {
		http.Error(w, "Input file not found in list", http.StatusNotFound)
		return
	}

	// Check if file is completed
	live := s.liveInputs[req.InputFile]
	if !s.completedFiles[req.InputFile] && (live == nil || live.Completed || live.Error != "") {
		http.Error(w, "File processing not yet complete", http.StatusBadRequest)
		return
	}

	// Get the actual output directory for this file
	newOutDir, exists := s.fileOutputDirs[req.InputFile]
	if !exists {
		// For single-file mode, use the current outDir as-is (it's already the correct directory)
		// For multi-file mode, calculate the subdirectory
		if len(s.inputFiles) == 1 {
			// Single file mode: outDir is already the correct per-file directory
			newOutDir = s.baseOutDir
			log.Printf("[WebUI] Single-file mode: using baseOutDir as-is: %s", newOutDir)
		} else {
			// Multi-file mode: calculate the subdirectory
			// Strip the file extension to get the directory name
			baseName := filepath.Base(req.InputFile)
			// Remove all known pcap extensions
			dirName := baseName
			for _, ext := range []string{".pcap", ".pcapng", ".cap", ".dmp"} {
				if before, ok := strings.CutSuffix(dirName, ext); ok {
					dirName = before
					break
				}
			}
			newOutDir = filepath.Join(s.baseOutDir, dirName)
			log.Printf("[WebUI] Multi-file mode: calculated path: %s (baseOutDir=%s, dirName=%s)",
				newOutDir, s.baseOutDir, dirName)
		}
	} else {
		log.Printf("[WebUI] Output directory found in map for file '%s': %s", req.InputFile, newOutDir)
	}

	// Update the active directory and file
	s.outDir = newOutDir
	s.activeInputFile = req.InputFile

	log.Printf("[WebUI] Active directory changed to: %s (for file: %s)", newOutDir, req.InputFile)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"success":         true,
		"outputDir":       newOutDir,
		"activeInputFile": req.InputFile,
	})
}

// handleReanalyze handles requests to reanalyze a PCAP file
// Each request creates a child analysis; parent results remain available.
func (s *Server) handleReanalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		InputFile string                `json:"inputFile"`
		SessionID string                `json:"sessionId,omitempty"` // For service mode
		RunID     string                `json:"runId,omitempty"`
		Selection *childPacketSelection `json:"selection,omitempty"`
	}

	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid request: %v", err), http.StatusBadRequest)
		return
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		http.Error(w, "A single JSON request is required", http.StatusBadRequest)
		return
	}

	if req.InputFile == "" && req.SessionID == "" {
		http.Error(w, "Input file or session ID required", http.StatusBadRequest)
		return
	}
	selected, err := s.resolveBodyCapture(r, req.InputFile, req.SessionID, req.RunID)
	if err != nil {
		writeSelectionError(w, err)
		return
	}
	req.InputFile = selected.InputFile
	if req.Selection != nil {
		if err := req.Selection.validate(selected.RunID); err != nil {
			writeSelectionError(w, err)
			return
		}
	}
	if s.isServiceMode {
		req.SessionID = selected.SessionID
	}
	if s.isServiceMode && (s.sessionManager == nil || req.SessionID == "") {
		http.Error(w, "Session ID required", http.StatusBadRequest)
		return
	}

	// Service mode: handle by session ID
	if s.isServiceMode && s.sessionManager != nil && req.SessionID != "" {
		clientIP := s.getUserIP(r)
		session, ok := s.sessionManager.GetSession(req.SessionID)
		if !ok {
			http.Error(w, "Session not found", http.StatusNotFound)
			return
		}
		if req.InputFile != "" && req.InputFile != session.InputFile {
			http.Error(w, "Input file conflicts with session", http.StatusConflict)
			return
		}

		// Check access rights
		if !sessionVisible(r, session) {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		// Check if already processing
		if session.Status == StatusProcessing || session.Status == StatusQueued {
			http.Error(w, "Analysis is already in progress", http.StatusConflict)
			return
		}

		// A reanalysis counts like an upload.
		err := s.visitorLimit(r)
		if err == nil {
			err = s.checkStorage(0)
		}
		if err != nil {
			http.Error(w, err.Error(), visitorLimitStatus(err))
			return
		}

		release, available := leaseOfflineMutation(session.OutputDir)
		if !available {
			http.Error(w, "Capture output is busy", http.StatusConflict)
			return
		}
		defer release()
		s.queueChildAnalysis(w, r, session.InputFile, session.OutputDir, session.SessionID, clientIP, req.Selection, selected.RunID)
		return
	}

	// Local mode: handle by input file path
	s.mu.Lock()

	// Find the input file in our list
	found := slices.Contains(s.inputFiles, req.InputFile)

	if !found {
		s.mu.Unlock()
		http.Error(w, "Input file not found in list", http.StatusNotFound)
		return
	}

	// Check if already processing (not completed)
	if !s.completedFiles[req.InputFile] {
		// Could be still processing
		if _, hasError := s.fileErrors[req.InputFile]; !hasError {
			s.mu.Unlock()
			http.Error(w, "File is currently being processed", http.StatusConflict)
			return
		}
	}

	// Get the output directory for this file
	outputDir, exists := s.fileOutputDirs[req.InputFile]
	if !exists {
		// Calculate the subdirectory
		dirName := filepath.Base(req.InputFile)
		for ext := filepath.Ext(dirName); ext != ""; ext = filepath.Ext(dirName) {
			dirName = strings.TrimSuffix(dirName, ext)
		}
		outputDir = filepath.Join(s.baseOutDir, dirName)
	}

	// Keep the parent stable while its source and provenance are snapshotted.
	release, available := leaseOfflineMutation(outputDir)
	if !available {
		s.mu.Unlock()
		http.Error(w, "Capture output is busy", http.StatusConflict)
		return
	}
	defer release()
	s.mu.Unlock()
	s.queueChildAnalysis(w, r, req.InputFile, outputDir, "", "", req.Selection, selected.RunID)
}

// handleVersion returns version information
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Get short version of commit hash (first 7 characters)
	shortCommit := netcap.Commit
	if len(shortCommit) > 7 {
		shortCommit = shortCommit[:7]
	}

	response := map[string]string{
		"version":         netcap.Version,
		"commit":          shortCommit,
		"gopacketVersion": netcap.GopacketVersion,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// SystemInfo represents system hardware information
type SystemInfo struct {
	NumCPU       int    `json:"numCPU"`
	NumGoroutine int    `json:"numGoroutine"`
	TotalMemory  uint64 `json:"totalMemory"`
	FreeMemory   uint64 `json:"freeMemory"`
	UsedMemory   uint64 `json:"usedMemory"`
	GOOS         string `json:"goos"`
	GOARCH       string `json:"goarch"`
}

// handleSystemInfo returns system information
func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	info := SystemInfo{
		NumCPU:       runtime.NumCPU(),
		NumGoroutine: runtime.NumGoroutine(),
		TotalMemory:  getTotalMemory(),
		FreeMemory:   getFreeMemory(),
		UsedMemory:   memStats.Sys,
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(info); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// calculateDirectorySize recursively calculates the total size of a directory
func calculateDirectorySize(path string) (int64, error) {
	var size int64
	err := filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size, err
}

// NetworkInterfaceInfo represents a network interface
type NetworkInterfaceInfo struct {
	Index        int      `json:"index"`
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	Flags        string   `json:"flags"`
	HardwareAddr string   `json:"hardwareAddr"`
	MTU          int      `json:"mtu"`
	Addrs        []string `json:"addrs"`
}

// handleNetworkInterfaces returns list of available network interfaces
func (s *Server) handleNetworkInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Interface names, MACs and addresses describe the host, not the uploaded captures.
	if s.isServiceMode {
		http.Error(w, "host interfaces are local-mode only", http.StatusForbidden)
		return
	}

	result, err := systemNetworkInterfaces()
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to get network interfaces: %v", err), http.StatusInternalServerError)
		return
	}

	RespondJSON(w, http.StatusOK, result)
}

func systemNetworkInterfaces() ([]NetworkInterfaceInfo, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]NetworkInterfaceInfo, 0, len(interfaces))
	for _, nic := range interfaces {
		// Get IP addresses for this interface
		addrs, err := nic.Addrs()
		var addrStrings []string
		if err == nil {
			for _, addr := range addrs {
				addrStrings = append(addrStrings, addr.String())
			}
		}

		result = append(result, NetworkInterfaceInfo{
			Index:        nic.Index,
			Name:         nic.Name,
			Flags:        nic.Flags.String(),
			HardwareAddr: nic.HardwareAddr.String(),
			MTU:          nic.MTU,
			Addrs:        addrStrings,
		})
	}

	return result, nil
}

// DPIInfo represents DPI configuration and version information
type DPIInfo struct {
	Enabled              bool                `json:"enabled"`
	HasSupport           bool                `json:"hasSupport"`
	NDPIVersion          string              `json:"ndpiVersion"`
	LibprotoidentVersion string              `json:"libprotoidentVersion"`
	GoDPIVersion         string              `json:"goDpiVersion"`
	ActiveModules        []string            `json:"activeModules"`
	AvailableModules     []string            `json:"availableModules"`
	ModuleProtocols      map[string][]string `json:"moduleProtocols"` // New: protocols supported by each module
	// External documentation links for supported protocols
	NDPIProtocolsURL          string `json:"ndpiProtocolsUrl"`
	LibprotoidentProtocolsURL string `json:"libprotoidentProtocolsUrl"`
}

// handleDPIInfo returns DPI configuration and version information
func (s *Server) handleDPIInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Use the configured DPI state (from -dpi flag) rather than runtime state
	// Runtime state may be false after processing completes and DPI is destroyed,
	// but we want to show whether DPI was used during processing
	s.mu.RLock()
	dpiConfigured := s.dpiConfigured
	s.mu.RUnlock()

	info := DPIInfo{
		Enabled:                   dpiConfigured,
		HasSupport:                dpi.HasDPISupport(),
		NDPIVersion:               dpi.NDPIVersion,
		LibprotoidentVersion:      dpi.LibprotoidentVersion,
		GoDPIVersion:              dpi.GoDPIVersion,
		AvailableModules:          []string{"ndpi", "lpi", "go"},
		ModuleProtocols:           dpi.GetModuleProtocols(), // New: fetch protocols from each module
		NDPIProtocolsURL:          "https://github.com/ntop/nDPI/wiki/Supported-Protocols",
		LibprotoidentProtocolsURL: "https://github.com/wanduow/libprotoident/wiki/SupportedProtocols",
	}

	// Determine active modules based on what's configured
	// Note: This reflects what was configured at startup via the -dpi flag
	if dpiConfigured {
		// When DPI was configured, all modules were active during processing
		info.ActiveModules = []string{"ndpi", "lpi", "go"}
	} else {
		info.ActiveModules = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(info); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// handleDPIPreferences handles getting and setting DPI module preferences for the current user
func (s *Server) handleDPIPreferences(w http.ResponseWriter, r *http.Request) {
	userIP := s.getUserIP(r)

	switch r.Method {
	case http.MethodGet:
		// Get user's DPI preferences
		prefs := s.GetDPIPreferences(userIP)
		if prefs == nil {
			// Return default: all modules enabled if DPI was configured
			s.mu.RLock()
			dpiConfigured := s.dpiConfigured
			s.mu.RUnlock()

			defaultModules := []string{}
			if dpiConfigured {
				defaultModules = []string{"ndpi", "lpi", "go"}
			}
			prefs = &UserDPIPreferences{
				EnabledModules: defaultModules,
				LastUpdated:    time.Now(),
			}
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(prefs); err != nil {
			http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		}

	case http.MethodPost:
		// Set user's DPI preferences
		var prefs UserDPIPreferences
		if err := json.NewDecoder(r.Body).Decode(&prefs); err != nil {
			http.Error(w, fmt.Sprintf("Invalid request body: %v", err), http.StatusBadRequest)
			return
		}

		// Validate that all specified modules are available
		availableModules := map[string]bool{"ndpi": true, "lpi": true, "go": true}
		for _, module := range prefs.EnabledModules {
			if !availableModules[module] {
				http.Error(w, fmt.Sprintf("Invalid module: %s", module), http.StatusBadRequest)
				return
			}
		}

		s.SetDPIPreferences(userIP, &prefs)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success":     true,
			"message":     "DPI preferences updated successfully",
			"messageI18n": requestUIMessage(r, "config.dpi.saved", "DPI preferences updated successfully", nil),
		})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// ConfigOption represents a configuration option
type ConfigOption struct {
	Name            string    `json:"name"`
	Value           any       `json:"value"`
	Default         any       `json:"default"`
	Type            string    `json:"type"`
	Description     string    `json:"description"`
	Category        string    `json:"category"`
	IsEditable      bool      `json:"isEditable"`
	LabelI18n       UIMessage `json:"labelI18n"`
	DescriptionI18n UIMessage `json:"descriptionI18n"`
	CategoryI18n    UIMessage `json:"categoryI18n"`
}

// handleConfig returns the current configuration
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	p := PresentationFromRequest(r)
	presentationHeaders(w, p)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	selected, selectionErr := s.resolveCaptureSelection(r)
	if selectionErr != nil && (r.URL.Query().Has("sessionId") || r.URL.Query().Has("inputFile") || r.URL.Query().Has("runId")) {
		writeSelectionError(w, selectionErr)
		return
	}
	var sessionConfig *SessionInfo
	sessionID := ""

	s.mu.RLock()
	if s.isServiceMode && selected.SessionID != "" && s.sessionManager != nil {
		if session, ok := s.sessionManager.GetSession(selected.SessionID); ok {
			sessionConfig = session
			sessionID = selected.SessionID
		}
	}
	s.mu.RUnlock()

	// Configuration is always read-only in webUI
	if !s.isServiceMode && selectionErr == nil && selected.InputFile != "" {
		s.mu.RLock()
		sessionConfig = &SessionInfo{InputFile: selected.InputFile, OutputDir: selected.OutputDir, BPFFilter: s.fileBPFFilters[selected.InputFile]}
		s.mu.RUnlock()
	}
	// Pass session config if available for session-specific configuration
	config := s.getConfigOptions(sessionConfig)
	if selectionErr == nil {
		for i := range config {
			switch config[i].Name {
			case "input":
				config[i].Value = selected.InputFile
			case "out":
				config[i].Value = selected.OutputDir
			}
		}
	}

	response := map[string]any{
		"readOnly":            true,
		"isServiceMode":       s.isServiceMode,
		"options":             config,
		"configurationOrigin": "server runtime with selected input/output and stored session settings; use capture evidence for historical producer settings",
	}
	if selectionErr == nil {
		response["inputFile"] = selected.InputFile
		response["sessionSpecific"] = true
		if data, err := artifactio.Read(r.Context(), selected.OutputDir, "analysis-runtime.json", 2<<20); err == nil {
			var admitted jobSettings
			if json.Unmarshal(data, &admitted) == nil && admitted.Version == 1 {
				values := map[string]any{"bpf": admitted.BPF, "include": admitted.IncludeDecoders, "exclude": admitted.ExcludeDecoders, "dpi": admitted.DPI, "payload": admitted.Payload}
				for i := range config {
					if value, ok := values[config[i].Name]; ok {
						config[i].Value = value
					}
				}
				response["admittedSettings"] = map[string]any{"dpi": admitted.DPI, "dpiSupported": admitted.DPISupported, "payload": admitted.Payload, "networkDetection": admitted.NetworkDetection, "dnsResolutionContext": admitted.DNSContext, "bpf": admitted.BPF, "includeDecoders": admitted.IncludeDecoders, "excludeDecoders": admitted.ExcludeDecoders, "schemaFiles": len(admitted.SchemaHashes)}
				response["admittedSettings"].(map[string]any)["ja4plusSupported"] = admitted.JA4PlusSupported
				response["configurationOrigin"] = "admission snapshot for controlled options; other options are server runtime defaults; capture evidence records producer settings"
			}
			if data, err := artifactio.Read(r.Context(), selected.OutputDir, rulePackProvenanceFile, 4<<10); err == nil {
				var provenance rulePackProvenance
				if json.Unmarshal(data, &provenance) == nil {
					response["detectionRulePack"] = provenance
				}
			}
		}
	}

	// Add session information if in service mode with active session
	if sessionID != "" {
		response["sessionId"] = sessionID
		response["sessionSpecific"] = true
	}
	presentConfigOptions(config, p)
	originID := "config.origin.runtime"
	if _, ok := response["admittedSettings"]; ok {
		originID = "config.origin.admission"
	}
	response["configurationOriginI18n"] = p.message(originID, response["configurationOrigin"].(string), nil)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// getConfigOptions returns the current configuration options from capture package
// Note: This function uses the RuntimeConfig passed during server initialization to show actual values
// If sessionConfig is provided, it will use session-specific configuration values
func (s *Server) getConfigOptions(sessionConfig *SessionInfo) []ConfigOption {
	// Use runtime config values if available, otherwise fall back to defaults
	s.mu.RLock()
	var rc *RuntimeConfig
	if s.runtimeConfig != nil {
		copy := *s.runtimeConfig
		rc = &copy
	}
	dpiConfigured := s.dpiConfigured
	serverOutput := s.outDir
	s.mu.RUnlock()

	// Determine input and output based on session or global config
	inputValue := s.getInputValue()
	outputValue := serverOutput

	if sessionConfig != nil {
		inputValue = sessionConfig.InputFile
		outputValue = sessionConfig.OutputDir
	}

	// Get values from runtime config or use defaults
	// Note: Some defaults are hardcoded here as they're not defined in the defaults package
	compressValue := true // default compression enabled
	bufferValue := true   // default buffering enabled
	workersValue := defaults.CaptureWorkers()
	pbufValue := defaults.PacketBuffer
	membufValue := defaults.BufferSize
	ifaceValue := ""
	promiscValue := true // default promiscuous mode enabled
	snaplenValue := defaults.SnapLen
	baseLayerValue := "ethernet" // default base layer
	decodeOptsValue := "lazy"    // default decode options
	contextValue := true         // default context enabled
	macDBValue := true           // default mac database enabled
	serviceDBValue := true       // default service database enabled
	geoDBValue := false          // default geolocation disabled
	reverseDNSValue := false     // default reverse DNS disabled
	localDNSValue := false       // default local DNS disabled
	reassembleValue := true      // default reassembly enabled
	flushEveryValue := defaults.FlushEvery
	checksumValue := defaults.Checksum
	noOptCheckValue := defaults.NoOptCheck
	ignoreFSMErrValue := defaults.IgnoreFSMErr
	allowMissingInitValue := defaults.AllowMissingInit
	closePendingTimeoutValue := defaults.ClosePendingTimeout.String()
	closeInactiveTimeoutValue := defaults.CloseInactiveTimeout.String()
	protoValue := true // default protobuf output enabled
	jsonValue := false // default JSON output disabled
	csvValue := false  // default CSV output disabled
	elasticValue := false
	elasticAddrsValue := ""
	elasticUserValue := ""
	ignoreUnknownValue := true // default ignore unknown packets
	freeOSMemValue := 0
	connFlushIntervalValue := defaults.ConnFlushInterval
	connTimeoutValue := defaults.ConnTimeOut.String()
	flowFlushIntervalValue := defaults.FlowFlushInterval
	flowTimeoutValue := defaults.FlowTimeOut.String()

	// Override with actual runtime values if available
	if rc != nil {
		compressValue = rc.Compress
		bufferValue = rc.Buffer
		if rc.Workers > 0 {
			workersValue = rc.Workers
		}
		if rc.PacketBuffer > 0 {
			pbufValue = rc.PacketBuffer
		}
		if rc.MemBufSize > 0 {
			membufValue = rc.MemBufSize
		}
		ifaceValue = rc.Interface
		promiscValue = rc.PromiscMode
		if rc.SnapLen > 0 {
			snaplenValue = rc.SnapLen
		}
		if rc.BaseLayer != "" {
			baseLayerValue = rc.BaseLayer
		}
		if rc.DecodeOptions != "" {
			decodeOptsValue = rc.DecodeOptions
		}
		contextValue = rc.Context
		macDBValue = rc.MacDB
		serviceDBValue = rc.ServiceDB
		geoDBValue = rc.GeoDB
		reverseDNSValue = rc.ReverseDNS
		localDNSValue = rc.LocalDNS
		reassembleValue = rc.ReassembleConnections
		if rc.FlushEvery > 0 {
			flushEveryValue = rc.FlushEvery
		}
		checksumValue = rc.Checksum
		noOptCheckValue = rc.NoOptCheck
		ignoreFSMErrValue = rc.IgnoreFSMErr
		allowMissingInitValue = rc.AllowMissingInit
		if rc.ClosePendingTimeout > 0 {
			closePendingTimeoutValue = rc.ClosePendingTimeout.String()
		}
		if rc.CloseInactiveTimeout > 0 {
			closeInactiveTimeoutValue = rc.CloseInactiveTimeout.String()
		}
		protoValue = rc.Proto
		jsonValue = rc.JSON
		csvValue = rc.CSV
		elasticValue = rc.Elastic
		elasticAddrsValue = rc.ElasticAddrs
		elasticUserValue = rc.ElasticUser
		ignoreUnknownValue = rc.IgnoreUnknown
		freeOSMemValue = rc.FreeOSMemory
		if rc.ConnFlushInterval > 0 {
			connFlushIntervalValue = rc.ConnFlushInterval
		}
		if rc.ConnTimeout > 0 {
			connTimeoutValue = rc.ConnTimeout.String()
		}
		if rc.FlowFlushInterval > 0 {
			flowFlushIntervalValue = rc.FlowFlushInterval
		}
		if rc.FlowTimeout > 0 {
			flowTimeoutValue = rc.FlowTimeout.String()
		}
	}

	options := []ConfigOption{
		// Input/Output Configuration
		{
			Name:        "input",
			Value:       inputValue,
			Default:     "",
			Type:        "string",
			Description: "Read specified file, can either be a pcap or netcap audit record file",
			Category:    "Input/Output",
			IsEditable:  false,
		},
		{
			Name:        "out",
			Value:       outputValue,
			Default:     "",
			Type:        "string",
			Description: "Specify output directory, will be created if it does not exist",
			Category:    "Input/Output",
			IsEditable:  false,
		},
		{
			Name:        "compress",
			Value:       compressValue,
			Default:     true,
			Type:        "bool",
			Description: "Compress output with gzip",
			Category:    "Input/Output",
			IsEditable:  false,
		},

		// Performance Configuration
		{
			Name:        "workers",
			Value:       workersValue,
			Default:     defaults.CaptureWorkers(),
			Type:        "int",
			Description: "Number of workers",
			Category:    "Performance",
			IsEditable:  false,
		},
		{
			Name:        "pbuf",
			Value:       pbufValue,
			Default:     defaults.PacketBuffer,
			Type:        "int",
			Description: "Set packet buffer size, for channels that feed data to workers",
			Category:    "Performance",
			IsEditable:  false,
		},
		{
			Name:        "membuf-size",
			Value:       membufValue,
			Default:     defaults.BufferSize,
			Type:        "int",
			Description: "Set size for membuf",
			Category:    "Performance",
			IsEditable:  false,
		},

		// Network Capture Configuration
		{
			Name:        "bpf",
			Value:       s.getBPFValue(sessionConfig),
			Default:     "",
			Type:        "string",
			Description: "Supply a BPF filter to use prior to processing packets with netcap",
			Category:    "Network Capture",
			IsEditable:  false,
		},
		{
			Name:        "iface",
			Value:       ifaceValue,
			Default:     "",
			Type:        "string",
			Description: "Attach to network interface and capture in live mode",
			Category:    "Network Capture",
			IsEditable:  false,
		},
		{
			Name:        "promisc",
			Value:       promiscValue,
			Default:     true,
			Type:        "bool",
			Description: "Toggle promiscuous mode for live capture",
			Category:    "Network Capture",
			IsEditable:  false,
		},
		{
			Name:        "snaplen",
			Value:       snaplenValue,
			Default:     defaults.SnapLen,
			Type:        "int",
			Description: "Configure snaplen for live capture from interface",
			Category:    "Network Capture",
			IsEditable:  false,
		},

		// Decoder Configuration
		{
			Name:        "include",
			Value:       s.getIncludeDecodersValue(sessionConfig),
			Default:     "",
			Type:        "string",
			Description: "Include specific decoders (comma-separated)",
			Category:    "Decoders",
			IsEditable:  false,
		},
		{
			Name:        "exclude",
			Value:       s.getExcludeDecodersValue(sessionConfig),
			Default:     "",
			Type:        "string",
			Description: "Exclude specific decoders (comma-separated)",
			Category:    "Decoders",
			IsEditable:  false,
		},
		{
			Name:        "base",
			Value:       baseLayerValue,
			Default:     "ethernet",
			Type:        "string",
			Description: "Select base layer",
			Category:    "Decoders",
			IsEditable:  false,
		},
		{
			Name:        "opts",
			Value:       decodeOptsValue,
			Default:     "lazy",
			Type:        "string",
			Description: "Select decoding options",
			Category:    "Decoders",
			IsEditable:  false,
		},
		{
			Name:        "payload",
			Value:       s.GetPayloadCapture(),
			Default:     false,
			Type:        "bool",
			Description: "Capture payload for supported layers (can be toggled at runtime for future analysis)",
			Category:    "Decoders",
			IsEditable:  true,
		},
		{
			Name:        "context",
			Value:       contextValue,
			Default:     true,
			Type:        "bool",
			Description: "Add packet flow context to selected audit records",
			Category:    "Decoders",
			IsEditable:  false,
		},

		// Database and Enrichment
		{
			Name:        "macDB",
			Value:       macDBValue,
			Default:     true,
			Type:        "bool",
			Description: "Use mac to vendor database for device profiling",
			Category:    "Database",
			IsEditable:  false,
		},
		{
			Name:        "serviceDB",
			Value:       serviceDBValue,
			Default:     true,
			Type:        "bool",
			Description: "Use serviceDB for device profiling",
			Category:    "Database",
			IsEditable:  false,
		},
		{
			Name:        "geoDB",
			Value:       geoDBValue,
			Default:     false,
			Type:        "bool",
			Description: "Use geolocation for device profiling",
			Category:    "Database",
			IsEditable:  false,
		},
		{
			Name:        "dpi",
			Value:       dpiConfigured,
			Default:     false,
			Type:        "bool",
			Description: "Use DPI libs to enrich IPProfile audit records",
			Category:    "Database",
			IsEditable:  false,
		},
		{
			Name:        "reverse-dns",
			Value:       reverseDNSValue,
			Default:     false,
			Type:        "bool",
			Description: "Resolve IPs to domains via the operating systems default DNS resolver",
			Category:    "Database",
			IsEditable:  false,
		},
		{
			Name:        "local-dns",
			Value:       localDNSValue,
			Default:     false,
			Type:        "bool",
			Description: "Resolve DNS locally via hosts file in the database dir",
			Category:    "Database",
			IsEditable:  false,
		},

		// TCP Reassembly Configuration
		{
			Name:        "reassemble-connections",
			Value:       reassembleValue,
			Default:     true,
			Type:        "bool",
			Description: "Reassemble TCP connections",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "flushevery",
			Value:       flushEveryValue,
			Default:     defaults.FlushEvery,
			Type:        "int",
			Description: "Flush assembler every N packets",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "checksum",
			Value:       checksumValue,
			Default:     defaults.Checksum,
			Type:        "bool",
			Description: "Check TCP checksum",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "nooptcheck",
			Value:       noOptCheckValue,
			Default:     defaults.NoOptCheck,
			Type:        "bool",
			Description: "Do not check TCP options (useful to ignore MSS on captures with TSO)",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "ignorefsmerr",
			Value:       ignoreFSMErrValue,
			Default:     defaults.IgnoreFSMErr,
			Type:        "bool",
			Description: "Ignore TCP FSM errors",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "allowmissinginit",
			Value:       allowMissingInitValue,
			Default:     defaults.AllowMissingInit,
			Type:        "bool",
			Description: "Support streams without SYN/SYN+ACK/ACK sequence",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "close-pending-timeout",
			Value:       closePendingTimeoutValue,
			Default:     defaults.ClosePendingTimeout.String(),
			Type:        "duration",
			Description: "Reassembly: close connections that have pending bytes",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},
		{
			Name:        "close-inactive-timeout",
			Value:       closeInactiveTimeoutValue,
			Default:     defaults.CloseInactiveTimeout.String(),
			Type:        "duration",
			Description: "Reassembly: close connections that are inactive",
			Category:    "TCP Reassembly",
			IsEditable:  false,
		},

		// Output Format Configuration
		{
			Name:        "proto",
			Value:       protoValue,
			Default:     true,
			Type:        "bool",
			Description: "Output data as protobuf",
			Category:    "Output Format",
			IsEditable:  false,
		},
		{
			Name:        "json",
			Value:       jsonValue,
			Default:     false,
			Type:        "bool",
			Description: "Output data as JSON",
			Category:    "Output Format",
			IsEditable:  false,
		},
		{
			Name:        "csv",
			Value:       csvValue,
			Default:     false,
			Type:        "bool",
			Description: "Output data as CSV",
			Category:    "Output Format",
			IsEditable:  false,
		},

		// Elastic Configuration
		{
			Name:        "elastic",
			Value:       elasticValue,
			Default:     false,
			Type:        "bool",
			Description: "Write data to elastic db",
			Category:    "Elastic",
			IsEditable:  false,
		},
		{
			Name:        "elastic-addrs",
			Value:       elasticAddrsValue,
			Default:     "",
			Type:        "string",
			Description: "Elastic db endpoints to write data to",
			Category:    "Elastic",
			IsEditable:  false,
		},
		{
			Name:        "elastic-user",
			Value:       elasticUserValue,
			Default:     "",
			Type:        "string",
			Description: "Elastic db username",
			Category:    "Elastic",
			IsEditable:  false,
		},

		// Advanced Configuration
		{
			Name:        "debug",
			Value:       s.GetDebugLogging(),
			Default:     false,
			Type:        "bool",
			Description: "Enable debug logging (can be toggled at runtime)",
			Category:    "Advanced",
			IsEditable:  true,
		},
		{
			Name:        "buf",
			Value:       bufferValue,
			Default:     true,
			Type:        "bool",
			Description: "Buffer data in memory before writing to disk",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "ignore-unknown",
			Value:       ignoreUnknownValue,
			Default:     true,
			Type:        "bool",
			Description: "Disable writing unknown packets into a pcap file",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "free-os-mem",
			Value:       freeOSMemValue,
			Default:     0,
			Type:        "int",
			Description: "Free OS memory every X minutes, disabled if set to 0",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "conn-flush-interval",
			Value:       connFlushIntervalValue,
			Default:     defaults.ConnFlushInterval,
			Type:        "int",
			Description: "Flush connections every X flows",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "conn-timeout",
			Value:       connTimeoutValue,
			Default:     defaults.ConnTimeOut.String(),
			Type:        "duration",
			Description: "Close connections older than X seconds",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "flow-flush-interval",
			Value:       flowFlushIntervalValue,
			Default:     defaults.FlowFlushInterval,
			Type:        "int",
			Description: "Flushes flows every X flows",
			Category:    "Advanced",
			IsEditable:  false,
		},
		{
			Name:        "flow-timeout",
			Value:       flowTimeoutValue,
			Default:     defaults.FlowTimeOut.String(),
			Type:        "duration",
			Description: "Closes flows older than flowTimeout",
			Category:    "Advanced",
			IsEditable:  false,
		},
	}

	presentConfigOptions(options, Presentation{})
	return options
}

// getInputValue returns the input file(s) as a displayable string
func (s *Server) getInputValue() string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.inputFiles) == 0 {
		return ""
	}
	if len(s.inputFiles) == 1 {
		return s.inputFiles[0]
	}
	return fmt.Sprintf("%d files", len(s.inputFiles))
}

// getBPFValue returns the BPF filter value, preferring session-specific value
func (s *Server) getBPFValue(sessionConfig *SessionInfo) string {
	if sessionConfig != nil && sessionConfig.BPFFilter != "" {
		return sessionConfig.BPFFilter
	}
	return ""
}

// getIncludeDecodersValue returns the include decoders value, preferring session-specific value
func (s *Server) getIncludeDecodersValue(sessionConfig *SessionInfo) string {
	if sessionConfig != nil && sessionConfig.IncludeDecoders != "" {
		return sessionConfig.IncludeDecoders
	}
	return ""
}

// getExcludeDecodersValue returns the exclude decoders value, preferring session-specific value
func (s *Server) getExcludeDecodersValue(sessionConfig *SessionInfo) string {
	if sessionConfig != nil && sessionConfig.ExcludeDecoders != "" {
		return sessionConfig.ExcludeDecoders
	}
	return ""
}

// handleDebugToggle handles runtime debug logging toggle requests
func (s *Server) handleDebugToggle(w http.ResponseWriter, r *http.Request) {
	presentationHeaders(w, PresentationFromRequest(r))
	if r.Method == http.MethodGet {
		// Return current debug state
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": s.GetDebugLogging(),
		})
		return
	}

	if r.Method == http.MethodPost {
		// Update debug state
		var req struct {
			Enabled bool `json:"enabled"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("Invalid request: %v", err), http.StatusBadRequest)
			return
		}

		s.SetDebugLogging(req.Enabled)

		// Update the collector's log level if available
		s.mu.RLock()
		collector := s.collector
		s.mu.RUnlock()

		if collector != nil {
			collector.SetLogLevel(req.Enabled)
		}

		log.Printf("[WebUI] Debug logging %s", map[bool]string{true: "enabled", false: "disabled"}[req.Enabled])

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled":     req.Enabled,
			"message":     fmt.Sprintf("Debug logging %s", map[bool]string{true: "enabled", false: "disabled"}[req.Enabled]),
			"code":        map[bool]string{true: "debug_enabled", false: "debug_disabled"}[req.Enabled],
			"messageI18n": PresentationFromRequest(r).message(map[bool]string{true: "config.debug.enabled", false: "config.debug.disabled"}[req.Enabled], map[bool]string{true: "Debug logging enabled", false: "Debug logging disabled"}[req.Enabled], nil),
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handlePayloadToggle handles runtime payload capture toggle requests
func (s *Server) handlePayloadToggle(w http.ResponseWriter, r *http.Request) {
	presentationHeaders(w, PresentationFromRequest(r))
	if r.Method == http.MethodGet {
		// Return current payload capture state
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": s.GetPayloadCapture(),
		})
		return
	}

	if r.Method == http.MethodPost {
		// Update payload capture state
		var req struct {
			Enabled bool `json:"enabled"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("Invalid request: %v", err), http.StatusBadRequest)
			return
		}

		s.SetPayloadCapture(req.Enabled)

		log.Printf("[WebUI] Payload capture %s (will apply to future analysis)", map[bool]string{true: "enabled", false: "disabled"}[req.Enabled])

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled":     req.Enabled,
			"message":     fmt.Sprintf("Payload capture %s (will apply to future analysis)", map[bool]string{true: "enabled", false: "disabled"}[req.Enabled]),
			"code":        map[bool]string{true: "payload_enabled", false: "payload_disabled"}[req.Enabled],
			"messageI18n": PresentationFromRequest(r).message(map[bool]string{true: "config.payload.enabled", false: "config.payload.disabled"}[req.Enabled], map[bool]string{true: "Payload capture enabled (will apply to future analysis)", false: "Payload capture disabled (will apply to future analysis)"}[req.Enabled], nil),
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handleStopCapture handles requests to stop the live capture
func (s *Server) handleStopCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var requestedOutput string
		if r.URL.Query().Has("sessionId") || r.URL.Query().Has("inputFile") {
			selected, err := s.resolveCaptureSelection(r)
			if err != nil {
				writeSelectionError(w, err)
				return
			}
			requestedOutput = selected.OutputDir
		}
		s.mu.Lock()
		running := s.ownedLive
		if running != nil && running.Completed {
			running = nil
		}
		if requestedOutput != "" && (running == nil || running.Output != requestedOutput) {
			s.mu.Unlock()
			http.Error(w, "selector is not the running live capture", 409)
			return
		}

		// Owned captures stop themselves; otherwise the server-wide live mode.
		if running == nil && !s.isLiveMode {
			s.mu.Unlock()
			http.Error(w, "Not in live capture mode", http.StatusBadRequest)
			return
		}
		stop := s.stopCapture
		if running != nil {
			stop = running.Cancel
		}

		// Check if we have a stop function
		if stop == nil {
			s.mu.Unlock()
			http.Error(w, "Stop capture function not available", http.StatusInternalServerError)
			return
		}

		// Call the cancel function to stop the live capture
		log.Println("[WebUI] Stop capture requested via web UI")
		if running != nil {
			running.Stopping = true
			if session := s.liveSessions[running.LiveSession]; session != nil {
				session.Stopping = true
			}
		}
		stop()
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"success":     true,
			"message":     "Live capture stop requested",
			"messageI18n": requestUIMessage(r, "capture.stop_requested", "Live capture stop requested", nil),
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// handleUpload handles file uploads for analysis
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	release := s.admitCaptureUpload(w, s.getUserIP(r), maxConcurrentCaptureUploads)
	if release == nil {
		return
	}
	defer release()
	limit := localUploadLimit
	if s.isServiceMode {
		limit = 200 << 20
	}
	file, header, err := receiveCaptureUpload(w, r, "", limit)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]any{
			"error":   err.Error(),
			"success": false,
		})
		return
	}
	defer func() {
		file.Close()
		os.Remove(file.Name())
	}()

	// Service mode keeps its smaller admission limit.
	if s.isServiceMode {
		maxSize := int64(200 * 1024 * 1024)
		if header.Size > maxSize {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"error":   fmt.Sprintf("File size (%d bytes) exceeds maximum allowed size (%d bytes)", header.Size, maxSize),
				"success": false,
			})
			return
		}
	}

	// Validate file extension. Sanitise first -- see sanitizePcapFilename.
	filename := sanitizePcapFilename(header.Filename)
	ext := strings.ToLower(filepath.Ext(filename))
	if ext != ".pcap" && ext != ".pcapng" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"error":   "Invalid file format. Only .pcap and .pcapng files are allowed",
			"success": false,
		})
		return
	}

	// Create uploads directory in output dir
	s.mu.RLock()
	outDir := s.baseOutDir
	s.mu.RUnlock()

	if outDir == "" {
		var err error
		outDir, err = os.Getwd()
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"error":   "Failed to determine output directory",
				"success": false,
			})
			return
		}
	}

	uploadsDir := filepath.Join(outDir, "uploads")
	if err := os.MkdirAll(uploadsDir, 0755); err != nil {
		log.Printf("[WebUI] Failed to create uploads directory: %v", err)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"error":   "Failed to create uploads directory",
			"success": false,
		})
		return
	}

	analysisID := generateSessionID()
	savedFilename := analysisID + ext
	inputPath := filepath.Join(uploadsDir, savedFilename)

	outFile, err := os.OpenFile(inputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		log.Printf("[WebUI] Failed to create input file: %v", err)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"error":   "Failed to save uploaded file",
			"success": false,
		})
		return
	}
	defer outFile.Close()

	written, err := copyCaptureUpload(r.Context(), outFile, file)
	if closeErr := outFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(inputPath)
		log.Printf("[WebUI] Failed to write input file: %v", err)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"error":   "Failed to save uploaded file",
			"success": false,
		})
		return
	}

	log.Printf("[WebUI] File uploaded successfully: %s (%d bytes)", inputPath, written)

	// Call the upload callback if provided (for backwards compatibility)
	s.mu.RLock()
	callback := s.uploadCallback
	s.mu.RUnlock()

	if callback != nil {
		go func() {
			if err := callback(inputPath); err != nil {
				log.Printf("[WebUI] Upload callback error: %v", err)
			}
		}()
	}

	// Queue analysis job for local mode
	if !s.isServiceMode && s.jobQueue != nil {
		outputDir := filepath.Join(outDir, analysisID)

		// Create the output directory
		if err := os.Mkdir(outputDir, 0700); err != nil {
			os.Remove(inputPath)
			log.Printf("[WebUI] Failed to create output directory %s: %v", outputDir, err)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"error":   "Failed to create output directory for analysis",
				"success": false,
			})
			return
		}

		log.Printf("[WebUI] Created output directory for uploaded file: %s", outputDir)

		// Get DPI configuration from server
		s.mu.RLock()
		enableDPI := s.dpiConfigured
		s.mu.RUnlock()

		// Load BPF filter from saved configuration
		bpfConfig := s.loadBPFConfig()

		// Create analysis job
		job := &AnalysisJob{
			SessionID:       analysisID,
			InputFile:       inputPath,
			OutputDir:       outputDir,
			EnableDPI:       enableDPI,
			BPFFilter:       bpfConfig.Filter,
			IncludeDecoders: "",
			ExcludeDecoders: "",
		}
		s.mu.Lock()
		if s.localUploads == nil {
			s.localUploads = make(map[string]localUpload)
		}
		rootInfo, _ := os.Stat(outDir)
		inputInfo, _ := os.Stat(inputPath)
		outputInfo, _ := os.Stat(outputDir)
		s.localUploads[inputPath] = localUpload{AnalysisID: analysisID, Filename: filename, RootInfo: rootInfo, InputInfo: inputInfo, OutputInfo: outputInfo}
		s.fileIDToPath[analysisID] = inputPath
		s.fileOutputDirs[inputPath] = outputDir
		s.inputFiles = append(s.inputFiles, inputPath)
		s.mu.Unlock()

		// Queue the job
		log.Printf("[WebUI] Queueing analysis job for uploaded file: %s -> %s", inputPath, outputDir)
		if err := s.enqueueAnalysis(job, false); err == nil {
			log.Printf("[WebUI] Analysis job queued successfully")
		} else {
			s.mu.Lock()
			delete(s.localUploads, inputPath)
			delete(s.fileIDToPath, analysisID)
			delete(s.fileOutputDirs, inputPath)
			s.inputFiles = slices.DeleteFunc(s.inputFiles, func(path string) bool { return path == inputPath })
			s.mu.Unlock()
			os.Remove(inputPath)
			os.Remove(outputDir)
			log.Printf("[WebUI] Job queue is full, cannot queue analysis")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"error":   err.Error(),
				"success": false,
			})
			return
		}
	}

	fileID := analysisID

	// Store the mapping from ID to path
	s.mu.Lock()
	s.fileIDToPath[fileID] = inputPath
	s.mu.Unlock()

	log.Printf("[WebUI] Generated file ID %s for uploaded file %s", fileID, inputPath)

	// Return success response
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"success":     true,
		"message":     "File uploaded successfully and queued for analysis",
		"messageI18n": requestUIMessage(r, "capture.upload_queued", "File uploaded successfully and queued for analysis", nil),
		"filename":    filename,
		"sessionId":   analysisID,
		"path":        inputPath,
		"size":        written,
		"id":          fileID, // Include file ID in response
	})
}

// calculateFileHash calculates the SHA256 hash of a file
func calculateFileHash(filePath string) string {
	file, err := os.Open(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open file for hashing: %v", err)
		return ""
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		log.Printf("[WebUI] Failed to calculate file hash: %v", err)
		return ""
	}

	return hex.EncodeToString(hasher.Sum(nil))
}

// ReportIssueRequest represents the request body for reporting an issue
type ReportIssueRequest struct {
	SessionID   string `json:"sessionId"`
	Description string `json:"description"`
}

// ReportIssueResponse represents the response for reporting an issue
type ReportIssueResponse struct {
	Success     bool      `json:"success"`
	IssueID     string    `json:"issueId"`
	Message     string    `json:"message"`
	MessageI18n UIMessage `json:"messageI18n"`
}

// handleReportIssue handles issue reports for PCAP files
func (s *Server) handleReportIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := s.getUserIP(r)

	// Check rate limit for issue reports (only in service mode)
	if s.isServiceMode && s.sessionManager != nil {
		allowed, remaining := s.sessionManager.CheckIssueReportLimit(clientIP)
		if !allowed {
			RespondJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":       "Issue report rate limit exceeded",
				"message":     "You have reached the maximum number of issue reports per hour (3 per hour)",
				"messageI18n": requestUIMessage(r, "issue.hourly_limit", "You have reached the maximum number of issue reports per hour ({limit} per hour)", map[string]any{"limit": 3}),
				"remaining":   remaining,
				"success":     false,
			})
			return
		}
	}

	// Parse request body
	var req ReportIssueRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("[WebUI] Failed to parse report issue request: %v", err)
		RespondJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "Invalid request body",
			"success": false,
		})
		return
	}

	// Validate input
	if req.SessionID == "" || req.Description == "" {
		RespondJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "SessionID and description are required",
			"success": false,
		})
		return
	}

	// Handle based on mode
	if s.isServiceMode && s.sessionManager != nil {
		s.handleServiceModeIssueReport(w, req, clientIP, r)
	} else {
		s.handleLocalModeIssueReport(w, req, r)
	}
}

// handleServiceModeIssueReport handles issue reports in service mode with full session data
func (s *Server) handleServiceModeIssueReport(w http.ResponseWriter, req ReportIssueRequest, clientIP string, r *http.Request) {
	// Get session info
	session, exists := s.visibleSession(r, req.SessionID)
	if !exists {
		RespondJSON(w, http.StatusNotFound, map[string]any{
			"error":   "Session not found",
			"success": false,
		})
		return
	}

	// Check if issue was already reported for this session
	if session.HasReportedIssue {
		RespondJSON(w, http.StatusConflict, map[string]any{
			"error":   "An issue has already been reported for this session",
			"success": false,
		})
		return
	}

	// Check if analysis is complete
	if session.Status != StatusCompleted {
		RespondJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "Analysis must be completed before reporting issues",
			"status":  string(session.Status),
			"success": false,
		})
		return
	}

	incoming := session.InputFileSize
	if session.IsPreloaded {
		incoming = 0
	}
	if err := s.checkStorage(incoming); err != nil {
		RespondJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "success": false})
		return
	}

	// Generate issue ID
	issueID := generateSessionID()

	// Create issues directory structure
	issuesBaseDir := filepath.Join(s.serviceConfig.DataDir, issuesDir)
	issueDir := filepath.Join(issuesBaseDir, issueID)

	if err := os.MkdirAll(issueDir, 0755); err != nil {
		log.Printf("[Service] Failed to create issue directory: %v", err)
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "Failed to create issue directory",
			"success": false,
		})
		return
	}

	// Save issue description as markdown file
	descriptionPath := filepath.Join(issueDir, "description.md")
	if err := os.WriteFile(descriptionPath, []byte(req.Description), 0644); err != nil {
		log.Printf("[Service] Failed to write issue description: %v", err)
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "Failed to save issue description",
			"success": false,
		})
		return
	}

	// Save metadata about the issue
	metadata := map[string]any{
		"issueId":        issueID,
		"sessionId":      session.SessionID,
		"reportedBy":     clientIP,
		"reportTime":     time.Now().Unix(),
		"inputFilename":  session.InputFilename,
		"inputFileSize":  session.InputFileSize,
		"bpfFilter":      session.BPFFilter,
		"completionTime": session.CompletionTime.Unix(),
	}

	metadataJSON, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		log.Printf("[Service] Failed to marshal issue metadata: %v", err)
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "Failed to create issue metadata",
			"success": false,
		})
		return
	}

	metadataPath := filepath.Join(issueDir, "metadata.json")
	if err := os.WriteFile(metadataPath, metadataJSON, 0644); err != nil {
		log.Printf("[Service] Failed to write issue metadata: %v", err)
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "Failed to save issue metadata",
			"success": false,
		})
		return
	}

	// Demo captures stay on the server and are the same for every visitor.
	if !session.IsPreloaded {
		// Copy PCAP file to issue directory
		pcapDestPath := filepath.Join(issueDir, filepath.Base(session.InputFile))
		if err := copyFile(session.InputFile, pcapDestPath); err != nil {
			log.Printf("[Service] Failed to copy PCAP file: %v", err)
			// Not fatal, continue
		}

		// Copy all netcap audit records from output directory to issue directory
		netcapDataDir := filepath.Join(issueDir, "netcap-data")
		if err := os.MkdirAll(netcapDataDir, 0755); err != nil {
			log.Printf("[Service] Failed to create netcap data directory: %v", err)
			// Not fatal, continue
		} else {
			// Copy all .ncap.gz files from session output directory
			err = filepath.Walk(session.OutputDir, func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}

				if info.IsDir() {
					return nil
				}

				// Only copy .ncap.gz files
				if !strings.HasSuffix(info.Name(), ".ncap.gz") {
					return nil
				}

				destPath := filepath.Join(netcapDataDir, info.Name())
				return copyFile(path, destPath)
			})

			if err != nil {
				log.Printf("[Service] Warning: Failed to copy some netcap data: %v", err)
				// Not fatal, continue
			}
		}
	}

	log.Printf("[Service] Issue report created: issueId=%s, sessionId=%s, reportedBy=%s", issueID, session.SessionID, clientIP)

	if !session.IsPreloaded {
		s.sessionManager.MarkSessionIssueReported(session.SessionID)
	}

	// Record issue report for rate limiting
	s.sessionManager.RecordIssueReport(clientIP)

	// Return success response
	RespondJSON(w, http.StatusOK, ReportIssueResponse{
		Success:     true,
		IssueID:     issueID,
		Message:     "Issue report submitted successfully. Thank you for helping improve netcap!",
		MessageI18n: requestUIMessage(r, "issue.submitted", "Issue report submitted successfully. Thank you for helping improve netcap!", nil),
	})
}

// handleLocalModeIssueReport handles issue reports in local mode (simpler, no session data)
func (s *Server) handleLocalModeIssueReport(w http.ResponseWriter, req ReportIssueRequest, r *http.Request) {
	// Find the file by sessionId (which is file path or basename in local mode)
	s.mu.RLock()
	inputFiles := s.inputFiles
	s.mu.RUnlock()

	var fileHash string
	var fileName string
	var filePath string

	for _, path := range inputFiles {
		// Try to match by basename or full path
		if strings.Contains(path, req.SessionID) || filepath.Base(path) == req.SessionID {
			fileHash = calculateFileHash(path)
			fileName = filepath.Base(path)
			filePath = path
			break
		}
	}

	if fileHash == "" {
		RespondJSON(w, http.StatusNotFound, map[string]any{
			"error":   "File not found for the given session",
			"success": false,
		})
		return
	}

	// Check if issue has already been reported for this file
	s.mu.RLock()
	alreadyReported := s.reportedIssues[fileHash]
	s.mu.RUnlock()

	if alreadyReported {
		RespondJSON(w, http.StatusConflict, map[string]any{
			"error":   "An issue has already been reported for this file",
			"success": false,
		})
		return
	}

	// Mark this file as having an issue reported
	s.mu.Lock()
	s.reportedIssues[fileHash] = true
	s.mu.Unlock()

	// Generate a unique issue ID
	issueID := fmt.Sprintf("issue-%s-%d", fileHash[:8], time.Now().Unix())

	// Try to create issues directory in output dir
	s.mu.RLock()
	outDir := s.outDir
	s.mu.RUnlock()

	issuesDir := filepath.Join(outDir, "issues")
	issueDir := filepath.Join(issuesDir, issueID)

	if err := os.MkdirAll(issueDir, 0755); err != nil {
		log.Printf("[WebUI] Warning: Failed to create issue directory: %v", err)
		// Continue anyway - we'll at least log it
	} else {
		// Save description
		descriptionPath := filepath.Join(issueDir, "description.md")
		if err := os.WriteFile(descriptionPath, []byte(req.Description), 0644); err != nil {
			log.Printf("[WebUI] Warning: Failed to write issue description: %v", err)
		}

		// Save metadata
		metadata := map[string]any{
			"issueId":    issueID,
			"fileName":   fileName,
			"filePath":   filePath,
			"fileHash":   fileHash,
			"reportTime": time.Now().Unix(),
			"sessionId":  req.SessionID,
		}

		metadataJSON, err := json.MarshalIndent(metadata, "", "  ")
		if err == nil {
			metadataPath := filepath.Join(issueDir, "metadata.json")
			if err := os.WriteFile(metadataPath, metadataJSON, 0644); err != nil {
				log.Printf("[WebUI] Warning: Failed to write issue metadata: %v", err)
			}
		}
	}

	log.Printf("[WebUI] Issue report submitted: issueId=%s, file=%s, hash=%s", issueID, fileName, fileHash)

	// Return success response
	RespondJSON(w, http.StatusOK, ReportIssueResponse{
		Success:     true,
		IssueID:     issueID,
		Message:     "Issue report submitted successfully. Thank you for helping improve netcap!",
		MessageI18n: requestUIMessage(r, "issue.submitted", "Issue report submitted successfully. Thank you for helping improve netcap!", nil),
	})
}

const extractedFileMetadataBudget = 32 << 20

var extractedFileInventorySlots = make(chan struct{}, 2)

// handleExtractedFiles returns list of extracted files for the current capture
func (s *Server) handleExtractedFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	filesDir, ok := s.artifactDirectory(w, r)
	if !ok {
		return
	}
	outDir := filepath.Dir(filesDir)
	if r.Context().Err() != nil {
		http.Error(w, "Artifact listing canceled", http.StatusRequestTimeout)
		return
	}
	select {
	case extractedFileInventorySlots <- struct{}{}:
		defer func() { <-extractedFileInventorySlots }()
	default:
		http.Error(w, "Artifact listings are busy", http.StatusTooManyRequests)
		return
	}

	// Check if files directory exists
	if info, err := os.Lstat(filesDir); err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
		artifactAccessError(w, artifactio.ErrPath)
		return
	}
	if _, err := os.Stat(filesDir); os.IsNotExist(err) {
		// Return empty list if directory doesn't exist
		if respondCollectionPage(w, r, []map[string]any{}, "files") {
			return
		}
		RespondJSON(w, http.StatusOK, map[string]any{
			"files":      []map[string]any{},
			"totalCount": 0,
			"filesDir":   filesDir,
		})
		return
	}

	// Read File audit records to get hash and protocol information
	type fileAuditInfo struct {
		Occurrences         []map[string]string
		OccurrencesCapped   bool
		SHA256              string
		IsComplete          bool
		CompletenessReason  string
		Name                string // Original filename from network traffic
		Hash                string
		Protocol            string
		Entropy             float64
		TypeMismatch        bool
		IsPEExecutable      bool
		IsELFExecutable     bool
		IsMachO             bool
		HasEmbeddedScript   bool
		IsPasswordProtected bool
		IsKnownMalware      bool
		ThreatName          string
		TrueFileType        string
		ContentType         string
		YaraMatches         []string
		// AI-based file type classification (Magika)
		MagikaLabel       string
		MagikaMimeType    string
		MagikaGroup       string
		MagikaDescription string
		MagikaIsText      bool
	}
	fileInfoMap := make(map[string]fileAuditInfo) // filename -> {name, hash, protocol}
	partialMetadata := false
	showcase := s.preloadedSelection(r)
	compressed := true
	audit, _, auditErr := artifactio.Open(outDir, "File.ncap.gz")
	if errors.Is(auditErr, os.ErrNotExist) {
		compressed = false
		audit, _, auditErr = artifactio.Open(outDir, "File.ncap")
	}
	if auditErr != nil && !errors.Is(auditErr, os.ErrNotExist) {
		artifactAccessError(w, auditErr)
		return
	}
	if auditErr == nil {
		// File audit exists, read it to get hashes and protocols
		reader, err := auditRecordReaderFromFile(audit, compressed)
		if err == nil {
			defer reader.Close()
			var header types.Header
			headerErr := reader.delimitedReader.NextProtoWithLimit(&header, 64<<10)
			if headerErr != nil || header.Type != types.Type_NC_File {
				RespondJSON(w, 500, map[string]any{"error": "Invalid File audit header"})
				return
			}
			remaining := extractedFileMetadataBudget
			for {
				if r.Context().Err() != nil {
					http.Error(w, "Artifact listing canceled", http.StatusRequestTimeout)
					return
				}
				var file types.File
				err := reader.delimitedReader.NextProtoWithLimit(&file, uint64(max(1, remaining-1024)))
				if errors.Is(err, delimited.ErrRecordLimit) {
					if showcase {
						partialMetadata = true
						break
					}
					http.Error(w, "Artifact metadata budget exceeded", http.StatusRequestEntityTooLarge)
					return
				}
				if err != nil {
					if err != io.EOF {
						log.Printf("[WebUI] Error reading File audit record: %v", err)
						RespondJSON(w, 500, map[string]any{"error": "Cannot read File audit evidence"})
						return
					}
					break
				}
				// Charge the record and a fixed allowance for inventory map entries.
				remaining -= file.Size() + 16*len(file.YaraMatches) + 1024
				if remaining < 0 {
					if showcase {
						partialMetadata = true
						break
					}
					http.Error(w, "Artifact metadata budget exceeded", http.StatusRequestEntityTooLarge)
					return
				}
				// Map by filename (base name of Location) for reliable matching
				// Location paths may differ from current filesystem paths due to directory changes
				if file.Location != "" {
					filename, err := filepath.Rel(filesDir, file.Location)
					if err != nil || !filepath.IsLocal(filename) {
						continue
					}
					prior := fileInfoMap[filename]
					occurrences := prior.Occurrences
					if len(occurrences) < 1024 {
						occurrences = append(occurrences, map[string]string{"name": file.Name, "timestampNs": fmt.Sprint(file.Timestamp), "communityId": file.CommunityID, "connectionUid": file.ConnectionUID, "protocol": file.Protocol, "parentFileId": file.ParentFileID, "flowDirection": file.FlowDirection, "isComplete": fmt.Sprint(file.IsComplete), "completenessReason": file.CompletenessReason})
					}
					fileInfoMap[filename] = fileAuditInfo{
						Occurrences:       occurrences,
						OccurrencesCapped: prior.OccurrencesCapped || len(prior.Occurrences) >= 1024,
						SHA256: func() string {
							if file.Hashes != nil {
								return file.Hashes.SHA256
							}
							return ""
						}(),
						IsComplete:          file.IsComplete,
						CompletenessReason:  file.CompletenessReason,
						Name:                file.Name,
						Hash:                file.Hash,
						Protocol:            file.Protocol,
						Entropy:             file.Entropy,
						TypeMismatch:        file.TypeMismatch,
						IsPEExecutable:      file.IsPEExecutable,
						IsELFExecutable:     file.IsELFExecutable,
						IsMachO:             file.IsMachO,
						HasEmbeddedScript:   file.HasEmbeddedScript,
						IsPasswordProtected: file.IsPasswordProtected,
						IsKnownMalware:      file.IsKnownMalware,
						ThreatName:          file.ThreatName,
						TrueFileType:        file.TrueFileType,
						ContentType:         file.ContentType,
						YaraMatches:         file.YaraMatches,
						MagikaLabel:         file.MagikaLabel,
						MagikaMimeType:      file.MagikaMimeType,
						MagikaGroup:         file.MagikaGroup,
						MagikaDescription:   file.MagikaDescription,
						MagikaIsText:        file.MagikaIsText,
					}
				}
			}
		} else {
			RespondJSON(w, 500, map[string]any{"error": "Cannot open File audit evidence"})
			return
		}
		log.Printf("[WebUI] Loaded %d file records from File audit records", len(fileInfoMap))
	}

	// Walk the files directory and collect file information
	var extractedFiles []map[string]any
	err := walkArtifactListing(r.Context(), filesDir, 16384, func(relPath string, info os.FileInfo) error {
		if len(extractedFiles) >= 4096 {
			return errArtifactListingLimit
		}
		path := filepath.Join(filesDir, relPath)

		// Determine MIME type from directory structure
		mimeType := ""
		pathParts := strings.Split(filepath.ToSlash(relPath), "/")
		if len(pathParts) >= 2 {
			mimeType = pathParts[0] + "/" + pathParts[1]
		}

		fileInfo := map[string]any{
			"name":         info.Name(),
			"path":         relPath, // Relative path from files directory (used for downloads)
			"fullPath":     path,    // Absolute path (not used by frontend)
			"size":         info.Size(),
			"modifiedTime": info.ModTime().Unix(),
			"mimeType":     mimeType,
		}

		//log.Printf("[WebUI] Extracted file: name=%s, relPath=%s, mimeType=%s", info.Name(), relPath, mimeType)

		// Add name, hash, protocol, and security indicators from File audit records
		// Match by filename since full paths may differ
		if auditInfo, ok := fileInfoMap[relPath]; ok {
			fileInfo["occurrences"] = auditInfo.Occurrences
			fileInfo["occurrencesCapped"] = auditInfo.OccurrencesCapped
			fileInfo["sha256"] = auditInfo.SHA256
			fileInfo["isComplete"] = auditInfo.IsComplete
			fileInfo["completenessReason"] = auditInfo.CompletenessReason
			if auditInfo.Name != "" {
				fileInfo["originalName"] = auditInfo.Name
			}
			if auditInfo.Hash != "" {
				fileInfo["hash"] = auditInfo.Hash
			}
			if auditInfo.Protocol != "" {
				fileInfo["protocol"] = auditInfo.Protocol
			}
			// Security indicators
			fileInfo["entropy"] = auditInfo.Entropy
			fileInfo["typeMismatch"] = auditInfo.TypeMismatch
			fileInfo["isPEExecutable"] = auditInfo.IsPEExecutable
			fileInfo["isELFExecutable"] = auditInfo.IsELFExecutable
			fileInfo["isMachO"] = auditInfo.IsMachO
			fileInfo["hasEmbeddedScript"] = auditInfo.HasEmbeddedScript
			fileInfo["isPasswordProtected"] = auditInfo.IsPasswordProtected
			fileInfo["isKnownMalware"] = auditInfo.IsKnownMalware
			if auditInfo.ThreatName != "" {
				fileInfo["threatName"] = auditInfo.ThreatName
			}
			if auditInfo.TrueFileType != "" {
				fileInfo["trueFileType"] = auditInfo.TrueFileType
			}
			if auditInfo.ContentType != "" {
				fileInfo["contentType"] = auditInfo.ContentType
			}
			// YARA matches
			if len(auditInfo.YaraMatches) > 0 {
				fileInfo["yaraMatches"] = auditInfo.YaraMatches
			}
			// AI-based file type classification (Magika)
			if auditInfo.MagikaLabel != "" {
				fileInfo["magikaLabel"] = auditInfo.MagikaLabel
				fileInfo["magikaMimeType"] = auditInfo.MagikaMimeType
				fileInfo["magikaGroup"] = auditInfo.MagikaGroup
				fileInfo["magikaDescription"] = auditInfo.MagikaDescription
				fileInfo["magikaIsText"] = auditInfo.MagikaIsText
			}
		}

		extractedFiles = append(extractedFiles, fileInfo)
		return nil
	})

	if r.Context().Err() != nil {
		http.Error(w, "Artifact listing canceled", http.StatusRequestTimeout)
		return
	}
	if errors.Is(err, errArtifactListingLimit) {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		log.Printf("[WebUI] Failed to read extracted files: %v", err)
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("Failed to read extracted files: %v", err),
		})
		return
	}

	// Sort by modified time (newest first)
	// Note: This is a simple sort, could be optimized if needed

	if respondCollectionPage(w, r, extractedFiles, "files") {
		return
	}
	RespondJSON(w, http.StatusOK, map[string]any{
		"files":           extractedFiles,
		"partialMetadata": partialMetadata,
		"totalCount":      len(extractedFiles),
		"filesDir":        filesDir,
	})
}

// handleDownloadExtractedFile serves individual extracted files for download
func (s *Server) handleDownloadExtractedFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract file path from URL: /api/extracted-files/download/{relativePath}
	encodedPath := strings.TrimPrefix(r.URL.Path, "/api/extracted-files/download/")
	if encodedPath == "" {
		http.Error(w, "File path required", http.StatusBadRequest)
		return
	}

	// URL-decode the path (frontend encodes it with encodeURIComponent)
	relativePath, err := url.PathUnescape(encodedPath)
	if err != nil {
		log.Printf("[WebUI] Failed to decode file path: %v", err)
		http.Error(w, "Invalid path encoding", http.StatusBadRequest)
		return
	}

	log.Printf("[WebUI] Download extracted file request: encodedPath=%s, decodedPath=%s", encodedPath, relativePath)

	filesDir, ok := s.artifactDirectory(w, r)
	if !ok {
		return
	}
	file, fileInfo, err := artifactio.Open(filesDir, relativePath)
	if err != nil {
		artifactAccessError(w, err)
		return
	}
	defer file.Close()

	// Set headers for download
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileInfo.Name()))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", fileInfo.Size()))

	// Security headers to prevent XSS and other attacks when files are previewed
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data: *;")

	// Stream the file to the response
	if _, err := io.Copy(w, file); err != nil {
		log.Printf("[WebUI] Error streaming file %s: %v", relativePath, err)
	}
}

// handleExtractedFileContent returns paginated binary content of an extracted file for hex dump preview
func (s *Server) handleExtractedFileContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract file path from URL: /api/extracted-files/content/{relativePath}
	encodedPath := strings.TrimPrefix(r.URL.Path, "/api/extracted-files/content/")
	if encodedPath == "" {
		http.Error(w, "File path required", http.StatusBadRequest)
		return
	}

	// URL-decode the path (frontend encodes it with encodeURIComponent)
	relativePath, err := url.PathUnescape(encodedPath)
	if err != nil {
		log.Printf("[WebUI] Failed to decode file path: %v", err)
		http.Error(w, "Invalid path encoding", http.StatusBadRequest)
		return
	}

	// Parse offset and limit from query parameters
	query := r.URL.Query()
	offset := int64(0)
	limit := int64(16 * 1024) // Default 16KB chunk

	if offsetStr := query.Get("offset"); offsetStr != "" {
		if parsedOffset, err := parseInt64(offsetStr); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}

	if limitStr := query.Get("limit"); limitStr != "" {
		if parsedLimit, err := parseInt64(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	// Cap limit to reasonable size (64KB max per chunk)
	if limit > 64*1024 {
		limit = 64 * 1024
	}

	filesDir, ok := s.artifactDirectory(w, r)
	if !ok {
		return
	}
	file, fileInfo, err := artifactio.Open(filesDir, relativePath)
	if err != nil {
		artifactAccessError(w, err)
		return
	}
	defer file.Close()

	totalSize := fileInfo.Size()

	// Seek to offset
	if offset > 0 {
		if offset >= totalSize {
			// Offset is beyond file size, return empty data
			RespondJSON(w, http.StatusOK, map[string]any{
				"data":      "",
				"offset":    offset,
				"size":      0,
				"totalSize": totalSize,
				"hasMore":   false,
			})
			return
		}
		if _, err := file.Seek(offset, 0); err != nil {
			http.Error(w, "Failed to seek in file", http.StatusInternalServerError)
			return
		}
	}

	// Calculate how much data we can read
	remaining := totalSize - offset
	if limit > remaining {
		limit = remaining
	}

	// Read the chunk
	buffer := make([]byte, limit)
	n, err := file.Read(buffer)
	if err != nil && err != io.EOF {
		log.Printf("[WebUI] Failed to read file %s: %v", relativePath, err)
		http.Error(w, "Failed to read file", http.StatusInternalServerError)
		return
	}

	// Encode to base64 for JSON transport
	data := buffer[:n]
	encodedData := hex.EncodeToString(data)

	RespondJSON(w, http.StatusOK, map[string]any{
		"data":      encodedData,
		"offset":    offset,
		"size":      n,
		"totalSize": totalSize,
		"hasMore":   offset+int64(n) < totalSize,
	})
}

// parseInt64 is a helper function to parse int64 from string
func parseInt64(s string) (int64, error) {
	var result int64
	_, err := fmt.Sscanf(s, "%d", &result)
	return result, err
}

// handleDownloadAllExtractedFiles creates a zip archive of all extracted files and streams it to the client
func (s *Server) handleDownloadAllExtractedFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Determine the output directory
	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory selected", http.StatusServiceUnavailable)
		return
	}

	// Get the files directory within the output directory
	filesDir := filepath.Join(outDir, "files")

	// Check if files directory exists
	if _, err := os.Stat(filesDir); os.IsNotExist(err) {
		http.Error(w, "No extracted files found", http.StatusNotFound)
		return
	}

	// Collect all files to zip
	var filesToZip []string
	err := filepath.Walk(filesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Printf("[WebUI] Error walking files directory: %v", err)
			return nil // Continue walking
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		filesToZip = append(filesToZip, path)
		return nil
	})

	if err != nil {
		log.Printf("[WebUI] Failed to collect files for zip: %v", err)
		http.Error(w, "Failed to collect files", http.StatusInternalServerError)
		return
	}

	if len(filesToZip) == 0 {
		http.Error(w, "No files to download", http.StatusNotFound)
		return
	}

	// Generate filename based on current time and output directory name
	timestamp := time.Now().Format("20060102-150405")
	outputDirName := filepath.Base(outDir)
	zipFilename := fmt.Sprintf("extracted-files-%s-%s.zip", outputDirName, timestamp)

	// Set headers for download
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", zipFilename))
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Create zip writer that streams to response
	zipWriter := zip.NewWriter(w)
	defer zipWriter.Close()

	// Add each file to the zip
	for _, filePath := range filesToZip {
		// Get relative path from files directory for zip entry
		relPath, err := filepath.Rel(filesDir, filePath)
		if err != nil {
			log.Printf("[WebUI] Failed to get relative path for %s: %v", filePath, err)
			continue
		}

		// Open source file
		file, err := os.Open(filePath)
		if err != nil {
			log.Printf("[WebUI] Failed to open file %s for zipping: %v", filePath, err)
			continue
		}

		// Get file info
		fileInfo, err := file.Stat()
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to stat file %s: %v", filePath, err)
			continue
		}

		// Create zip entry header
		header, err := zip.FileInfoHeader(fileInfo)
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to create zip header for %s: %v", filePath, err)
			continue
		}

		// Set the name to the relative path to preserve directory structure
		header.Name = relPath
		header.Method = zip.Deflate

		// Create zip entry
		writer, err := zipWriter.CreateHeader(header)
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to create zip entry for %s: %v", relPath, err)
			continue
		}

		// Copy file content to zip entry
		_, err = io.Copy(writer, file)
		file.Close()
		if err != nil {
			log.Printf("[WebUI] Error copying file %s to zip: %v", relPath, err)
			// Continue with other files
		}
	}

	log.Printf("[WebUI] Created zip archive with %d files: %s", len(filesToZip), zipFilename)
}

// handleDownloadInputFile serves PCAP input files for download
func (s *Server) handleDownloadInputFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract identifier from URL: /api/files/input/download/{identifier}
	// The identifier can be a sessionId (service mode) or file path (local mode)
	encodedIdentifier := strings.TrimPrefix(r.URL.Path, "/api/files/input/download/")
	if encodedIdentifier == "" {
		http.Error(w, "File identifier required", http.StatusBadRequest)
		return
	}

	// URL-decode the identifier (frontend encodes it with encodeURIComponent)
	identifier, err := url.PathUnescape(encodedIdentifier)
	if err != nil {
		log.Printf("[WebUI] Failed to decode identifier: %v", err)
		http.Error(w, "Invalid identifier encoding", http.StatusBadRequest)
		return
	}

	var filePath string
	var fileName string

	// In service mode, identifier is sessionId
	if s.isServiceMode && s.sessionManager != nil {
		session, ok := s.sessionManager.GetSession(identifier)
		if !ok {
			http.Error(w, "Session not found", http.StatusNotFound)
			return
		}

		// Check if user has access to this session
		if !sessionVisible(r, session) {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		filePath = session.InputFile
		fileName = session.InputFilename
	} else {
		// In local mode, identifier is the file path
		// Security: ensure the file is one of the registered input files
		s.mu.RLock()
		found := false
		if slices.Contains(s.inputFiles, identifier) {
			found = true
			filePath = identifier
			fileName = filepath.Base(identifier)
		}
		s.mu.RUnlock()

		if !found {
			http.Error(w, "File not found or access denied", http.StatusForbidden)
			return
		}
	}

	// Check if file exists
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(w, "File not found", http.StatusNotFound)
		} else {
			log.Printf("[WebUI] Error accessing file %s: %v", filePath, err)
			http.Error(w, "Error accessing file", http.StatusInternalServerError)
		}
		return
	}

	// Ensure it's not a directory
	if fileInfo.IsDir() {
		http.Error(w, "Cannot download directory", http.StatusBadRequest)
		return
	}

	// Open the file
	file, err := os.Open(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open file %s: %v", filePath, err)
		http.Error(w, "Failed to open file", http.StatusInternalServerError)
		return
	}
	defer file.Close()

	// Set headers for download
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fileName))
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", fileInfo.Size()))

	// Security headers
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")

	// Stream the file to the response
	if _, err := io.Copy(w, file); err != nil {
		log.Printf("[WebUI] Error streaming file %s: %v", filePath, err)
	}
}

// handleDownloadAllAuditRecords creates a zip archive of all audit record files and streams it to the client
func (s *Server) handleDownloadAllAuditRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	log.Printf("[WebUI] Download all audit records request received")

	// Extract identifier from URL: /api/download/{identifier}
	// The identifier can be a sessionId (service mode) or file path (local mode)
	encodedIdentifier := strings.TrimPrefix(r.URL.Path, "/api/download/")
	if encodedIdentifier == "" {
		log.Printf("[WebUI] No identifier provided for download")
		http.Error(w, "Identifier required", http.StatusBadRequest)
		return
	}

	// URL-decode the identifier (frontend encodes it with encodeURIComponent)
	identifier, err := url.PathUnescape(encodedIdentifier)
	if err != nil {
		log.Printf("[WebUI] Failed to decode identifier: %v", err)
		http.Error(w, "Invalid identifier encoding", http.StatusBadRequest)
		return
	}

	log.Printf("[WebUI] Download all audit records: identifier=%s", identifier)

	var outDir string
	var sessionId string

	// Determine output directory based on mode
	if s.isServiceMode && s.sessionManager != nil {
		// Try to use identifier as sessionId
		// This works for both preloaded pcaps and user-uploaded captures
		session, ok := s.sessionManager.GetSession(identifier)
		if !ok {
			log.Printf("[WebUI] Session not found: %s", identifier)
			http.Error(w, "Session not found", http.StatusNotFound)
			return
		}

		// Check if user has access to this session
		// Preloaded sessions (IsPreloaded=true) are accessible to all users
		// User sessions require IP match
		if !sessionVisible(r, session) {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		outDir = session.OutputDir
		sessionId = session.SessionID
		log.Printf("[WebUI] Service mode: using session %s, outDir=%s", sessionId, outDir)
	} else {
		// Local mode: determine output directory from input file
		s.mu.RLock()

		// Check if identifier matches activeInputFile or any registered input file
		var matchedInputFile string
		if s.activeInputFile == identifier {
			matchedInputFile = s.activeInputFile
		} else {
			// Search through input files
			for _, inputFile := range s.inputFiles {
				if inputFile == identifier || filepath.Base(inputFile) == identifier {
					matchedInputFile = inputFile
					break
				}
			}
		}

		if matchedInputFile == "" {
			s.mu.RUnlock()
			log.Printf("[WebUI] Input file not found or not authorized: %s", identifier)
			http.Error(w, "File not found or access denied", http.StatusForbidden)
			return
		}

		// Get the output directory for this input file
		outDir = s.outDir
		s.mu.RUnlock()

		log.Printf("[WebUI] Local mode: using input file %s, outDir=%s", matchedInputFile, outDir)
	}

	if outDir == "" {
		log.Printf("[WebUI] No output directory available")
		http.Error(w, "No output directory selected", http.StatusServiceUnavailable)
		return
	}

	// Check if output directory exists
	if _, err := os.Stat(outDir); os.IsNotExist(err) {
		log.Printf("[WebUI] Output directory does not exist: %s", outDir)
		http.Error(w, "Output directory not found", http.StatusNotFound)
		return
	}

	// Collect all audit record files (*.ncap.gz)
	var auditFiles []string
	err = filepath.Walk(outDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Printf("[WebUI] Error walking output directory: %v", err)
			return nil // Continue walking
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		// Only include .ncap.gz files (audit record files)
		if strings.HasSuffix(info.Name(), ".ncap.gz") {
			auditFiles = append(auditFiles, path)
		}

		return nil
	})

	if err != nil {
		log.Printf("[WebUI] Failed to collect audit files: %v", err)
		http.Error(w, "Failed to collect audit files", http.StatusInternalServerError)
		return
	}

	if len(auditFiles) == 0 {
		log.Printf("[WebUI] No audit record files found in %s", outDir)
		http.Error(w, "No audit record files available", http.StatusNotFound)
		return
	}

	log.Printf("[WebUI] Found %d audit record files to download", len(auditFiles))

	// Generate filename based on current time and identifier
	timestamp := time.Now().Format("20060102-150405")
	var baseIdentifier string
	if sessionId != "" {
		baseIdentifier = sessionId
	} else {
		baseIdentifier = filepath.Base(identifier)
		// Remove file extension for cleaner name
		baseIdentifier = strings.TrimSuffix(baseIdentifier, filepath.Ext(baseIdentifier))
	}
	zipFilename := fmt.Sprintf("audit-records-%s-%s.zip", baseIdentifier, timestamp)

	log.Printf("[WebUI] Creating zip archive: %s", zipFilename)

	// Set headers for download
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", zipFilename))
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Create zip writer that streams to response
	zipWriter := zip.NewWriter(w)
	defer zipWriter.Close()

	// Add each audit file to the zip
	for _, filePath := range auditFiles {
		// Get relative path from output directory for zip entry
		relPath, err := filepath.Rel(outDir, filePath)
		if err != nil {
			log.Printf("[WebUI] Failed to get relative path for %s: %v", filePath, err)
			continue
		}

		// Open source file
		file, err := os.Open(filePath)
		if err != nil {
			log.Printf("[WebUI] Failed to open file %s for zipping: %v", filePath, err)
			continue
		}

		// Get file info
		fileInfo, err := file.Stat()
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to stat file %s: %v", filePath, err)
			continue
		}

		// Create zip entry header
		header, err := zip.FileInfoHeader(fileInfo)
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to create zip header for %s: %v", filePath, err)
			continue
		}

		// Set the name to the relative path to preserve directory structure
		header.Name = relPath
		header.Method = zip.Deflate

		// Create zip entry
		writer, err := zipWriter.CreateHeader(header)
		if err != nil {
			file.Close()
			log.Printf("[WebUI] Failed to create zip entry for %s: %v", relPath, err)
			continue
		}

		// Copy file content to zip entry
		_, err = io.Copy(writer, file)
		file.Close()
		if err != nil {
			log.Printf("[WebUI] Error copying file %s to zip: %v", relPath, err)
			// Continue with other files
		}
	}

	log.Printf("[WebUI] Successfully created zip archive with %d audit record files: %s", len(auditFiles), zipFilename)
}

// handleErrorLogContent serves error log content for failed analyses
func (s *Server) handleErrorLogContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract session ID from URL path: /api/error-log/{sessionId}
	encodedSessionID := strings.TrimPrefix(r.URL.Path, "/api/error-log/")
	if encodedSessionID == "" {
		http.Error(w, "Session ID required", http.StatusBadRequest)
		return
	}

	// URL-decode the session ID
	sessionID, err := url.PathUnescape(encodedSessionID)
	if err != nil {
		log.Printf("[WebUI] Failed to decode session ID: %v", err)
		http.Error(w, "Invalid session ID encoding", http.StatusBadRequest)
		return
	}

	log.Printf("[WebUI] GET /api/error-log/%s", sessionID)

	// Service mode: Look up the session
	if s.isServiceMode && s.sessionManager != nil {
		session, exists := s.visibleSession(r, sessionID)
		if !exists || session == nil {
			log.Printf("[WebUI] Session not found: %s", sessionID)
			http.Error(w, "Session not found", http.StatusNotFound)
			return
		}

		// Determine error log path
		// Priority 1: Use session.ErrorLogPath if set (for failed analyses)
		// Priority 2: Check for errors.log in output directory (for successful analyses with packet errors)
		errorLogPath := session.ErrorLogPath
		if errorLogPath == "" {
			// Try standard errors.log in output directory
			errorLogPath = filepath.Join(session.OutputDir, "errors.log")

			// Check if the file exists
			if _, err := os.Stat(errorLogPath); os.IsNotExist(err) {
				log.Printf("[WebUI] No error log found for session: %s (checked %s)", sessionID, errorLogPath)
				http.Error(w, "No error log available for this session", http.StatusNotFound)
				return
			}
		}

		log.Printf("[WebUI] Reading error log from: %s", errorLogPath)

		// Read the error log file
		content, err := os.ReadFile(errorLogPath)
		if err != nil {
			log.Printf("[WebUI] Failed to read error log for session %s: %v", sessionID, err)
			http.Error(w, fmt.Sprintf("Failed to read error log: %v", err), http.StatusInternalServerError)
			return
		}

		log.Printf("[WebUI] Successfully read error log for session %s (size: %d bytes)", sessionID, len(content))

		// Return raw log content as plain text
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write(content)
		return
	}

	// Local mode: sessionID is a file ID, a file path, or a base name.
	s.mu.RLock()
	fileErrors := s.fileErrors
	inputFiles := s.inputFiles
	fileOutputDirs := make(map[string]string)
	maps.Copy(fileOutputDirs, s.fileOutputDirs)
	baseOutDir := s.baseOutDir

	// FileInfo.ErrorLogID carries the hashed file ID, so resolve that to a
	// path before the path and base-name matching below.
	if path, ok := s.fileIDToPath[sessionID]; ok {
		sessionID = path
	}
	s.mu.RUnlock()

	// Try to find the error log for this file
	var errorLogPath string

	// Priority 1: Check fileErrors map (for files that failed during processing)
	for filePath, ferr := range fileErrors {
		// Match by file path or base name
		if filePath == sessionID || filepath.Base(filePath) == sessionID {
			if ferr.ErrorLogPath != "" {
				errorLogPath = ferr.ErrorLogPath
				break
			}
		}
	}

	// Priority 2: Check output directory for errors.log (for successful processing with packet errors)
	if errorLogPath == "" {
		for _, inputFile := range inputFiles {
			if inputFile == sessionID || filepath.Base(inputFile) == sessionID {
				var outputDir string
				if dir, exists := fileOutputDirs[inputFile]; exists {
					outputDir = dir
				} else if len(inputFiles) == 1 {
					outputDir = baseOutDir
				} else {
					baseName := filepath.Base(inputFile)
					dirName := baseName
					for _, ext := range []string{".pcap", ".pcapng", ".cap", ".dmp"} {
						if before, ok := strings.CutSuffix(dirName, ext); ok {
							dirName = before
							break
						}
					}
					outputDir = filepath.Join(baseOutDir, dirName)
				}
				candidate := filepath.Join(outputDir, "errors.log")
				if _, err := os.Stat(candidate); err == nil {
					errorLogPath = candidate
				}
				break
			}
		}
	}

	if errorLogPath == "" {
		log.Printf("[WebUI] No error log found for: %s", sessionID)
		http.Error(w, "No error log available for this file", http.StatusNotFound)
		return
	}

	log.Printf("[WebUI] Reading error log from: %s", errorLogPath)

	// Read the error log file
	content, err := os.ReadFile(errorLogPath)
	if err != nil {
		log.Printf("[WebUI] Failed to read error log: %v", err)
		http.Error(w, fmt.Sprintf("Failed to read error log: %v", err), http.StatusInternalServerError)
		return
	}

	log.Printf("[WebUI] Successfully read error log (size: %d bytes)", len(content))

	// Return raw log content as plain text
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write(content)
}

// handleErrorLogFiles returns list of capture files with errors.log files
func (s *Server) handleErrorLogFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Service mode
	if s.isServiceMode && s.sessionManager != nil {
		sessions := s.visibleSessions(r)

		// Add preloaded sessions
		allSessions := s.sessionManager.GetAllSessions()
		for _, session := range allSessions {
			if session.IsPreloaded {
				sessions = append(sessions, session)
			}
		}

		type ErrorLogInfo struct {
			SessionID     string `json:"sessionId"`
			InputFilename string `json:"inputFilename"`
			InputFileSize int64  `json:"inputFileSize"`
			ErrorCount    int    `json:"errorCount"`
			ErrorLogPath  string `json:"errorLogPath"`
			OutputDir     string `json:"outputDir"`
		}

		var errorLogs []ErrorLogInfo

		for _, session := range sessions {
			// Check if session has errors.log
			errorLogPath := filepath.Join(session.OutputDir, "errors.log")
			if _, err := os.Stat(errorLogPath); os.IsNotExist(err) {
				continue
			}

			// Count errors in the log
			errorCount, err := countErrorsInLog(errorLogPath)
			if err != nil {
				log.Printf("[WebUI] Error counting errors in %s: %v", errorLogPath, err)
				continue
			}

			if errorCount > 0 {
				errorLogs = append(errorLogs, ErrorLogInfo{
					SessionID:     session.SessionID,
					InputFilename: session.InputFilename,
					InputFileSize: session.InputFileSize,
					ErrorCount:    errorCount,
					ErrorLogPath:  errorLogPath,
					OutputDir:     session.OutputDir,
				})
			}
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(errorLogs); err != nil {
			http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		}
		return
	}

	// Local mode
	s.mu.RLock()
	inputFiles := s.inputFiles
	fileOutputDirs := make(map[string]string)
	maps.Copy(fileOutputDirs, s.fileOutputDirs)
	baseOutDir := s.baseOutDir
	s.mu.RUnlock()

	type ErrorLogInfo struct {
		InputFile     string `json:"inputFile"`
		InputFilename string `json:"inputFilename"`
		InputFileSize int64  `json:"inputFileSize"`
		ErrorCount    int    `json:"errorCount"`
		ErrorLogPath  string `json:"errorLogPath"`
		OutputDir     string `json:"outputDir"`
	}

	var errorLogs []ErrorLogInfo

	for _, inputFile := range inputFiles {
		// Get output directory for this file
		var outputDir string
		if dir, exists := fileOutputDirs[inputFile]; exists {
			outputDir = dir
		} else {
			// Calculate the subdirectory
			if len(inputFiles) == 1 {
				outputDir = baseOutDir
			} else {
				baseName := filepath.Base(inputFile)
				dirName := baseName
				for _, ext := range []string{".pcap", ".pcapng", ".cap", ".dmp"} {
					if before, ok := strings.CutSuffix(dirName, ext); ok {
						dirName = before
						break
					}
				}
				outputDir = filepath.Join(baseOutDir, dirName)
			}
		}

		// Check if errors.log exists
		errorLogPath := filepath.Join(outputDir, "errors.log")
		if _, err := os.Stat(errorLogPath); os.IsNotExist(err) {
			continue
		}

		// Count errors in the log
		errorCount, err := countErrorsInLog(errorLogPath)
		if err != nil {
			log.Printf("[WebUI] Error counting errors in %s: %v", errorLogPath, err)
			continue
		}

		if errorCount > 0 {
			// Get file info
			fileInfo, err := os.Stat(inputFile)
			if err != nil {
				continue
			}

			errorLogs = append(errorLogs, ErrorLogInfo{
				InputFile:     inputFile,
				InputFilename: filepath.Base(inputFile),
				InputFileSize: fileInfo.Size(),
				ErrorCount:    errorCount,
				ErrorLogPath:  errorLogPath,
				OutputDir:     outputDir,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(errorLogs); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// countErrorsInLog counts the number of lines in an errors.log file
// Any line in the errors.log represents error information (timestamps, error messages, packet dumps, stack traces, etc.)
func countErrorsInLog(logPath string) (int, error) {
	file, err := os.Open(logPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	count := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// Count all lines - every line in errors.log is part of error information
		count++
	}

	if err := scanner.Err(); err != nil {
		return 0, err
	}

	return count, nil
}

// AggregatedError represents an error message with its occurrence count
type AggregatedError struct {
	ErrorMessage string `json:"errorMessage"`
	Count        int    `json:"count"`
	FirstSeen    string `json:"firstSeen"`
}

// handleAggregatedErrors aggregates and deduplicates errors across all error logs
func (s *Server) handleAggregatedErrors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	log.Printf("[WebUI] Aggregating errors across all captures")

	// Map to store aggregated errors: error message -> count
	errorCounts := make(map[string]int)
	errorFirstSeen := make(map[string]string)
	filesProcessed := 0
	filesWithErrors := 0

	// Service mode
	if s.isServiceMode && s.sessionManager != nil {
		sessions := s.visibleSessions(r)

		// Add preloaded sessions
		allSessions := s.sessionManager.GetAllSessions()
		for _, session := range allSessions {
			if session.IsPreloaded {
				sessions = append(sessions, session)
			}
		}

		log.Printf("[WebUI] Checking %d sessions for error logs", len(sessions))

		for _, session := range sessions {
			errorLogPath := filepath.Join(session.OutputDir, "errors.log")

			// Check if file exists
			fileInfo, err := os.Stat(errorLogPath)
			if os.IsNotExist(err) {
				continue
			} else if err != nil {
				log.Printf("[WebUI] Error checking error log %s: %v", errorLogPath, err)
				continue
			}

			log.Printf("[WebUI] Processing error log: %s (size: %d bytes)", errorLogPath, fileInfo.Size())
			filesProcessed++

			// Parse errors from this file
			beforeCount := len(errorCounts)
			if err := aggregateErrorsFromFile(errorLogPath, errorCounts, errorFirstSeen); err != nil {
				log.Printf("[WebUI] Error parsing errors from %s: %v", errorLogPath, err)
			} else {
				afterCount := len(errorCounts)
				if afterCount > beforeCount {
					filesWithErrors++
					log.Printf("[WebUI] Found %d new unique error types in %s", afterCount-beforeCount, errorLogPath)
				}
			}
		}
	} else {
		// Local mode
		s.mu.RLock()
		inputFiles := s.inputFiles
		fileOutputDirs := make(map[string]string)
		maps.Copy(fileOutputDirs, s.fileOutputDirs)
		baseOutDir := s.baseOutDir
		s.mu.RUnlock()

		log.Printf("[WebUI] Checking %d input files for error logs", len(inputFiles))

		for _, inputFile := range inputFiles {
			// Get output directory for this file
			var outputDir string
			if dir, exists := fileOutputDirs[inputFile]; exists {
				outputDir = dir
			} else {
				if len(inputFiles) == 1 {
					outputDir = baseOutDir
				} else {
					baseName := filepath.Base(inputFile)
					dirName := baseName
					for _, ext := range []string{".pcap", ".pcapng", ".cap", ".dmp"} {
						if before, ok := strings.CutSuffix(dirName, ext); ok {
							dirName = before
							break
						}
					}
					outputDir = filepath.Join(baseOutDir, dirName)
				}
			}

			errorLogPath := filepath.Join(outputDir, "errors.log")

			// Check if file exists
			fileInfo, err := os.Stat(errorLogPath)
			if os.IsNotExist(err) {
				continue
			} else if err != nil {
				log.Printf("[WebUI] Error checking error log %s: %v", errorLogPath, err)
				continue
			}

			log.Printf("[WebUI] Processing error log: %s (size: %d bytes)", errorLogPath, fileInfo.Size())
			filesProcessed++

			// Parse errors from this file
			beforeCount := len(errorCounts)
			if err := aggregateErrorsFromFile(errorLogPath, errorCounts, errorFirstSeen); err != nil {
				log.Printf("[WebUI] Error parsing errors from %s: %v", errorLogPath, err)
			} else {
				afterCount := len(errorCounts)
				if afterCount > beforeCount {
					filesWithErrors++
					log.Printf("[WebUI] Found %d new unique error types in %s", afterCount-beforeCount, errorLogPath)
				}
			}
		}
	}

	// Convert map to sorted slice
	aggregated := make([]AggregatedError, 0, len(errorCounts))
	for errMsg, count := range errorCounts {
		aggregated = append(aggregated, AggregatedError{
			ErrorMessage: errMsg,
			Count:        count,
			FirstSeen:    errorFirstSeen[errMsg],
		})
	}

	// Sort by count (descending)
	sort.Slice(aggregated, func(i, j int) bool {
		return aggregated[i].Count > aggregated[j].Count
	})

	log.Printf("[WebUI] Aggregated %d unique error types from %d error log files (%d files processed)", len(aggregated), filesWithErrors, filesProcessed)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(aggregated); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
	}
}

// aggregateErrorsFromFile parses an errors.log file and aggregates error messages
// Expected format: [count] error message
func aggregateErrorsFromFile(logPath string, errorCounts map[string]int, errorFirstSeen map[string]string) error {
	file, err := os.Open(logPath)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var currentTimestamp string
	errorsFound := 0
	linesProcessed := 0

	for scanner.Scan() {
		linesProcessed++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines
		if line == "" {
			continue
		}

		// Check if this is a timestamp line
		if strings.Contains(line, "UTC") {
			currentTimestamp = line
			continue
		}

		// Parse error lines in format: [count] error message
		// Example: [12] Unknown TLS handshake type
		if strings.HasPrefix(line, "[") {
			// Find the closing bracket
			closeBracketIdx := strings.Index(line, "]")
			if closeBracketIdx > 1 {
				// Extract count and error message
				countStr := line[1:closeBracketIdx]
				count := 0
				if _, err := fmt.Sscanf(countStr, "%d", &count); err == nil && count > 0 {
					// Extract error message after the bracket
					errorMsg := strings.TrimSpace(line[closeBracketIdx+1:])
					if errorMsg != "" {
						// Add the count to the total for this error message
						errorCounts[errorMsg] += count
						errorsFound++

						// Store first seen timestamp for this error
						if _, exists := errorFirstSeen[errorMsg]; !exists && currentTimestamp != "" {
							errorFirstSeen[errorMsg] = currentTimestamp
						}
					}
				}
			}
		}

		// Also support old format: Error: message
		if after, ok := strings.CutPrefix(line, "Error:"); ok {
			errorMsg := strings.TrimSpace(after)
			if errorMsg != "" {
				errorCounts[errorMsg]++
				errorsFound++
				// Store first seen timestamp for this error
				if _, exists := errorFirstSeen[errorMsg]; !exists && currentTimestamp != "" {
					errorFirstSeen[errorMsg] = currentTimestamp
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		log.Printf("[WebUI] Scanner error for %s: %v (processed %d lines, found %d errors)", logPath, err, linesProcessed, errorsFound)
		return err
	}

	log.Printf("[WebUI] Parsed %s: %d lines processed, %d error entries found", logPath, linesProcessed, errorsFound)
	return nil
}

// copyFile copies a file from src to dst
func copyFile(src, dst string) error {
	sourceFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	destFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, sourceFile)
	return err
}

// MenuCountsResponse contains all menu badge counts for efficient loading
type MenuCountsResponse struct {
	HostsCount           int64 `json:"hostsCount"`
	DevicesCount         int64 `json:"devicesCount"`
	ConnectionsCount     int64 `json:"connectionsCount"`
	HTTPCount            int64 `json:"httpCount"`
	CertificatesCount    int64 `json:"certificatesCount"`
	SecretCount          int64 `json:"secretCount"`
	DomainsCount         int64 `json:"domainsCount"`
	FingerprintsCount    int64 `json:"fingerprintsCount"`
	SoftwareCount        int64 `json:"softwareCount"`
	VulnerabilitiesCount int64 `json:"vulnerabilitiesCount"`
	AuditRecordsCount    int64 `json:"auditRecordsCount"`
	ServicesCount        int64 `json:"servicesCount"`
	LogsCount            int64 `json:"logsCount"`
	AlertsGroupCount     int64 `json:"alertsGroupCount"`
	ExtractedFilesCount  int64 `json:"extractedFilesCount"`
}

// handleMenuCounts returns all menu badge counts efficiently in a single request
// Supports community ID filtering via query parameter: ?communityIds=id1,id2,id3
func (s *Server) handleMenuCounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	response := MenuCountsResponse{}

	if outDir == "" {
		RespondJSON(w, http.StatusOK, response)
		return
	}

	// Parse community IDs from query parameter
	communityIDsParam := r.URL.Query().Get("communityIds")
	var communityIDs map[string]bool
	if communityIDsParam != "" {
		communityIDs = make(map[string]bool)
		for id := range strings.SplitSeq(communityIDsParam, ",") {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				communityIDs[trimmed] = true
			}
		}
	}

	// If community IDs filter is active, use filtered counts
	if len(communityIDs) > 0 {
		response = s.getFilteredMenuCounts(outDir, communityIDs)
	} else {
		response = s.getUnfilteredMenuCounts(outDir)
	}

	RespondJSON(w, http.StatusOK, response)
}

// getUnfilteredMenuCounts returns counts without any filtering (fast path)
func (s *Server) getUnfilteredMenuCounts(outDir string) MenuCountsResponse {
	response := MenuCountsResponse{}

	// Count audit files (audit records types)
	if files, err := ListAuditFiles(outDir); err == nil {
		response.AuditRecordsCount = int64(len(files))
	}

	// Count log files
	if entries, err := os.ReadDir(outDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".log") {
				if info, err := entry.Info(); err == nil && info.Size() > 0 {
					response.LogsCount++
				}
			}
		}
	}

	// Count from specific audit record files
	response.HostsCount = CountRecords(filepath.Join(outDir, "Host.ncap.gz"))
	response.DevicesCount = CountRecords(filepath.Join(outDir, "DeviceProfile.ncap.gz"))
	response.ConnectionsCount = CountRecords(filepath.Join(outDir, "Connection.ncap.gz"))
	response.HTTPCount = CountRecords(filepath.Join(outDir, "HTTP.ncap.gz"))
	response.CertificatesCount = CountUniqueCertificates(outDir)
	response.SecretCount = CountRecords(filepath.Join(outDir, "Secret.ncap.gz"))
	response.SoftwareCount = CountRecords(filepath.Join(outDir, "Software.ncap.gz"))
	response.VulnerabilitiesCount = CountRecords(filepath.Join(outDir, "Vulnerability.ncap.gz"))
	response.ServicesCount = CountRecords(filepath.Join(outDir, "Service.ncap.gz"))

	// Count unique fingerprints from the same snapshot as the fingerprints page.
	if fingerprints, err := fingerprintSnapshotFor(outDir); err == nil {
		response.FingerprintsCount = int64(len(fingerprints.rows))
	}

	// Count domains from DNS
	response.DomainsCount = CountRecords(filepath.Join(outDir, "DNS.ncap.gz"))

	// Count extracted files
	filesDir := filepath.Join(outDir, "files")
	if info, err := os.Stat(filesDir); err == nil && info.IsDir() {
		filepath.Walk(filesDir, func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				response.ExtractedFilesCount++
			}
			return nil
		})
	}

	// Count alert groups
	alertsFile := filepath.Join(outDir, "alerts.json")
	if content, err := os.ReadFile(alertsFile); err == nil {
		var alerts []any
		if json.Unmarshal(content, &alerts) == nil {
			// Group by rule name
			groups := make(map[string]bool)
			for _, alert := range alerts {
				if a, ok := alert.(map[string]any); ok {
					if ruleName, ok := a["ruleName"].(string); ok {
						groups[ruleName] = true
					}
				}
			}
			response.AlertsGroupCount = int64(len(groups))
		}
	}

	return response
}

// getFilteredMenuCounts returns counts filtered by community IDs
func (s *Server) getFilteredMenuCounts(outDir string, communityIDs map[string]bool) MenuCountsResponse {
	response := MenuCountsResponse{}

	// For audit files, count types that have matching records
	if files, err := ListAuditFilesWithCommunityIDFilter(outDir, communityIDs); err == nil {
		count := int64(0)
		for _, f := range files {
			if f.FilteredCount > 0 {
				count++
			}
		}
		response.AuditRecordsCount = count
	}

	// Log files don't have community IDs, return 0 when filtering
	response.LogsCount = 0

	// Count from specific audit record files with filtering
	response.HostsCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Host.ncap.gz"), communityIDs)
	response.DevicesCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "DeviceProfile.ncap.gz"), communityIDs)
	response.ConnectionsCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Connection.ncap.gz"), communityIDs)
	response.HTTPCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "HTTP.ncap.gz"), communityIDs)
	response.CertificatesCount = CountUniqueCertificatesWithCommunityIDFilter(outDir, communityIDs)
	response.SecretCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Secret.ncap.gz"), communityIDs)
	response.SoftwareCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Software.ncap.gz"), communityIDs)
	response.VulnerabilitiesCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Vulnerability.ncap.gz"), communityIDs)
	response.ServicesCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "Service.ncap.gz"), communityIDs)

	// Count unique fingerprints filtered by community IDs
	if fingerprints, err := fingerprintSnapshotFor(outDir); err == nil {
		response.FingerprintsCount = fingerprints.count(communityIDs)
	}

	// Count domains from DNS with filtering
	response.DomainsCount = CountRecordsWithCommunityIDFilter(filepath.Join(outDir, "DNS.ncap.gz"), communityIDs)

	// Extracted files don't have community IDs directly, return 0 when filtering
	response.ExtractedFilesCount = 0

	// Alerts can be filtered by checking if any matched record has matching community IDs
	// For simplicity, return 0 when filtering (alerts are typically grouped by rule, not connection)
	response.AlertsGroupCount = 0

	return response
}
