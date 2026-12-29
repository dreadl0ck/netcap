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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Service-specific handlers (only active in service mode)

// handleHealth returns the health status of the service
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !s.isServiceMode {
		http.Error(w, "Not available in local mode", http.StatusNotFound)
		return
	}

	queueSize := 0
	if s.jobQueue != nil {
		queueSize = s.captureQueueLength()
	}

	sessions := 0
	if s.sessionManager != nil {
		sessions = len(s.sessionManager.GetAllSessions())
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"status":    "healthy",
		"timestamp": time.Now().Unix(),
		"sessions":  sessions,
		"queueSize": queueSize,
	})
}

// handleQuota returns rate limit information for the client
func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request) {
	if !s.isServiceMode {
		http.Error(w, "Not available in local mode", http.StatusNotFound)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := s.getUserIP(r)

	// Check rate limit
	allowed, remaining := s.sessionManager.CheckRateLimit(clientIP)

	// Calculate storage usage for this IP
	currentStorage := s.sessionManager.GetStorageUsageForIP(clientIP)
	maxStorage := s.serviceConfig.MaxStorageBytes
	availableStorage := max(maxStorage-currentStorage, 0)
	percentUsed := float64(0)
	unlimited := maxStorage == 0
	if maxStorage > 0 {
		percentUsed = (float64(currentStorage) / float64(maxStorage)) * 100
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"allowed":   allowed,
		"remaining": remaining,
		"limit":     s.serviceConfig.MaxAnalysisHour,
		"storage": map[string]any{
			"current":     currentStorage,
			"max":         maxStorage,
			"available":   availableStorage,
			"percentUsed": percentUsed,
			"unlimited":   unlimited,
		},
	})
}

// handleListSessions returns sessions visible to the caller.
func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	if !s.isServiceMode {
		http.Error(w, "Not available in local mode", http.StatusNotFound)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sessions := s.visibleSessions(r)

	respondJSON(w, http.StatusOK, map[string]any{
		"sessions": sessions,
	})
}

// handleSessionSelect allows selecting a session for viewing (GET) or
// removing it from the manager and on-disk storage (DELETE).
func (s *Server) handleSessionSelect(w http.ResponseWriter, r *http.Request) {
	if !s.isServiceMode {
		if r.Method == http.MethodDelete {
			s.deleteLocalUpload(w, r)
			return
		}
		http.Error(w, "Not available in local mode", http.StatusNotFound)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract session ID from URL path
	encodedSessionID := strings.TrimPrefix(r.URL.Path, "/api/try/session/")
	if encodedSessionID == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "Session ID required",
		})
		return
	}

	// URL-decode the session ID
	sessionID, err := url.PathUnescape(encodedSessionID)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "Invalid session ID encoding",
		})
		return
	}

	session, ok := s.visibleSession(r, sessionID)
	if !ok {
		respondJSON(w, http.StatusNotFound, map[string]string{
			"error": "Session not found or access denied",
		})
		return
	}

	if r.Method == http.MethodDelete {
		if session.IsPreloaded {
			http.Error(w, "Preloaded sessions cannot be deleted", 403)
			return
		}
		if session.unfinished() {
			http.Error(w, "Wait for analysis to stop before deletion", 409)
			return
		}
		removed := s.sessionManager.DeleteSession(sessionID)
		if removed == nil {
			respondJSON(w, http.StatusNotFound, map[string]string{"error": "Session not found"})
			return
		}
		removedFiles, errs := s.deleteSessionFiles(sessionID)
		log.Printf("[WebUI] Session %s deleted (%d files removed, %d errors)", sessionID, len(removedFiles), len(errs))
		respondJSON(w, http.StatusOK, map[string]any{
			"success":       true,
			"session_id":    sessionID,
			"removed_paths": removedFiles,
			"errors":        errs,
		})
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"session": session,
	})
}

// handleViewSession handles shareable session view links
func (s *Server) handleViewSession(w http.ResponseWriter, r *http.Request) {
	if !s.isServiceMode {
		http.Error(w, "Not available in local mode", http.StatusNotFound)
		return
	}

	// Extract session ID from URL path
	encodedSessionID := strings.TrimPrefix(r.URL.Path, "/view/")

	if encodedSessionID == "" {
		http.Error(w, "Session ID required", http.StatusBadRequest)
		return
	}

	// URL-decode the session ID
	sessionID, err := url.PathUnescape(encodedSessionID)
	if err != nil {
		http.Error(w, "Invalid session ID encoding", http.StatusBadRequest)
		return
	}

	// Get session info
	_, ok := s.visibleSession(r, sessionID)
	if !ok {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Cache-Control", "private, no-store")
	http.Redirect(w, r, "/?sessionId="+url.QueryEscape(sessionID), http.StatusFound)
}

// handleUploadServiceMode handles file uploads in service mode
func (s *Server) handleUploadServiceMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := s.getUserIP(r)

	// Check rate limit
	allowed, remaining := s.sessionManager.CheckRateLimit(clientIP)
	if !allowed {
		respondJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":       "Rate limit exceeded",
			"message":     "You have reached the maximum number of analyses per hour",
			"messageI18n": requestUIMessage(r, "capture.hourly_limit", "You have reached the maximum number of analyses per hour", nil),
			"remaining":   0,
		})
		return
	}

	if err := s.visitorLimit(r); err != nil {
		respondVisitorLimit(w, err)
		return
	}

	release := s.admitCaptureUpload(w, clientIP, maxHostedUploads)
	if release == nil {
		return
	}
	defer release()

	// The spooled body and its copy exist side by side for a moment.
	incoming := s.serviceConfig.MaxFileSize
	if r.ContentLength >= 0 {
		incoming = min(incoming, r.ContentLength)
	}
	if err := s.checkStorage(2 * incoming); err != nil {
		respondVisitorLimit(w, err)
		return
	}

	// Spool below the data directory, where cleanup finds interrupted uploads.
	spoolDir := filepath.Join(s.serviceConfig.DataDir, "uploads")
	if err := os.MkdirAll(spoolDir, 0755); err != nil {
		log.Printf("[WebUI] Failed to create upload directory: %v", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to create upload directory",
		})
		return
	}
	file, header, err := receiveCaptureUpload(w, r, spoolDir, s.serviceConfig.MaxFileSize)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": err.Error(),
		})
		return
	}
	defer func() {
		file.Close()
		os.Remove(file.Name())
	}()

	// Validate file size
	if header.Size > s.serviceConfig.MaxFileSize {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("File size (%d bytes) exceeds maximum allowed size (%d bytes)", header.Size, s.serviceConfig.MaxFileSize),
		})
		return
	}

	// Validate file extension. Sanitise first: the extension check is not the
	// only thing that matters about a client-supplied filename, and this value
	// is stored, served over the API and shown in the UI.
	filename := sanitizePcapFilename(header.Filename)
	ext := strings.ToLower(filepath.Ext(filename))
	if ext != ".pcap" && ext != ".pcapng" {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "Invalid file type. Only .pcap and .pcapng files are allowed",
		})
		return
	}

	// Validate file magic bytes (basic check)
	magicBytes := make([]byte, 4)
	if _, err := file.Read(magicBytes); err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "Failed to read file",
		})
		return
	}
	if _, err := file.Seek(0, 0); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to process file",
		})
		return
	}

	// Check for PCAP magic bytes
	isPcap := (magicBytes[0] == 0xa1 && magicBytes[1] == 0xb2 && magicBytes[2] == 0xc3 && magicBytes[3] == 0xd4) ||
		(magicBytes[0] == 0xd4 && magicBytes[1] == 0xc3 && magicBytes[2] == 0xb2 && magicBytes[3] == 0xa1) ||
		(magicBytes[0] == 0x0a && magicBytes[1] == 0x0d && magicBytes[2] == 0x0d && magicBytes[3] == 0x0a)

	if !isPcap {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "File does not appear to be a valid PCAP or PCAPNG file",
		})
		return
	}

	// Generate session ID
	sessionID := generateSessionID()

	// Create session directories
	uploadDir := filepath.Join(spoolDir, sessionID)
	resultsDir := filepath.Join(s.serviceConfig.DataDir, "results", sessionID)

	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		log.Printf("[WebUI] Failed to create upload directory: %v", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to create upload directory",
		})
		return
	}

	if err := os.MkdirAll(resultsDir, 0755); err != nil {
		log.Printf("[WebUI] Failed to create results directory: %v", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to create results directory",
		})
		return
	}

	// Save uploaded file
	inputPath := filepath.Join(uploadDir, "input"+ext)
	outFile, err := os.Create(inputPath)
	if err != nil {
		log.Printf("[WebUI] Failed to create input file: %v", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to save uploaded file",
		})
		return
	}
	defer outFile.Close()

	_, err = copyCaptureUpload(r.Context(), outFile, file)
	if closeErr := outFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(inputPath)
		log.Printf("[WebUI] Failed to write input file: %v", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "Failed to save uploaded file",
		})
		return
	}

	// Load BPF filter from saved configuration
	bpfConfig := s.loadBPFConfig()

	// Create session info
	shareURL := fmt.Sprintf("/view/%s", sessionID)
	uploadedAt := time.Now()
	session := &SessionInfo{
		visitorHash:     ensureVisitor(w, r),
		SessionID:       sessionID,
		IP:              clientIP,
		UploadTimestamp: uploadedAt,
		InputFile:       inputPath,
		InputFilename:   filename,
		InputFileSize:   header.Size,
		OutputDir:       resultsDir,
		Status:          StatusQueued,
		ResultsReady:    false,
		ShareUrl:        shareURL,
		BPFFilter:       bpfConfig.Filter, // Store BPF filter in session
	}

	// Add session to manager
	if err := s.admitVisitorSession(r, session); err != nil {
		s.deleteSessionFiles(sessionID)
		respondVisitorLimit(w, err)
		return
	}

	// Save session metadata to disk
	if err := s.sessionManager.SaveSessionMetadata(sessionID); err != nil {
		log.Printf("[WebUI] Warning: Failed to save session metadata for %s: %v", sessionID, err)
	}

	// Create analysis job
	job := &AnalysisJob{
		timeLimit:       s.serviceConfig.AnalysisTimeout,
		SessionID:       sessionID,
		InputFile:       inputPath,
		OutputDir:       resultsDir,
		EnableDPI:       s.configuredDPI(),
		BPFFilter:       bpfConfig.Filter,
		IncludeDecoders: "", // TODO: Get from request if provided
		ExcludeDecoders: "", // TODO: Get from request if provided
	}

	// Queue the job
	if err := s.enqueueAnalysisContext(r.Context(), job, true); err != nil {
		s.recordAnalysisFailure(job, err.Error(), "")
		if r.Context().Err() != nil {
			http.Error(w, "Capture upload canceled before queue admission", http.StatusRequestTimeout)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	log.Printf("[WebUI] Uploaded file %s for session %s, queued for analysis", filename, sessionID)
	if err := recordUpload(s.serviceConfig.DataDir, uploadMetadata{
		UploadedAt: uploadedAt.UTC(), SessionID: sessionID, OriginalFilename: header.OriginalFilename, Size: header.Size,
	}); err != nil {
		log.Printf("[WebUI] Failed to record the metadata of upload %s: %v", sessionID, err)
	}

	// Return response
	respondJSON(w, http.StatusOK, map[string]any{
		"success":     true,
		"sessionId":   sessionID,
		"shareUrl":    shareURL,
		"message":     "File uploaded successfully and queued for analysis",
		"messageI18n": requestUIMessage(r, "capture.upload_queued", "File uploaded successfully and queued for analysis", nil),
		"remaining":   remaining - 1,
	})
}

// Helper functions

// visitorLimit reports a reached limit on a visitor's analyses, per hour or
// unfinished at the same time. The administrator is exempt.
func (s *Server) visitorLimit(r *http.Request) error {
	if captureAdminAuthorized(r) {
		return nil
	}
	ip := s.getUserIP(r)
	if allowed, _ := s.sessionManager.CheckRateLimit(ip); !allowed {
		return errVisitorLimit
	}
	return s.sessionManager.CheckActiveLimit(visitorDigest(r), ip)
}

// admitVisitorSession adds a session within the visitor limits.
func (s *Server) admitVisitorSession(r *http.Request, session *SessionInfo) error {
	if captureAdminAuthorized(r) {
		s.sessionManager.AddSession(session)
		return nil
	}
	return s.sessionManager.AdmitSession(session)
}

// visitorLimitStatus is the HTTP status for a refusal by the visitor limits.
func visitorLimitStatus(err error) int {
	if errors.Is(err, errVisitorLimit) {
		return http.StatusTooManyRequests
	}
	return http.StatusServiceUnavailable
}

func respondVisitorLimit(w http.ResponseWriter, err error) {
	message := "Too many unfinished analyses; retry after one has finished"
	if errors.Is(err, errStorageFull) {
		message = err.Error()
	}
	respondJSON(w, visitorLimitStatus(err), map[string]any{
		"error":   err.Error(),
		"message": message,
		"success": false,
	})
}

// respondJSON sends a JSON response
func respondJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// generateSessionID generates a random session ID
func generateSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp-based ID if random fails
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
