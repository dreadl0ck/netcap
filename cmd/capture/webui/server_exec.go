//go:build !appstore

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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/dbs"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/resolvers"
)

// analysisErrorLogName is the per-run error log filename for the direct
// edition. See the appstore build's copy in server_inprocess.go for why the
// name differs there.
const analysisErrorLogName = "analysis_error.log"
const auxiliaryCaptureTimeout = time.Minute

// auxiliaryCaptureEnabled lets small owned uploads run in a helper beside a
// large capture (MCP-20). It is on unless NETCAP_AUXILIARY_CAPTURE=0.
func auxiliaryCaptureEnabled() bool { return os.Getenv("NETCAP_AUXILIARY_CAPTURE") != "0" }

func inProcessResolverConfig() resolvers.Config {
	return resolvers.Config{
		ReverseDNS: false, LocalDNS: false, MACDB: true, DHCPDB: true,
		ServiceDB: true, GeolocationDB: true,
	}
}

func inProcessRequiredExcludes() string { return "" }

// runAnalysis executes a netcap capture analysis out-of-process by shelling
// out to the "net" CLI. This is the direct-edition path; the App Store build
// replaces it with the in-process collector (see server_inprocess.go).
func (s *Server) runAnalysis(job *AnalysisJob) {
	settings, settingsErr := s.settingsForJob(job)
	if settingsErr != nil {
		s.recordAnalysisFailure(job, settingsErr.Error(), "")
		return
	}
	defer settings.cleanup()
	if s.isServiceMode {
		log.Printf("[Service] Starting analysis for session %s", job.SessionID)
	} else {
		log.Printf("[WebUI] Starting analysis for uploaded file: %s", job.InputFile)
	}

	// Update status to processing (service mode only)
	if s.sessionManager != nil {
		s.sessionManager.UpdateSessionStatus(job.SessionID, StatusProcessing, "", "")
	}

	// Enable file extraction - create files directory within the output directory
	// Note: FileStorage must be a RELATIVE path since it gets joined with Out directory
	fileStorageRelPath := "files"
	filesDir := filepath.Join(job.OutputDir, fileStorageRelPath)
	if err := os.MkdirAll(filesDir, 0755); err != nil {
		log.Printf("[Service] Warning: Failed to create files directory: %v", err)
		fileStorageRelPath = "" // Disable file storage if we can't create the directory
	} else {
		log.Printf("[Service] File extraction enabled for session %s: %s", job.SessionID, filesDir)
	}

	// Build netcap capture command
	args := []string{
		"capture",
		"-read", job.InputFile,
		"-out", job.OutputDir,
		"-quiet",
		"-y",        // Force overwrite without prompting (required for non-interactive mode)
		"-http", "", // Disable web UI server
	}
	args = append(args, settings.helperArgs()...)
	if job.requireCaptureEvidence {
		args = append(args, "-capture-evidence=true")
	}
	if len(job.ArtifactConfig) == 0 {
		snapshot, err := snapshotArtifactConfig()
		if err != nil {
			s.recordAnalysisFailure(job, err.Error(), "")
			return
		}
		job.ArtifactConfig = snapshot
	}
	if err := s.limitExtraction(job); err != nil {
		s.recordAnalysisFailure(job, err.Error(), "")
		return
	}
	artifactConfigPath := filepath.Join(job.OutputDir, "artifact-config.yml")
	if err := os.WriteFile(artifactConfigPath, job.ArtifactConfig, 0600); err != nil {
		s.recordAnalysisFailure(job, "Cannot persist artifact configuration: "+err.Error(), "")
		return
	}
	args = append(args, "-file-config", artifactConfigPath)
	behaviorOptions, err := s.behaviorOptionsForJob(job)
	if err != nil {
		s.recordAnalysisFailure(job, fmt.Sprintf("behavioral baseline setup: %v", err), "")
		return
	}
	args = append(args, behaviorJobArgs(behaviorOptions)...)

	// Add critical stream processing flags to ensure SSH records are created
	args = append(args,
		"-reassemble-connections=true", // REQUIRED for SSH and all stream-based decoders
		"-writeincomplete=true",        // Write incomplete streams immediately
		"-ignorefsmerr=true",           // Ignore FSM errors for better reliability
		"-allowmissinginit=true",       // Allow streams without handshake
		"-conns",                       // Save raw conversation data to tcp/udp folders (corresponds to SaveConns config)
	)

	// Add file extraction flag if directory was created successfully (use relative path!)
	if fileStorageRelPath != "" {
		args = append(args, "-fileStorage", fileStorageRelPath)
	}

	// Snapshot the order for this job; later UI changes apply to subsequent captures.
	selection := s.geoProviderSelection()
	args = append(args, "-geoProviders", selection)
	if disableFlags := dbs.DisableFlagsForMissingDBs(selection); len(disableFlags) > 0 {
		args = append(args, disableFlags...)
		log.Printf("[Service] Missing databases, disabling enrichment for session %s: %s",
			job.SessionID, strings.Join(disableFlags, " "))
	}

	// Add payload capture flag if enabled
	if settings.Payload {
		log.Printf("[Service] Payload capture enabled for session %s", job.SessionID)
	}

	// Apply BPF filter if set
	args = append(args, "-bpf="+settings.BPF, "-include="+settings.IncludeDecoders)
	if settings.BPF != "" {
		log.Printf("[Service] Applying BPF filter for session %s: %s", job.SessionID, settings.BPF)
	}

	// Apply decoder config if set
	if settings.IncludeDecoders != "" {
		log.Printf("[Service] Including decoders for session %s: %s", job.SessionID, settings.IncludeDecoders)
	}

	// Build exclude decoders list
	excludeDecoders := settings.ExcludeDecoders
	args = append(args, "-exclude="+excludeDecoders)

	if excludeDecoders != "" {
		log.Printf("[Service] Excluding decoders for session %s: %s", job.SessionID, excludeDecoders)
	}

	// Determine executable for job execution
	// In dev mode, use the current binary; otherwise locate the bundled helper
	var executable string
	var helperPrefix []string
	if s.devMode && !standaloneCLI() {
		// Dev mode: use the current executable (e.g., ./tmp/main when running with air)
		execPath, err := os.Executable()
		if err != nil {
			log.Printf("[Service] Failed to get current executable path: %v, falling back to 'net'", err)
			executable = "net"
		} else {
			executable = execPath
			log.Printf("[Service] Dev mode: using current executable: %s", executable)
		}
	} else {
		executable, helperPrefix = captureHelperCommand()
		if executable == "" {
			// Say which binary is missing. Falling through to exec.Command("net")
			// here would run Windows' own net.exe or Samba's, and report the
			// resulting usage error as a netcap failure.
			msg := fmt.Sprintf(
				"matching capture helper %q is unavailable for this installation",
				helperName())
			log.Printf("[Service] %s", msg)
			s.recordAnalysisFailure(job, msg, "")

			return
		}

		log.Printf("[Service] Using capture helper: %s", executable)
	}

	s.runOfflineCaptureHelper(job, executable, append(helperPrefix, args...), auxiliaryCaptureTimeout)
}

func (s *Server) runOfflineCaptureHelper(job *AnalysisJob, executable string, args []string, auxiliaryTimeout time.Duration) {
	// Create error log file for capturing stdout/stderr
	errorLogPath := filepath.Join(job.OutputDir, analysisErrorLogName)
	errorLogFile, err := os.Create(errorLogPath)
	if err != nil {
		log.Printf("[Service] Failed to create error log file: %v", err)
		// Continue without error log file
		errorLogPath = ""
	}

	// Log the exact command being executed for debugging
	log.Printf("[Service] Executing command: %s %s", executable, strings.Join(args, " "))

	// Run the capture command
	if job.captureLane == captureAuxiliary {
		args = append(args, "-workers=1", "-stream-workers=1", "-capture-evidence=true")
	}
	if errorLogFile != nil {
		defer errorLogFile.Close()
	}

	// Start the command
	if job.captureLane == captureAuxiliary && !auxiliaryInputMatchesSnapshot(job, s.shutdownChan) {
		message := "Auxiliary capture input no longer matches its admitted size and digest"
		if ruleReplayCanceled(s.shutdownChan, nil) {
			message = "Analysis canceled during shutdown"
		}
		s.recordAnalysisFailure(job, message, "")
		return
	}
	startTime := time.Now()
	limit, limitExceeded := job.timeLimit, "Analysis exceeded its %s time limit"
	if job.captureLane == captureAuxiliary && (limit <= 0 || auxiliaryTimeout < limit) {
		limit, limitExceeded = auxiliaryTimeout, "Auxiliary capture exceeded its %s execution limit"
	}
	ctx := context.Background()
	if limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	ctx, stopWatching := s.watchStorage(ctx, job)
	defer stopWatching()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = helperEnvironment()
	if job.captureLane == captureAuxiliary {
		cmd.Env = append(cmd.Env, "GOMAXPROCS=2")
	}
	if errorLogFile != nil {
		cmd.Stdout, cmd.Stderr = errorLogFile, errorLogFile
	} else {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	}
	if err = s.startCaptureProcess(cmd, job.captureLane); err != nil {
		if err == errAnalysisStopping {
			s.recordAnalysisFailure(job, "Analysis canceled during shutdown", "")
			return
		}
		log.Printf("[Service] Failed to start command for session %s: %v", job.SessionID, err)
		s.recordAnalysisFailure(job, fmt.Sprintf("Failed to start analysis: %v", err), "")
		return
	}
	defer s.releaseCaptureProcess(cmd.Process, job.captureLane)

	// Wait for command to complete
	err = cmd.Wait()
	duration := time.Since(startTime)

	if ctx.Err() == nil {
		if note, ok := acceptPartialCapture(err, job.OutputDir, startTime, func() string { return lastMeaningfulLogLine(errorLogPath) }); ok {
			log.Printf("[WebUI] Analysis of %s produced partial coverage: %s", job.InputFile, note)
			job.coverage, err = note, nil
		}
	}
	if err != nil {
		if s.isServiceMode {
			log.Printf("[Service] Analysis failed for session %s: %v (duration: %v)", job.SessionID, err, duration)
		} else {
			log.Printf("[WebUI] Analysis failed for uploaded file %s: %v (duration: %v)", job.InputFile, err, duration)
		}

		// Write additional error context to log file
		if errorLogFile != nil {
			fmt.Fprintf(errorLogFile, "\n\n=== Analysis Error Summary ===\n")
			if s.isServiceMode {
				fmt.Fprintf(errorLogFile, "Session ID: %s\n", job.SessionID)
			}
			fmt.Fprintf(errorLogFile, "Input File: %s\n", job.InputFile)
			fmt.Fprintf(errorLogFile, "Output Directory: %s\n", job.OutputDir)
			fmt.Fprintf(errorLogFile, "Duration: %v\n", duration)
			fmt.Fprintf(errorLogFile, "Error: %v\n", err)
			fmt.Fprintf(errorLogFile, "Command: %s %s\n", executable, strings.Join(args, " "))
			errorLogFile.Close()
		}

		// Put the helper's own last words in the summary line. "Analysis
		// failed: exit status 1" is true and tells nobody anything, and it
		// was all the UI ever showed.
		message := summariseAnalysisFailure(err, errorLogPath)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			message = fmt.Sprintf(limitExceeded, limit)
		} else if errors.Is(context.Cause(ctx), errStorageFull) {
			message = errStorageFull.Error()
			if err := discardOutput(job.OutputDir); err != nil {
				log.Printf("[Service] Failed to discard output of session %s: %v", job.SessionID, err)
			}
		}
		s.recordAnalysisFailure(job, message, errorLogPath)

		return
	}

	if job.captureLane == captureAuxiliary {
		if err := verifyAuxiliaryCaptureOutput(ctx, job); err != nil {
			s.recordAnalysisFailure(job, fmt.Sprintf("Auxiliary capture output verification: %v", err), errorLogPath)
			return
		}
	}

	// Close and remove error log file if analysis succeeded (it would be empty or just normal output)
	if errorLogFile != nil {
		errorLogFile.Close()
		os.Remove(errorLogPath)
	}

	if s.isServiceMode {
		log.Printf("[Service] Analysis completed for session %s (duration: %v)", job.SessionID, duration)
	} else {
		log.Printf("[WebUI] Analysis completed for uploaded file %s (duration: %v)", job.InputFile, duration)
	}

	s.finishCaptureJob(job, duration)
}

func verifyAuxiliaryCaptureOutput(ctx context.Context, job *AnalysisJob) error {
	data, err := artifactio.Read(ctx, job.OutputDir, "capture-manifest.json", 16<<20)
	if err != nil {
		return err
	}
	var manifest evidence.CaptureManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return err
	}
	if manifest.InputSHA256 == "" || manifest.InputSHA256 != job.reproductionSource.SHA256 {
		return errors.New("capture manifest input digest does not match the admitted input")
	}
	return nil
}

// analysisErrorSummaryLimit is how many trailing bytes of the helper's output
// are scanned for a usable summary line.
const analysisErrorSummaryLimit = 8192

// summariseAnalysisFailure builds a one-line failure message that names the
// cause rather than the exit code.
func summariseAnalysisFailure(runErr error, errorLogPath string) string {
	base := fmt.Sprintf("Analysis failed: %v", runErr)

	detail := lastMeaningfulLogLine(errorLogPath)
	if detail == "" {
		return base
	}

	return base + " — " + detail
}

// lastMeaningfulLogLine returns the final substantive line of the helper's
// output, skipping blanks and the summary block this file appends.
func lastMeaningfulLogLine(errorLogPath string) string {
	if errorLogPath == "" {
		return ""
	}

	data, err := os.ReadFile(errorLogPath)
	if err != nil {
		return ""
	}

	if len(data) > analysisErrorSummaryLimit {
		data = data[len(data)-analysisErrorSummaryLimit:]
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || isErrorSummaryLine(line) {
			continue
		}

		// Truncate by rune, not by byte: a path or a decoder message can
		// carry non-ASCII, and cutting mid-rune emits U+FFFD into the UI.
		const maxDetail = 300
		if runes := []rune(line); len(runes) > maxDetail {
			line = string(runes[:maxDetail]) + "…"
		}

		return line
	}

	return ""
}

// errorSummaryPrefixes are the labels written by the summary block above. They
// restate what the caller already knows, so they are skipped when looking for
// the helper's own message.
var errorSummaryPrefixes = []string{
	"=== Analysis Error Summary ===",
	"Session ID:",
	"Input File:",
	"Output Directory:",
	"Duration:",
	"Error:",
	"Command:",
}

func isErrorSummaryLine(line string) bool {
	for _, prefix := range errorSummaryPrefixes {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}

	return false
}
