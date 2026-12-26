package webui

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/reassembly"
)

type liveCaptureRequest struct {
	Interface       string `json:"interface"`
	BPF             string `json:"bpf"`
	DurationSeconds int    `json:"durationSeconds"`
	RetentionMB     int64  `json:"retentionMB"`
	// Continuous runs until stopped, rotating into parts of at most
	// PartMinutes/PartMB and deleting the oldest finished parts above TotalMB.
	Continuous  bool  `json:"continuous"`
	PartMinutes int   `json:"partMinutes"`
	PartMB      int64 `json:"partMB"`
	TotalMB     int64 `json:"totalMB"`
}

type ownedLiveCapture struct {
	SessionID string `json:"session_id"`
	Interface string `json:"interface"`
	Output    string `json:"-"`
	Completed bool   `json:"completed"`
	Error     string `json:"error,omitempty"`
	// Warning is liveCoverageWarning when a completed capture is partial;
	// Coverage carries the manifest's reason, as in the input-file listing.
	Warning   string             `json:"warning,omitempty"`
	Coverage  string             `json:"coverage,omitempty"`
	Deadline  time.Time          `json:"deadline"`
	StartedAt time.Time          `json:"started_at"`
	InputFile string             `json:"inputFile"`
	Stopping  bool               `json:"stopping"`
	Packets   *uint64            `json:"packets,omitempty"`
	Cancel    context.CancelFunc `json:"-"`
	// Continuous parts share LiveSession; Part counts from 1.
	Continuous  bool   `json:"continuous,omitempty"`
	LiveSession string `json:"liveSession,omitempty"`
	Part        int    `json:"part,omitempty"`
	// Live checkpoint counters, filled when listed.
	Drops            *uint64          `json:"drops,omitempty"`
	Bytes            *uint64          `json:"bytes,omitempty"`
	PacketsPerSecond float64          `json:"pps,omitempty"`
	RecordCounts     map[string]int64 `json:"recordCounts,omitempty"`

	stopPart context.CancelFunc // ends only this part's helper
}

const liveCoverageWarning = "coverage"

// Live capture bounds. Holes left by kernel drops are never retransmitted
// into the capture, so data queued behind them is delivered within seconds.
const (
	liveTCPBytes             = 16 << 20
	liveReassemblyBytes      = 64 << 20
	liveAggregateStateBytes  = 16 << 20
	liveClosePendingTimeout  = 5 * time.Second
	liveCloseInactiveTimeout = 2 * time.Minute
)

// liveReassemblyArgs pins the helper's worker count so that page pressure
// forces gap delivery at 75% of the shared page budget, and lets budget
// refusals degrade affected flows instead of cancelling the capture.
func liveReassemblyArgs(rc RuntimeConfig, workers int) []string {
	workers = max(1, workers)
	args := []string{"-workers=" + strconv.Itoa(workers), "-close-pending-timeout=" + liveClosePendingTimeout.String(), "-close-inactive-timeout=" + liveCloseInactiveTimeout.String()}
	if rc.MaxRetainedReassemblyBytes > 0 {
		perWorker := max(1, rc.MaxRetainedReassemblyBytes*3/4/(int64(workers)*reassembly.PageAllocationBytes))
		args = append(args, "-max-buffered-pages-total="+strconv.FormatInt(perWorker, 10), "-max-buffered-pages-per-conn="+strconv.FormatInt(max(1, min(1024, perWorker/2)), 10))
	}
	// The loss modes require incremental HTTP off; with it on, refusals still abort.
	if rc.MaxRetainedReassemblyBytes > 0 && !rc.IncrementalHTTP {
		args = append(args, "-local-reassembly-page-loss=true")
	}
	if rc.MaxRetainedTCPBytes > 0 && !rc.IncrementalHTTP {
		args = append(args, "-local-retained-payload-loss=true")
	}
	return args
}

func (s *Server) handleOwnedLiveCapture(w http.ResponseWriter, r *http.Request) {
	if s.isServiceMode {
		http.Error(w, "host live capture is local-mode only; hosted tenant sessions cannot include host interface traffic", 403)
		return
	}
	if r.Method == http.MethodGet {
		s.getOwnedLive(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		s.deleteOwnedLive(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var request liveCaptureRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&request) != nil || d.Decode(new(any)) != io.EOF || len(request.BPF) > 4096 || !request.normalize() {
		http.Error(w, "require interface, durationSeconds 1..300 and retentionMB 1..512; continuous accepts partMinutes 1..1440, partMB 16..65536 and totalMB partMB..1048576", 400)
		return
	}
	devices, err := liveInterfaces()
	if err != nil {
		http.Error(w, err.Error(), 503)
		return
	}
	known := false
	for _, device := range devices {
		if device.Name == request.Interface {
			known = true
			break
		}
	}
	if !known {
		http.Error(w, "unknown network interface", 400)
		return
	}
	if list := strings.TrimSpace(os.Getenv("NC_LIVE_INTERFACES")); list != "" {
		allowed := false
		for _, name := range strings.Split(list, ",") {
			if strings.TrimSpace(name) == request.Interface {
				allowed = true
			}
		}
		if !allowed {
			http.Error(w, "interface is outside NC_LIVE_INTERFACES", 403)
			return
		}
	}
	if request.BPF != "" {
		if err := validateBPFFilter(request.BPF); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
	}
	if err := r.Context().Err(); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	s.enqueueMu.RLock()
	defer s.enqueueMu.RUnlock()
	s.mu.Lock()
	if s.liveCaptureCountLocked() >= 8 {
		s.mu.Unlock()
		http.Error(w, "owned live capture capacity 8 reached; delete completed captures", 429)
		return
	}
	// Live capture has its own helper lane; offline analysis may run beside it.
	if s.processingStopping || s.isLiveMode || s.liveRunningLocked() {
		s.mu.Unlock()
		http.Error(w, "a live capture is already running or the backend is stopping", 409)
		return
	}
	s.ownedLiveStarting = true
	base := s.baseOutDir
	s.mu.Unlock()
	accepted := false
	defer func() {
		if !accepted {
			s.mu.Lock()
			s.ownedLiveStarting = false
			s.mu.Unlock()
		}
	}()
	if base == "" {
		http.Error(w, "capture storage is unavailable", 503)
		return
	}
	root, err := os.MkdirTemp(base, "live-")
	if err != nil {
		http.Error(w, "cannot create owned capture output", 500)
		return
	}
	defer func() {
		if !accepted {
			_ = os.RemoveAll(root)
		}
	}()
	id, err := randomLiveID()
	if err != nil {
		http.Error(w, "cannot allocate capture identity", 500)
		return
	}
	var session *liveSession
	out := root
	partID := id
	if request.Continuous {
		session = &liveSession{ID: id, Interface: request.Interface, BPF: request.BPF, Root: root, Request: request, StartedAt: time.Now()}
		if partID, err = randomLiveID(); err != nil {
			http.Error(w, "cannot allocate capture identity", 500)
			return
		}
		out = livePartDir(root, 1)
	}
	if err := r.Context().Err(); err != nil {
		http.Error(w, err.Error(), 408)
		return
	}
	part, status, err := s.startLivePart(request, out, partID, session, 1)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	s.mu.Lock()
	s.registerLivePartLocked(part.state)
	s.ownedLiveStarting = false
	if session != nil {
		session.Parts = append(session.Parts, part.state)
		session.stop = func() { s.stopLiveSession(session) }
		session.stopRequested = make(chan struct{})
		if s.liveSessions == nil {
			s.liveSessions = map[string]*liveSession{}
		}
		s.liveSessions[id] = session
		s.fileIDToPath[id] = part.state.InputFile
		part.state.Cancel = session.stop
		s.stopCapture = session.stop
		s.wg.Add(1)
	} else {
		s.stopCapture = part.state.Cancel
		s.wg.Add(2)
	}
	s.mu.Unlock()
	accepted = true
	if session != nil {
		go func() {
			defer s.wg.Done()
			s.superviseLiveSession(session, part)
		}()
		RespondJSON(w, 202, map[string]any{"session_id": id, "interface": request.Interface, "continuous": true, "part_session_id": partID,
			"part_minutes": request.PartMinutes, "part_mb": request.PartMB, "total_mb": request.TotalMB, "retention_mb": request.RetentionMB})
		return
	}
	go func() {
		defer s.wg.Done()
		<-part.exited
		s.finishLivePart(part, part.err)
	}()
	go func() {
		defer s.wg.Done()
		s.watchLiveBudget(part, request.RetentionMB)
	}()
	RespondJSON(w, 202, map[string]any{"session_id": id, "interface": request.Interface, "duration_seconds": request.DurationSeconds, "retention_mb": request.RetentionMB})
}

// normalize validates the request and fills continuous-mode defaults.
func (request *liveCaptureRequest) normalize() bool {
	if !request.Continuous {
		return request.DurationSeconds >= 1 && request.DurationSeconds <= 300 && request.RetentionMB >= 1 && request.RetentionMB <= 512 &&
			request.PartMinutes == 0 && request.PartMB == 0 && request.TotalMB == 0
	}
	request.DurationSeconds = 0
	request.PartMinutes = cmp.Or(request.PartMinutes, liveDefaultPartMinutes)
	request.PartMB = cmp.Or(request.PartMB, liveDefaultPartMB)
	request.TotalMB = cmp.Or(request.TotalMB, max(liveDefaultTotalMB, request.PartMB))
	request.RetentionMB = cmp.Or(request.RetentionMB, min(512, request.PartMB))
	return request.PartMinutes >= 1 && request.PartMinutes <= 1440 && request.PartMB >= 16 && request.PartMB <= 65536 &&
		request.TotalMB >= request.PartMB && request.TotalMB <= 1<<20 && request.RetentionMB >= 1 && request.RetentionMB <= 512
}

func randomLiveID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(random[:]), nil
}

// liveCaptureCountLocked counts one-shot captures and continuous sessions.
func (s *Server) liveCaptureCountLocked() int {
	n := len(s.liveSessions)
	for _, live := range s.liveInputs {
		if !live.Continuous {
			n++
		}
	}
	return n
}

func (s *Server) liveRunningLocked() bool {
	if s.ownedLiveStarting || s.ownedLive != nil && !s.ownedLive.Completed {
		return true
	}
	for _, session := range s.liveSessions {
		if !session.Completed {
			return true
		}
	}
	return false
}

// liveActiveLocked reports whether the active input is a running owned live part.
func (s *Server) liveActiveLocked() bool {
	live := s.liveInputs[s.activeInputFile]
	return live != nil && !live.Completed
}

// livePart is one running helper and its completion.
type livePart struct {
	state    *ownedLiveCapture
	exited   chan struct{} // closed when the helper exits; err is then set
	err      error
	snapshot *jobSettings
	// exclusive parts hold the interface's behavioral baseline lock.
	exclusive bool
}

// startLivePart launches a helper writing into out. On failure it returns the
// HTTP status describing the cause.
func (s *Server) startLivePart(request liveCaptureRequest, out, id string, session *liveSession, number int) (*livePart, int, error) {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, 500, fmt.Errorf("cannot create owned capture output")
	}
	ctx, cancel := context.WithCancel(context.Background())
	deadline := time.Time{}
	if !request.Continuous {
		deadline = time.Now().Add(time.Duration(request.DurationSeconds) * time.Second)
		ctx, cancel = context.WithDeadline(context.Background(), deadline)
	}
	snapshot, err := s.snapshotJobSettings()
	if err != nil {
		cancel()
		return nil, 422, err
	}
	fail := func(status int, err error) (*livePart, int, error) {
		cancel()
		snapshot.cleanup()
		return nil, status, err
	}
	snapshot.Runtime.CaptureEvidence = true
	if snapshot.Runtime.LiveHTTPContext {
		snapshot.Runtime.IncrementalHTTP = true
	}
	snapshot.Runtime.RetainPackets = true
	snapshot.Runtime.PacketSegmentBytes = 1 << 20
	snapshot.Runtime.PacketRetentionBytes = request.RetentionMB << 20
	snapshot.Runtime.MaxRetainedTCPBytes = liveTCPBytes
	snapshot.Runtime.MaxRetainedReassemblyBytes = liveReassemblyBytes
	// Zero leaves TCP connection state unbudgeted, so it cannot cancel the capture.
	snapshot.Runtime.MaxRetainedTCPStateBytes = 0
	snapshot.Runtime.MaxAggregateStateBytes = liveAggregateStateBytes
	decoders := s.loadDecoderConfig()
	snapshot.IncludeDecoders, snapshot.ExcludeDecoders = decoders.IncludeDecoders, decoders.ExcludeDecoders
	modelInputs := snapshot.liveConnectionArgs()
	snapshot.DNSContext = snapshot.DNSContext || len(modelInputs) > 0
	if _, err := s.settingsForJob(&AnalysisJob{settings: snapshot, OutputDir: out}); err != nil {
		return fail(500, err)
	}
	args := append([]string{"capture", "-iface=" + request.Interface, "-out=" + out, "-http=", "-quiet", "-y", "-promisc=false"}, snapshot.helperArgs()...)
	args = append(args, liveReassemblyArgs(snapshot.Runtime, defaults.CaptureWorkers())...)
	args = append(args, "-live-flush-interval=2s")
	args = append(args, modelInputs...)
	if snapshot.Runtime.LiveHTTPContext {
		args = append(args, "-http-exchange-ids=true")
	}
	args = append(args, "-bpf="+request.BPF, "-include="+snapshot.IncludeDecoders, "-exclude="+snapshot.ExcludeDecoders)
	detection, exclusive, err := s.liveDetectionArgs(snapshot, out, request.Interface)
	if err != nil {
		return fail(500, err)
	}
	args = append(args, detection...)
	runner := s.liveRunner
	if runner == nil {
		runner = s.startLiveHelper
	}
	wait, err := s.startLiveRunner(ctx, runner, args, out)
	if err != nil {
		return fail(503, fmt.Errorf("cannot start capture helper: %w", err))
	}
	state := &ownedLiveCapture{SessionID: id, Interface: request.Interface, Output: out, InputFile: filepath.Join(out, "live.pcapng"), StartedAt: time.Now(), Deadline: deadline, Cancel: cancel, stopPart: cancel}
	if session != nil {
		state.Continuous, state.LiveSession, state.Part = true, session.ID, number
	}
	part := &livePart{state: state, exited: make(chan struct{}), snapshot: snapshot, exclusive: exclusive}
	go func() { part.err = wait(); close(part.exited) }()
	return part, 0, nil
}

// startLiveRunner retries while the previous part's helper still holds the lane.
func (s *Server) startLiveRunner(ctx context.Context, runner func(context.Context, []string, string) (func() error, error), args []string, out string) (func() error, error) {
	deadline := time.Now().Add(liveCloseInactiveTimeout)
	for {
		wait, err := runner(ctx, args, out)
		if !errors.Is(err, errLiveLaneBusy) || time.Now().After(deadline) {
			return wait, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (s *Server) registerLivePartLocked(state *ownedLiveCapture) {
	input := state.InputFile
	s.inputFiles = append(s.inputFiles, input)
	s.fileIDToPath[state.SessionID] = input
	s.fileOutputDirs[input] = state.Output
	s.completedFiles[input] = false
	s.fileBPFFilters[input] = ""
	if s.liveInputs == nil {
		s.liveInputs = map[string]*ownedLiveCapture{}
	}
	s.liveInputs[input] = state
	s.ownedLive = state
}

// finishLivePart records a helper's exit on its part.
func (s *Server) finishLivePart(part *livePart, err error) {
	state, out := part.state, part.state.Output
	defer part.snapshot.cleanup()
	defer state.stopPart()
	message, coverage := "", ""
	if err != nil {
		if note, ok := acceptPartialLiveCapture(err, out); ok {
			coverage = note
		} else {
			message = liveCaptureFailure(err, out)
		}
	}
	var manifest struct {
		Packets *uint64 `json:"ingressPackets"`
	}
	if f, openErr := os.Open(filepath.Join(out, "capture-manifest.json")); openErr == nil {
		_ = json.NewDecoder(io.LimitReader(f, 8<<20)).Decode(&manifest)
		f.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	input := state.InputFile
	state.Completed = true
	state.Packets = manifest.Packets
	if message != "" {
		state.Error = message
	}
	if state.Error != "" {
		s.fileErrors[input] = FileError{InputFile: input, Error: state.Error, Timestamp: time.Now().Unix(), ErrorLogPath: filepath.Join(out, "live-capture.log")}
	} else if coverage != "" {
		state.Warning, state.Coverage = liveCoverageWarning, coverage
		if s.fileCoverage == nil {
			s.fileCoverage = make(map[string]string)
		}
		s.fileCoverage[input] = coverage
	}
	s.completedFiles[input] = state.Error == ""
	if !state.Continuous {
		s.stopCapture = nil
	}
}

// watchLiveBudget cancels a bounded capture whose output outgrows its budget.
func (s *Server) watchLiveBudget(part *livePart, retentionMB int64) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-part.exited:
			return
		case <-ticker.C:
		}
		if _, err := liveOutputSize(part.state.Output, (retentionMB+64)<<20); err != nil {
			s.mu.Lock()
			part.state.Error = err.Error()
			s.mu.Unlock()
			part.state.stopPart()
			return
		}
	}
}

// liveOutputSize sums regular files under dir, failing above limit bytes
// (when positive) or 10000 entries.
func liveOutputSize(dir string, limit int64) (int64, error) {
	var size int64
	count := 0
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		count++
		if count > 10000 {
			return fmt.Errorf("capture output entry budget exceeded")
		}
		if !entry.IsDir() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			size += info.Size()
			if limit > 0 && size > limit {
				return fmt.Errorf("capture output disk budget exceeded")
			}
		}
		return nil
	})
	return size, err
}

func (s *Server) deleteOwnedLive(w http.ResponseWriter, r *http.Request) {
	if !r.URL.Query().Has("sessionId") && !r.URL.Query().Has("inputFile") {
		http.Error(w, "explicit live capture selector required", 400)
		return
	}
	s.mu.Lock()
	if session := s.liveSessions[r.URL.Query().Get("sessionId")]; session != nil {
		defer s.mu.Unlock()
		if !session.Completed {
			http.Error(w, "stop and wait for live capture before deletion", 409)
			return
		}
		for _, part := range slices.Clone(session.Parts) {
			if err := s.removeLivePartLocked(part); err != nil {
				http.Error(w, "cannot remove owned capture output", 500)
				return
			}
		}
		_ = os.RemoveAll(session.Root)
		delete(s.liveSessions, session.ID)
		delete(s.fileIDToPath, session.ID)
		RespondJSON(w, 200, map[string]any{"session_id": session.ID, "deleted": true})
		return
	}
	s.mu.Unlock()
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		writeSelectionError(w, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.liveInputs[selected.InputFile]
	if state == nil || state.Output != selected.OutputDir {
		http.Error(w, "not an owned live capture", 404)
		return
	}
	if !state.Completed {
		http.Error(w, "stop and wait for live capture before deletion", 409)
		return
	}
	if err := s.removeLivePartLocked(state); err != nil {
		http.Error(w, "cannot remove owned capture output", 500)
		return
	}
	RespondJSON(w, 200, map[string]any{"session_id": state.SessionID, "deleted": true})
}

// removeLivePartLocked deletes a completed capture's output and registration.
func (s *Server) removeLivePartLocked(state *ownedLiveCapture) error {
	if err := os.RemoveAll(state.Output); err != nil {
		return err
	}
	input := state.InputFile
	delete(s.liveInputs, input)
	delete(s.completedFiles, input)
	delete(s.fileErrors, input)
	delete(s.fileCoverage, input)
	delete(s.fileOutputDirs, input)
	delete(s.fileBPFFilters, input)
	delete(s.fileIDToPath, state.SessionID)
	s.inputFiles = slices.DeleteFunc(s.inputFiles, func(path string) bool { return path == input })
	if s.activeInputFile == input {
		s.activeInputFile = ""
		s.outDir = s.baseOutDir
	}
	if s.ownedLive == state {
		s.ownedLive = nil
	}
	if session := s.liveSessions[state.LiveSession]; session != nil {
		session.Parts = slices.DeleteFunc(session.Parts, func(part *ownedLiveCapture) bool { return part == state })
	}
	return nil
}
