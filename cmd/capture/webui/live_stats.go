package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/netio"
)

// liveCounters are a running capture's checkpoint counters, published by the
// helper on every live flush.
type liveCounters struct {
	Packets          uint64           `json:"packets"`
	AdmittedPackets  uint64           `json:"admittedPackets"`
	KernelDrops      *uint64          `json:"kernelDrops,omitempty"`
	CapturedBytes    uint64           `json:"capturedBytes"`
	FirstNs          *int64           `json:"firstNs,omitempty"`
	LastNs           *int64           `json:"lastNs,omitempty"`
	PacketsPerSecond float64          `json:"packetsPerSecond"`
	RecordCounts     map[string]int64 `json:"recordCounts,omitempty"`
	Warning          string           `json:"warning,omitempty"`
	Coverage         string           `json:"coverage,omitempty"`
}

// liveRateSample is the previous poll of one output directory.
type liveRateSample struct {
	at      time.Time
	packets uint64
	rate    float64
}

var liveRatesMu sync.Mutex

// readLiveCounters reads the checkpoint and commit files of a live output.
// Packets per second is the ingress rate between successive polls.
func (s *Server) readLiveCounters(ctx context.Context, out string) (liveCounters, bool) {
	var counters liveCounters
	data, err := artifactio.Read(ctx, out, "capture-manifest.json", 8<<20)
	if err != nil {
		return counters, false
	}
	var manifest evidence.CaptureManifest
	if json.Unmarshal(data, &manifest) != nil {
		return counters, false
	}
	counters = liveCounters{Packets: manifest.IngressPackets, AdmittedPackets: manifest.AdmittedPackets, KernelDrops: manifest.KernelDrops,
		CapturedBytes: manifest.CapturedBytes, FirstNs: manifest.FirstNs, LastNs: manifest.LastNs, Coverage: manifest.CoverageError}
	if counters.Coverage != "" {
		counters.Warning = liveCoverageWarning
	}
	counters.RecordCounts = committedRecordCounts(ctx, out)
	now := time.Now()
	liveRatesMu.Lock()
	defer liveRatesMu.Unlock()
	if s.liveRates == nil {
		s.liveRates = map[string]liveRateSample{}
	}
	previous, seen := s.liveRates[out]
	switch {
	case seen && counters.Packets >= previous.packets && now.Sub(previous.at) >= 500*time.Millisecond:
		counters.PacketsPerSecond = float64(counters.Packets-previous.packets) / now.Sub(previous.at).Seconds()
	case seen:
		counters.PacketsPerSecond = previous.rate
	case counters.FirstNs != nil && counters.LastNs != nil && *counters.LastNs > *counters.FirstNs:
		counters.PacketsPerSecond = float64(counters.Packets) / time.Duration(*counters.LastNs-*counters.FirstNs).Seconds()
	}
	if !seen || now.Sub(previous.at) >= 500*time.Millisecond {
		if len(s.liveRates) >= 64 {
			clear(s.liveRates)
		}
		s.liveRates[out] = liveRateSample{at: now, packets: counters.Packets, rate: counters.PacketsPerSecond}
	}
	return counters, true
}

// committedRecordCounts maps audit type names to their committed record counts.
func committedRecordCounts(ctx context.Context, out string) map[string]int64 {
	entries, err := os.ReadDir(out)
	if err != nil {
		return nil
	}
	suffix := defaults.FileExtension + ".gz.commit.json"
	counts := map[string]int64{}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), suffix)
		if !ok || entry.IsDir() || ctx.Err() != nil {
			continue
		}
		data, err := artifactio.Read(ctx, out, entry.Name(), 4096)
		var commit netio.AuditCommit
		if err == nil && json.Unmarshal(data, &commit) == nil && commit.Records > 0 {
			counts[name] = commit.Records
		}
	}
	if len(counts) == 0 {
		return nil
	}
	return counts
}

// runningLiveFor returns the running owned live capture a request selects,
// explicitly or as the active input.
func (s *Server) runningLiveFor(r *http.Request) *ownedLiveCapture {
	if s.isServiceMode {
		return nil
	}
	selected, err := s.resolveCaptureSelection(r)
	if err != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	live := s.liveInputs[selected.InputFile]
	if live == nil || live.Completed {
		return nil
	}
	copied := *live
	return &copied
}

// withLiveCounters copies a capture and fills its checkpoint counters.
func (s *Server) withLiveCounters(ctx context.Context, live ownedLiveCapture) *ownedLiveCapture {
	if live.Completed {
		return &live
	}
	counters, ok := s.readLiveCounters(ctx, live.Output)
	if !ok {
		return &live
	}
	packets, bytes := counters.Packets, counters.CapturedBytes
	live.Packets, live.Bytes, live.Drops = &packets, &bytes, counters.KernelDrops
	live.PacketsPerSecond, live.RecordCounts = counters.PacketsPerSecond, counters.RecordCounts
	if live.Coverage == "" {
		live.Warning, live.Coverage = counters.Warning, counters.Coverage
	}
	return &live
}

func (s *Server) getOwnedLive(w http.ResponseWriter, r *http.Request) {
	var selectedInput string
	if r.URL.Query().Has("sessionId") || r.URL.Query().Has("inputFile") {
		selected, err := s.resolveCaptureSelection(r)
		if err != nil {
			writeSelectionError(w, err)
			return
		}
		selectedInput = selected.InputFile
	}
	s.mu.RLock()
	state := s.ownedLive
	if selectedInput != "" {
		state = s.liveInputs[selectedInput]
	}
	if selectedInput != "" && state == nil {
		s.mu.RUnlock()
		http.Error(w, "not the owned live capture", 404)
		return
	}
	processing := s.processingLocked()
	if state != nil && (selectedInput != "" || !state.Completed) {
		processing = !state.Completed
	}
	liveMode := s.isLiveMode || state != nil && !state.Completed
	var current *ownedLiveCapture
	if state != nil {
		copied := *state
		current = &copied
	}
	var captures []ownedLiveCapture
	var sessions []liveSessionView
	for _, input := range s.inputFiles {
		if live := s.liveInputs[input]; live != nil && selectedInput == "" {
			captures = append(captures, *live)
		}
	}
	for _, session := range s.liveSessions {
		if selectedInput == "" || state.LiveSession == session.ID {
			sessions = append(sessions, s.liveSessionViewLocked(session))
		}
	}
	s.mu.RUnlock()
	if current != nil {
		current = s.withLiveCounters(r.Context(), *current)
	}
	listed := make([]*ownedLiveCapture, 0, len(captures))
	for _, capture := range captures {
		listed = append(listed, s.withLiveCounters(r.Context(), capture))
	}
	for i := range sessions {
		for j, part := range sessions[i].Parts {
			sessions[i].Parts[j] = s.withLiveCounters(r.Context(), *part)
		}
	}
	response := map[string]any{"capture": current, "captures": listed, "is_live_mode": liveMode, "is_processing": processing}
	if selectedInput == "" || len(sessions) > 0 {
		response["sessions"] = sessions
	}
	RespondJSON(w, 200, response)
}

func (s *Server) liveSessionViewLocked(session *liveSession) liveSessionView {
	view := liveSessionView{ID: session.ID, Interface: session.Interface, Continuous: true, StartedAt: session.StartedAt, PartMinutes: session.Request.PartMinutes,
		PartMB: session.Request.PartMB, TotalMB: session.Request.TotalMB, RetentionMB: session.Request.RetentionMB, Stopping: session.Stopping,
		Completed: session.Completed, Error: session.Error, DeletedPart: session.Deleted, Parts: make([]*ownedLiveCapture, 0, len(session.Parts))}
	for _, part := range session.Parts {
		copied := *part
		view.Parts = append(view.Parts, &copied)
		if !part.Completed {
			view.Current = part.SessionID
		}
	}
	return view
}
