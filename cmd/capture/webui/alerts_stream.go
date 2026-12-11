package webui

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

func alertResponse(alert *types.Alert) AlertResponse {
	response := AlertResponse{Timestamp: alert.Timestamp / 1000000, Name: alert.Name, Description: alert.Description, RuleName: alert.RuleName,
		SrcPort: alert.SrcPort, DstPort: alert.DstPort, Protocol: alert.Protocol, CommunityID: alert.CommunityID, Domain: alert.Domain,
		RecordType: alert.RecordType, Severity: alert.Severity, Tags: append([]string{}, alert.Tags...), MITRE: alert.MITRE, SrcIP: alert.SrcIP, DstIP: alert.DstIP,
		MatchedRecord: alert.MatchedRecord, RuleExpression: alert.RuleExpression, Threshold: alert.Threshold, ThresholdWindow: alert.ThresholdWindow,
		Kind: alertKind(alert)}
	if (alert.RecordType == "DeviceProfile" || alert.RecordType == "NC_DeviceProfile") && len(alert.MatchedRecord) <= 1<<20 {
		var profile struct{ MacAddr string }
		if json.Unmarshal([]byte(alert.MatchedRecord), &profile) == nil {
			response.DeviceMAC = profile.MacAddr
		}
	}
	if alert.TimestampBasis != "" {
		response.TimestampNs = strconv.FormatInt(alert.Timestamp, 10)
		response.DetectedAtNs = strconv.FormatInt(alert.DetectedAt, 10)
		response.TimestampBasis = alert.TimestampBasis
		response.RuleDigest = alert.RuleDigest
		response.MatchedRecordSHA256 = alert.MatchedRecordSHA256
	}
	if alert.Count > 0 {
		response.Count, response.FirstSeenNs, response.LastSeenNs = alert.Count, strconv.FormatInt(alert.FirstSeen, 10), strconv.FormatInt(alert.LastSeen, 10)
		response.AggregateKey, response.Examples = alert.AggregateKey, append([]string(nil), alert.Examples...)
	}
	if r := alert.Response; r != nil {
		response.Response = &AlertFirewallResponse{Kind: r.Kind, Target: r.Target, IP: r.IP, DurationSeconds: r.DurationSeconds, Rule: r.Rule}
	}
	response.AlertID = generateAlertID(response)
	if metadata := offlineAlertMetadata(alert.Notes); metadata != nil {
		response.GroupedEvaluation = metadata
		response.AlertID = metadata.EventID
	}
	return response
}

func offlineAlertMetadata(notes string) *rules.OfflineAlertMetadata {
	if len(notes) == 0 || len(notes) > 1<<20 {
		return nil
	}
	var envelope struct {
		Metadata *rules.OfflineAlertMetadata `json:"netcapOffline"`
	}
	if json.Unmarshal([]byte(notes), &envelope) != nil || envelope.Metadata == nil {
		return nil
	}
	m := envelope.Metadata
	id, err := hex.DecodeString(m.EventID)
	if err != nil || len(id) != 32 || m.Version != 1 || m.RunID == "" || m.RuleID == "" || m.Count < 2 || m.First > m.Last || len(m.Group) == 0 || len(m.Group) > 8 || len(m.Contributors) > 16 {
		return nil
	}
	for _, value := range m.Group {
		if !validOfflineGroupValue(value) {
			return nil
		}
	}
	return m
}

func validOfflineGroupValue(value any) bool {
	if _, ok := value.(string); ok {
		return true
	}
	tag, ok := value.(map[string]any)
	if !ok || len(tag) != 2 {
		return false
	}
	typ, typeOK := tag["type"].(string)
	decimal, valueOK := tag["value"].(string)
	if !typeOK || !valueOK {
		return false
	}
	bits := 0
	unsigned := false
	switch typ {
	case "int":
		bits = strconv.IntSize
	case "uint":
		bits, unsigned = strconv.IntSize, true
	case "int8":
		bits = 8
	case "int16":
		bits = 16
	case "int32":
		bits = 32
	case "int64":
		bits = 64
	case "uint8":
		bits, unsigned = 8, true
	case "uint16":
		bits, unsigned = 16, true
	case "uint32":
		bits, unsigned = 32, true
	case "uint64":
		bits, unsigned = 64, true
	default:
		return false
	}
	if unsigned {
		n, err := strconv.ParseUint(decimal, 10, bits)
		return err == nil && strconv.FormatUint(n, 10) == decimal
	}
	n, err := strconv.ParseInt(decimal, 10, bits)
	return err == nil && strconv.FormatInt(n, 10) == decimal
}

func writeAlertSSE(w http.ResponseWriter, event, cursor string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if cursor != "" {
		if _, err := fmt.Fprintf(w, "id: %s\n", cursor); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return err
	}
	return controller.Flush()
}

func (s *Server) handleAlertsStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	liveSource := q.Get("liveSource")
	var dir string
	if liveSource == "" {
		var ok bool
		if dir, ok = s.behaviorDirectory(w, r); !ok {
			return
		}
	} else if s.isServiceMode {
		http.Error(w, "live sources are local-mode only", http.StatusForbidden)
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	cursor := r.Header.Get("Last-Event-ID")
	if cursor == "" {
		cursor = q.Get("cursor")
	}
	if len(cursor) > 240 || liveSource == "" && len(cursor) > 160 {
		http.Error(w, "invalid alert cursor", http.StatusBadRequest)
		return
	}
	fromNow := q.Get("from") == "now" && cursor == ""
	var follow *livePartFollower
	if liveSource != "" {
		var status int
		var err error
		if follow, cursor, status, err = s.newLivePartFollower(liveSource, cursor, fromNow); err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		dir = follow.dir()
	}
	s.mu.Lock()
	if s.alertStreams >= 8 {
		s.mu.Unlock()
		http.Error(w, "alert stream limit reached", http.StatusTooManyRequests)
		return
	}
	s.alertStreams++
	shutdown := s.shutdownChan
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.alertStreams--; s.mu.Unlock() }()
	path := filepath.Join(dir, "Alert.ncap.gz")
	tail, err := openAlertTail(path, cursor, fromNow)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, rules.ErrAlertNotReady) {
		status := http.StatusInternalServerError
		if errors.Is(err, rules.ErrAlertCursor) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}
	if errors.Is(err, os.ErrNotExist) && cursor != "" {
		http.Error(w, "alert history is unavailable", http.StatusConflict)
		return
	}
	defer func() {
		if tail != nil {
			_ = tail.Close()
		}
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	connected := map[string]any{"pollMilliseconds": 50}
	if follow != nil {
		connected["part"], connected["partSessionId"] = follow.part.Part, follow.part.SessionID
	}
	if err := writeAlertSSE(w, "connected", "", connected); err != nil {
		return
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	finalPass := false
	for {
		if tail == nil {
			// An alert file that appears later is read from its start.
			tail, err = rules.OpenAlertTail(path, cursor)
			if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, rules.ErrAlertNotReady) {
				_ = writeAlertSSE(w, "gap", "", map[string]string{"error": err.Error()})
				return
			}
		}
		drained := tail == nil
		if tail != nil {
			for range 128 {
				select {
				case <-r.Context().Done():
					return
				case <-shutdown:
					return
				default:
				}
				event, err := tail.Next()
				if errors.Is(err, rules.ErrAlertNotReady) {
					drained = true
					break
				}
				if err != nil {
					_ = writeAlertSSE(w, "gap", "", map[string]string{"error": err.Error()})
					return
				}
				if err := writeAlertSSE(w, "alert", follow.cursor(event.Cursor), alertResponse(event.Alert)); err != nil {
					return
				}
			}
		}
		// A finished part is followed by its successor once fully read.
		if follow != nil && drained {
			if next := s.nextLivePart(follow); next != nil {
				// The part completed after this drain began; read it once more.
				if !finalPass {
					finalPass = true
					continue
				}
				finalPass = false
				if tail != nil {
					_ = tail.Close()
				}
				tail, cursor, follow.part = nil, "", *next
				path = filepath.Join(follow.dir(), "Alert.ncap.gz")
				if err := writeAlertSSE(w, "part", follow.cursor(""), map[string]any{"part": next.Part, "partSessionId": next.SessionID, "liveSession": next.LiveSession}); err != nil {
					return
				}
				continue
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-shutdown:
			return
		case <-poll.C:
		case <-heartbeat.C:
			if err := writeAlertSSE(w, "heartbeat", "", map[string]any{"at": time.Now().UnixMilli()}); err != nil {
				return
			}
		}
	}
}

// openAlertTail opens a tail; fromNow skips every complete alert already written.
func openAlertTail(path, cursor string, fromNow bool) (*rules.AlertTail, error) {
	tail, err := rules.OpenAlertTail(path, cursor)
	if err != nil || !fromNow {
		return tail, err
	}
	for {
		if _, err := tail.Next(); err != nil {
			if errors.Is(err, rules.ErrAlertNotReady) {
				return tail, nil
			}
			_ = tail.Close()
			return nil, err
		}
	}
}

// livePartFollower tracks the part of a continuous capture an alert stream reads.
type livePartFollower struct {
	session string
	part    ownedLiveCapture
}

func (f *livePartFollower) dir() string { return f.part.Output }

// cursor prefixes a tail cursor with the part's number and ID:
// "p<N>.<partId>:<tail cursor>". Without a follower it is the tail cursor.
func (f *livePartFollower) cursor(inner string) string {
	if f == nil {
		return inner
	}
	return fmt.Sprintf("p%d.%s:%s", f.part.Part, f.part.SessionID, inner)
}

// newLivePartFollower resolves where a stream starts: the cursor's part, the
// running part for from=now, else the oldest retained part.
func (s *Server) newLivePartFollower(id, cursor string, fromNow bool) (*livePartFollower, string, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session := s.liveSessions[id]
	if session == nil || len(session.Parts) == 0 {
		return nil, "", http.StatusNotFound, fmt.Errorf("unknown live source")
	}
	follow := &livePartFollower{session: id}
	if cursor != "" {
		prefix, inner, ok := strings.Cut(cursor, ":")
		_, partID, dotted := strings.Cut(prefix, ".")
		if !ok || !dotted || !strings.HasPrefix(prefix, "p") || len(inner) > 160 {
			return nil, "", http.StatusBadRequest, fmt.Errorf("invalid live alert cursor")
		}
		for _, part := range session.Parts {
			if part.SessionID == partID {
				follow.part = *part
				return follow, inner, 0, nil
			}
		}
		return nil, "", http.StatusConflict, fmt.Errorf("alert history is unavailable: the part was deleted")
	}
	follow.part = *session.Parts[0]
	if fromNow {
		follow.part = *session.Parts[len(session.Parts)-1]
	}
	return follow, "", 0, nil
}

// nextLivePart returns the part after the followed one once that part is
// complete, skipping parts deleted meanwhile.
func (s *Server) nextLivePart(f *livePartFollower) *ownedLiveCapture {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session := s.liveSessions[f.session]
	if session == nil {
		return nil
	}
	for _, part := range session.Parts {
		if part.SessionID == f.part.SessionID && !part.Completed {
			return nil
		}
		if part.Part > f.part.Part {
			copied := *part
			return &copied
		}
	}
	return nil
}
