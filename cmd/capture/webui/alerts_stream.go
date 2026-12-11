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
	dir, ok := s.behaviorDirectory(w, r)
	if !ok {
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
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
	cursor := r.Header.Get("Last-Event-ID")
	if cursor == "" {
		cursor = r.URL.Query().Get("cursor")
	}
	if len(cursor) > 160 {
		http.Error(w, "invalid alert cursor", http.StatusBadRequest)
		return
	}
	path := filepath.Join(dir, "Alert.ncap.gz")
	tail, err := rules.OpenAlertTail(path, cursor)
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
	if err := writeAlertSSE(w, "connected", "", map[string]any{"pollMilliseconds": 50}); err != nil {
		return
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		if tail == nil {
			tail, err = rules.OpenAlertTail(path, cursor)
			if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, rules.ErrAlertNotReady) {
				_ = writeAlertSSE(w, "gap", "", map[string]string{"error": err.Error()})
				return
			}
		}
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
					break
				}
				if err != nil {
					_ = writeAlertSSE(w, "gap", "", map[string]string{"error": err.Error()})
					return
				}
				if err := writeAlertSSE(w, "alert", event.Cursor, alertResponse(event.Alert)); err != nil {
					return
				}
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
