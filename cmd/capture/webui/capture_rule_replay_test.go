package webui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type replayCaptureWriter struct{ rows []*types.Alert }

func (w *replayCaptureWriter) WriteAlert(a *types.Alert) error {
	w.rows = append(w.rows, a)
	return nil
}
func (*replayCaptureWriter) Close() error { return nil }

func TestFinalizedCaptureRulesIgnoreWorkerWriteOrder(t *testing.T) {
	pack := &rules.Config{Rules: []*rules.Rule{{Name: "window", Type: "HTTP", Expression: "Method == \"GET\"", Severity: "medium", Enabled: true}}}
	var baseline []string
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
		dir := t.TempDir()
		var records []proto.Message
		for _, n := range order {
			records = append(records, &types.HTTP{Timestamp: time.Unix(1700000000, 0).Add(time.Duration(n) * 6 * time.Minute).UnixNano(), Method: "GET", SrcIP: "10.0.0.2", DstIP: "93.184.216.34", URL: "/fixture"})
		}
		writeTimelineAuditFile(t, dir, "HTTP", types.Type_NC_HTTP, records)
		w := &replayCaptureWriter{}
		if n, err := ReplayCaptureRules(dir, pack, nil, w); err != nil || n != 4 {
			t.Fatalf("got %d %v", n, err)
		}
		var got []string
		for _, a := range w.rows {
			a.DetectedAt = 0
			wire, _ := json.Marshal(a)
			got = append(got, string(wire))
		}
		if baseline == nil {
			baseline = got
		} else if !slices.Equal(baseline, got) {
			t.Fatal("write order changed finalized alerts")
		}
	}
}

// Service post-analysis appends to a sealed Alert track; the stage must be
// republished with the stored count or stage-bound readers see a stale seal.
func TestPostCaptureRulesRepublishAlertStage(t *testing.T) {
	dir := t.TempDir()
	capture, err := evidence.NewCapture(context.Background(), dir, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err = capture.Close("done", 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0)
	writeTimelineAuditFile(t, dir, "HTTP", types.Type_NC_HTTP, []proto.Message{
		&types.HTTP{Timestamp: base.UnixNano(), Method: "GET", SrcIP: "10.0.0.2", DstIP: "93.184.216.34"},
		&types.HTTP{Timestamp: base.Add(10 * time.Minute).UnixNano(), Method: "GET", SrcIP: "10.0.0.2", DstIP: "93.184.216.34"},
	})
	network, err := rules.NewFileAlertWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = network.WriteAlert(&types.Alert{RuleName: "network", Timestamp: base.UnixNano()}); err != nil {
		t.Fatal(err)
	}
	if err = network.Close(); err != nil {
		t.Fatal(err)
	}
	if err = capture.SealAuditStages([]evidence.AuditStage{
		{Type: "Alert", Stage: "aggregate", State: "sealed", Coverage: "complete", Records: 1, Files: []evidence.SealedAuditFile{{Name: "Alert.ncap.gz"}}},
		{Type: "HTTP", Stage: "application", State: "sealed", Coverage: "complete", Records: 2, Files: []evidence.SealedAuditFile{{Name: "HTTP.ncap.gz"}}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err = capture.MarkAuditOutputReady(); err != nil {
		t.Fatal(err)
	}
	_, before, err := evidence.ReadAuditStage(dir, capture.RunID(), "Alert", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{shutdownChan: make(chan struct{})}
	pack := &rules.Config{Rules: []*rules.Rule{{Name: "get", Type: "HTTP", Expression: "Method == \"GET\"", Severity: "medium", Enabled: true}}}
	if err = s.executeRulesForJob(&AnalysisJob{OutputDir: dir, SessionID: "fixture", settings: &jobSettings{Rules: pack}}); err != nil {
		t.Fatal(err)
	}
	stored, err := scanRuleAudit(dir, "Alert", nil, nil, func(types.AuditRecord) error { return nil })
	if err != nil || stored != 3 {
		t.Fatalf("stored %d alerts, want network plus two rule alerts: %v", stored, err)
	}
	stage, after, err := evidence.ReadAuditStage(dir, capture.RunID(), "Alert", "")
	if err != nil || stage.Records != int64(stored) || after.Generation == before.Generation {
		t.Fatal("Alert stage was not republished", stage, err)
	}
	if _, err = os.Stat(filepath.Join(dir, evidence.AuditReadyFile)); err != nil {
		t.Fatal("ready marker was not restored", err)
	}
}
