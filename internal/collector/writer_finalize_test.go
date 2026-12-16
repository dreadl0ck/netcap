package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

func TestArtifactCoverageDoesNotUnsealPacketAudits(t *testing.T) {
	out := t.TempDir()
	capture, err := evidence.NewCapture(context.Background(), out, evidence.CaptureConfig{Kind: "live"})
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{captureEvidence: capture, captureComplete: true, artifactAnalysisError: errors.New("artifact analysis incomplete")}
	c.auditStages = []evidence.AuditStage{
		{Type: "UDP", Stage: "packet", State: "sealed", Coverage: "complete"},
		{Type: "File", Stage: "application", State: "sealed", Coverage: "complete"},
	}
	c.finalizeCaptureEvidence()
	if err := c.sealAuditStages(); err != nil {
		t.Fatal(err)
	}
	manifest := bookJSON[evidence.CaptureManifest](t, filepath.Join(out, "capture-manifest.json"))
	if manifest.Status != "partial" || manifest.CoverageError != "artifact analysis incomplete" || manifest.Error != "" {
		t.Fatal(manifest)
	}
	if err := capture.MarkAuditOutputReady(); err == nil {
		t.Fatal("artifact loss allowed full readiness")
	}
	stage, _, err := evidence.ReadAuditStage(out, manifest.RunID, "UDP", manifest.AuditStagesGeneration)
	if err != nil || stage.Coverage != "complete" {
		t.Fatal(stage, err)
	}
	if _, _, err := evidence.ReadAuditStage(out, manifest.RunID, "File", manifest.AuditStagesGeneration); err == nil {
		t.Fatal("unavailable artifact stage was readable")
	}
}

type captureCloseFailureWriter struct {
	netio.AuditRecordWriter
	closed  atomic.Bool
	failure error
}

func (w *captureCloseFailureWriter) Close(n int64) (string, int64) {
	name, size := w.AuditRecordWriter.Close(n)
	w.closed.Store(true)
	return name, size
}
func (w *captureCloseFailureWriter) Error() error {
	if w.closed.Load() {
		return w.failure
	}
	return nil
}

type snapshotFlushFailure struct {
	netio.AuditRecordWriter
	failure error
}

func (w snapshotFlushFailure) Flush() error { return w.failure }

func TestPeriodicConnectionFailurePreventsReadiness(t *testing.T) {
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.CaptureEvidence = true
	cfg.DecoderConfig.IncludeDecoders = "Connection"
	c := New(cfg)
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	failure := errors.New("snapshot flush failed")
	for _, d := range c.packetDecoders {
		if d.GetType() == types.Type_NC_Connection {
			d.SetWriter(snapshotFlushFailure{d.GetWriter(), failure})
		}
	}
	c.flushAllDecoders()
	if c.runCtx.Err() == nil {
		t.Fatal("capture still running after failed checkpoint")
	}
	c.Stop()
	if !errors.Is(c.captureEvidenceError, failure) {
		t.Fatalf("lost flush error: %v", c.captureEvidenceError)
	}
	manifest := bookJSON[evidence.CaptureManifest](t, filepath.Join(out, "capture-manifest.json"))
	if manifest.Status != "error" || manifest.Error == "" {
		t.Fatalf("status=%s error=%q", manifest.Status, manifest.Error)
	}
	if _, err := os.Stat(filepath.Join(out, evidence.AuditReadyFile)); !os.IsNotExist(err) {
		t.Fatal("published failed snapshot", err)
	}
}

func TestWriterFinalizationFailurePreventsReadiness(t *testing.T) {
	_, input := newBookCapture(t)
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.CaptureEvidence = true
	cfg.DecoderConfig.IncludeDecoders = "UDP"
	c := New(cfg)
	c.captureKind, c.captureSource = "file", input
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("audit finalization negative control")
	installed := false
	for _, group := range c.goPacketDecoders {
		for _, decoder := range group {
			if decoder.GetType() == types.Type_NC_UDP {
				decoder.SetWriter(&captureCloseFailureWriter{AuditRecordWriter: decoder.GetWriter(), failure: failure})
				installed = true
			}
		}
	}
	if !installed {
		c.Stop()
		t.Fatal("writer control was not installed")
	}
	err := c.CollectPcap(input)
	if !errors.Is(err, failure) {
		t.Fatal("collector discarded writer finalization failure", err)
	}
	manifest := bookJSON[evidence.CaptureManifest](t, filepath.Join(out, "capture-manifest.json"))
	if manifest.Status != "error" || manifest.Error == "" {
		t.Fatal("failed writer became a successful capture", manifest.Status, manifest.Error)
	}
	if _, err := os.Stat(filepath.Join(out, evidence.AuditReadyFile)); !os.IsNotExist(err) {
		t.Fatal("failed writer published readiness", err)
	}
}

func TestAuditFinalizerFailurePreventsReadiness(t *testing.T) {
	_, input := newBookCapture(t)
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.CaptureEvidence = true
	failure := errors.New("finalized rule replay failed")
	c := New(cfg)
	c.SetAuditFinalizer(func(dir string) (int, error) {
		if dir != out {
			t.Fatalf("finalized wrong output %q", dir)
		}
		return 0, failure
	})
	if err := c.CollectPcap(input); !errors.Is(err, failure) {
		t.Fatalf("replay failure lost: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, evidence.AuditReadyFile)); !os.IsNotExist(err) {
		t.Fatal("failed replay published ready output", err)
	}
}

func appendFixtureAlerts(t *testing.T, dir string, n int) {
	t.Helper()
	writer, err := rules.NewFileAlertWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := writer.WriteAlert(&types.Alert{RuleName: "fixture", Timestamp: int64(i + 1)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

// The sealed count comes from the shared store, so decoder, network, replayed
// and preserved alerts are all included whatever the in-memory counters saw.
func TestFinalizedAlertStageIncludesNetworkAndRuleAlerts(t *testing.T) {
	for _, n := range []int{0, 66} {
		dir := t.TempDir()
		capture, err := evidence.NewCapture(context.Background(), dir, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		appendFixtureAlerts(t, dir, 2+7) // decoder plus network-detection alerts
		appendFixtureAlerts(t, dir, n)   // finalized rule replay
		cfg := ultimateCaptureConfig(dir, 1, 0)
		c := &Collector{config: &cfg, captureEvidence: capture, captureComplete: true, alertCount: 7, auditStages: []evidence.AuditStage{{Type: "Alert", Stage: "aggregate", State: "sealed", Coverage: "complete", Records: 2, Files: []evidence.SealedAuditFile{{Name: "Alert.ncap.gz"}}}}}
		c.recordFinalizedAlerts(n)
		if got := atomic.LoadInt64(&c.alertCount); got != int64(7+n) {
			t.Fatalf("alert counter %d, want %d", got, 7+n)
		}
		c.finalizeCaptureEvidence()
		if err := c.sealAuditStages(); err != nil || c.captureEvidenceError != nil {
			t.Fatal(err, c.captureEvidenceError)
		}
		stage, _, err := evidence.ReadAuditStage(dir, capture.RunID(), "Alert", "")
		if err != nil || stage.Records != int64(9+n) {
			t.Fatalf("sealed %d alerts, want %d: %v", stage.Records, 9+n, err)
		}
	}
}

func TestFinalizedAlertStageControls(t *testing.T) {
	dir := t.TempDir()
	capture, err := evidence.NewCapture(context.Background(), dir, evidence.CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := ultimateCaptureConfig(dir, 1, 0)
	c := &Collector{config: &cfg, captureEvidence: capture, alertCount: 3}
	c.recordFinalizedAlerts(2)
	if len(c.auditStages) != 0 || c.captureEvidenceError != nil {
		t.Fatal("outbox-only alerts produced a local Alert stage", c.auditStages, c.captureEvidenceError)
	}
	appendFixtureAlerts(t, dir, 4)
	failed := evidence.AuditStage{Type: "Alert", Stage: "aggregate", State: "failed", Coverage: "partial", Reason: "writer failed", Records: 1}
	c.auditStages = []evidence.AuditStage{failed}
	c.recordFinalizedAlerts(1)
	if c.auditStages[0].State != "failed" || c.auditStages[0].Records != 1 || len(c.auditStages[0].Files) != 0 {
		t.Fatal("failed Alert stage was resealed", c.auditStages[0])
	}
	if err := os.WriteFile(filepath.Join(dir, "Alert.ncap.gz"), []byte("not gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	c.auditStages = nil
	c.recordFinalizedAlerts(0)
	if len(c.auditStages) != 0 || c.captureEvidenceError == nil {
		t.Fatal("invalid Alert store was sealed", c.auditStages)
	}
}
