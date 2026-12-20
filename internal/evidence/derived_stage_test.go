package evidence

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDerivedAlertStagePublishesNewGeneration(t *testing.T) {
	for _, partial := range []bool{false, true} {
		dir := t.TempDir()
		capture, err := NewCapture(context.Background(), dir, CaptureConfig{Kind: "live", Source: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		status, coverage := "done", "complete"
		if partial {
			status, coverage = "partial", "partial"
		}
		if err = capture.Close(status, 0, 0, nil); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "Alert.ncap")
		if err = os.WriteFile(path, []byte("network alert"), 0600); err != nil {
			t.Fatal(err)
		}
		if err = capture.SealAuditStages([]AuditStage{{Type: "Alert", Stage: "aggregate", State: "sealed", Coverage: coverage, Records: 1, Files: []SealedAuditFile{{Name: "Alert.ncap"}}}}, nil); err != nil {
			t.Fatal(err)
		}
		_, before, err := ReadAuditStage(dir, capture.RunID(), "Alert", "")
		if err != nil {
			t.Fatal(err)
		}
		if !partial {
			if err = capture.MarkAuditOutputReady(); err != nil {
				t.Fatal(err)
			}
		}
		manifestPath := filepath.Join(dir, "capture-manifest.json")
		wire, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		var original map[string]json.RawMessage
		if err = json.Unmarshal(wire, &original); err != nil {
			t.Fatal(err)
		}
		original["futureField"], _ = json.Marshal(strings.Repeat("x", 1100<<10))
		wire, _ = json.Marshal(original)
		if err = os.WriteFile(manifestPath, wire, 0600); err != nil {
			t.Fatal(err)
		}
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(filepath.Join(dir, AuditReadyFile)); !os.IsNotExist(err) {
			t.Fatal("ready marker remained during derived writes")
		}
		if err = os.WriteFile(path, []byte("network alert plus rule alert"), 0600); err != nil {
			t.Fatal(err)
		}
		if err = stage.Finish(2); err != nil {
			t.Fatal(err)
		}
		updated, after, err := ReadAuditStage(dir, capture.RunID(), "Alert", "")
		if err != nil || updated.Records != 2 || updated.Coverage != coverage || before.Generation == after.Generation {
			t.Fatal(updated, after, err)
		}
		if _, _, err = ReadAuditStage(dir, capture.RunID(), "Alert", before.Generation); err == nil {
			t.Fatal("stale stage generation remained usable")
		}
		_, err = os.Stat(filepath.Join(dir, AuditReadyFile))
		if partial && !os.IsNotExist(err) || !partial && err != nil {
			t.Fatal("derived stage awarded incorrect readiness", partial, err)
		}
		var manifest CaptureManifest
		wire, err = os.ReadFile(filepath.Join(dir, "capture-manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(wire, &manifest); err != nil || manifest.RunID != capture.RunID() || manifest.AuditStagesGeneration != after.Generation {
			t.Fatal(manifest, err)
		}
		var preserved map[string]json.RawMessage
		if err = json.Unmarshal(wire, &preserved); err != nil || string(preserved["futureField"]) != string(original["futureField"]) {
			t.Fatal("manifest extension lost", err)
		}
	}
}

func derivedFixture(t *testing.T, stages []AuditStage, files ...string) (*Capture, string) {
	t.Helper()
	dir := t.TempDir()
	capture, err := NewCapture(context.Background(), dir, CaptureConfig{Kind: "live", Source: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err = capture.Close("done", 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = capture.SealAuditStages(stages, nil); err != nil {
		t.Fatal(err)
	}
	if err = capture.MarkAuditOutputReady(); err != nil {
		t.Fatal(err)
	}
	return capture, dir
}

func TestDerivedStageControls(t *testing.T) {
	t.Run("new stage seals every output of the type", func(t *testing.T) {
		capture, dir := derivedFixture(t, []AuditStage{{Type: "UDP", Stage: "packet", State: "sealed", Coverage: "complete"}})
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"Alert.ncap.gz", "Alert.json"} {
			if err = os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err = stage.Finish(3); err != nil {
			t.Fatal(err)
		}
		sealed, _, err := ReadAuditStage(dir, capture.RunID(), "Alert", "")
		if err != nil || sealed.Records != 3 || len(sealed.Files) != 2 || sealed.Stage != "aggregate" {
			t.Fatal(sealed, err)
		}
		if _, _, err = ReadAuditStage(dir, capture.RunID(), "UDP", ""); err != nil {
			t.Fatal("unrelated stage lost", err)
		}
		if _, err = os.Stat(filepath.Join(dir, AuditReadyFile)); err != nil {
			t.Fatal("ready marker was not restored", err)
		}
	})
	t.Run("failed stage is never resealed", func(t *testing.T) {
		capture, dir := derivedFixture(t, []AuditStage{{Type: "Alert", Stage: "application", State: "failed", Coverage: "partial", Reason: "writer failed"}})
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "Alert.ncap.gz"), []byte("rule alert"), 0600); err != nil {
			t.Fatal(err)
		}
		if err = stage.Finish(1); err != nil {
			t.Fatal(err)
		}
		if _, _, err = ReadAuditStage(dir, capture.RunID(), "Alert", ""); err == nil {
			t.Fatal("failed capture-time stage became readable")
		}
	})
	t.Run("partial prior stage keeps its class and reason", func(t *testing.T) {
		capture, dir := derivedFixture(t, []AuditStage{{Type: "Alert", Stage: "application", State: "sealed", Coverage: "partial", Reason: "reassembly gap", Records: 1, Files: []SealedAuditFile{{Name: "Alert.ncap.gz"}}}}, "Alert.ncap.gz")
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil {
			t.Fatal(err)
		}
		if err = stage.Finish(1); err != nil {
			t.Fatal(err)
		}
		sealed, _, err := ReadAuditStage(dir, capture.RunID(), "Alert", "")
		if err != nil || sealed.Stage != "application" || sealed.Coverage != "partial" || sealed.Reason != "reassembly gap" {
			t.Fatal(sealed, err)
		}
	})
	t.Run("lineage change is rejected and leaves output unready", func(t *testing.T) {
		_, dir := derivedFixture(t, []AuditStage{{Type: "UDP", Stage: "packet", State: "sealed", Coverage: "complete"}})
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "capture-manifest.json")
		var manifest map[string]json.RawMessage
		wire, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(wire, &manifest) != nil {
			t.Fatal(err)
		}
		manifest["auditStagesGeneration"], _ = json.Marshal(strings.Repeat("0", 64))
		wire, _ = json.Marshal(manifest)
		if err = os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		if err = stage.Finish(0); err == nil {
			t.Fatal("changed lineage was accepted")
		}
		if _, err = os.Stat(filepath.Join(dir, AuditReadyFile)); !os.IsNotExist(err) {
			t.Fatal("rejected derived stage restored readiness", err)
		}
	})
	t.Run("legacy capture without stages is left alone", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "capture-manifest.json"), []byte(`{"version":1,"runId":"legacy","status":"done"}`), 0600); err != nil {
			t.Fatal(err)
		}
		stage, err := BeginDerivedStage(dir, "Alert")
		if err != nil || stage != nil || stage.Finish(1) != nil {
			t.Fatal("legacy capture gained a derived stage", stage, err)
		}
		if _, err = os.Stat(filepath.Join(dir, AuditStagesFile)); !os.IsNotExist(err) {
			t.Fatal("legacy capture gained a stage inventory", err)
		}
	})
	t.Run("running capture is refused", func(t *testing.T) {
		dir := t.TempDir()
		capture, err := NewCapture(context.Background(), dir, CaptureConfig{Kind: "live", Source: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		defer capture.Close("done", 0, 0, nil)
		path := filepath.Join(dir, "capture-manifest.json")
		var manifest map[string]json.RawMessage
		wire, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(wire, &manifest) != nil {
			t.Fatal(err)
		}
		manifest["auditStagesGeneration"], _ = json.Marshal(strings.Repeat("0", 64))
		wire, _ = json.Marshal(manifest)
		if err = os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = BeginDerivedStage(dir, "Alert"); err == nil {
			t.Fatal("derived producer accepted a running capture")
		}
	})
}
