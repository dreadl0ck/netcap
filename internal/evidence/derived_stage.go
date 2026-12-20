package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/dreadl0ck/netcap/internal/artifactio"
)

// DerivedStage brackets a controlled post-capture producer. Each generation is
// immutable; replacing it invalidates cursors bound to the previous generation.
type DerivedStage struct {
	directory, typ string
	manifest       CaptureManifest
	snapshot       AuditStages
	wasReady       bool
}

func readDerivedJSON(root *os.Root, name string, value any) error {
	f, info, err := artifactio.OpenInRoot(root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	limit := int64(1 << 20)
	if name == "capture-manifest.json" {
		limit = 4 << 20
	}
	if info.Size() > limit {
		return fmt.Errorf("derived metadata exceeds %d bytes", limit)
	}
	return json.NewDecoder(io.LimitReader(f, limit)).Decode(value)
}

func BeginDerivedStage(directory, typ string) (*DerivedStage, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	d := &DerivedStage{directory: directory, typ: typ}
	if err = readDerivedJSON(root, "capture-manifest.json", &d.manifest); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if d.manifest.AuditStagesGeneration == "" {
		return nil, nil
	} // legacy captures
	if !validAuditType(typ) || d.manifest.Version != 1 || d.manifest.RunID == "" || d.manifest.Status == "running" || d.manifest.Status == "error" {
		return nil, fmt.Errorf("derived producer requires a finalized capture")
	}
	if err = readDerivedJSON(root, AuditStagesFile, &d.snapshot); err != nil {
		return nil, err
	}
	actual, err := auditStageGeneration(d.snapshot)
	if err != nil || !validAuditStagesVersion(d.snapshot) || d.snapshot.RunID != d.manifest.RunID || actual != d.snapshot.Generation || actual != d.manifest.AuditStagesGeneration {
		return nil, fmt.Errorf("derived stage lineage changed")
	}
	if info, err := root.Lstat(AuditReadyFile); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("invalid audit-ready entry")
		}
		d.wasReady = true
		if err = root.Remove(AuditReadyFile); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return d, nil
}

func writeDerivedJSON(root *os.Root, name string, value any) error {
	tmp := ".derived-" + name + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	err = json.NewEncoder(f).Encode(value)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}

// Finish runs after the producer closes its writer and seals every output file
// of the type. Other stages and manifest properties remain intact; readers
// reject the brief cross-file transition. A stage that failed during capture
// stays failed: appended records cannot restore what its writer lost.
func (d *DerivedStage) Finish(records int64) error {
	if d == nil {
		return nil
	}
	root, err := os.OpenRoot(d.directory)
	if err != nil {
		return err
	}
	defer root.Close()
	var current CaptureManifest
	if err = readDerivedJSON(root, "capture-manifest.json", &current); err != nil {
		return err
	}
	if current.RunID != d.manifest.RunID || current.AuditStagesGeneration != d.manifest.AuditStagesGeneration {
		return fmt.Errorf("derived stage lineage changed")
	}
	index := slices.IndexFunc(d.snapshot.Stages, func(s AuditStage) bool { return s.Type == d.typ })
	stage := AuditStage{Type: d.typ, Stage: "aggregate", State: "sealed", Coverage: "complete", Records: records, Files: []SealedAuditFile{}}
	if index >= 0 {
		old := d.snapshot.Stages[index]
		if old.State != "sealed" {
			return d.restoreReady(root, current)
		}
		stage.Stage, stage.Coverage, stage.Reason = old.Stage, old.Coverage, old.Reason
	}
	if stage.Coverage != "partial" && (current.Status == "partial" || current.CoverageError != "") {
		stage.Coverage = "partial"
		stage.Reason = "derived from partial capture output"
	}
	for _, name := range auditFileCandidates(d.typ) {
		if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		seal, err := auditFileSeal(context.Background(), root, name, nil, nil)
		if err != nil {
			return err
		}
		stage.Files = append(stage.Files, seal)
	}
	if records < 0 || records > 0 && len(stage.Files) == 0 {
		return fmt.Errorf("nonempty derived stage lacks an audit file")
	}
	if index < 0 {
		d.snapshot.Stages = append(d.snapshot.Stages, stage)
	} else {
		d.snapshot.Stages[index] = stage
	}
	slices.SortFunc(d.snapshot.Stages, func(a, b AuditStage) int { return strings.Compare(a.Type, b.Type) })
	d.snapshot.Generation, err = auditStageGeneration(d.snapshot)
	if err != nil {
		return err
	}
	var manifest map[string]json.RawMessage
	if err = readDerivedJSON(root, "capture-manifest.json", &manifest); err != nil {
		return err
	}
	manifest["auditStagesGeneration"], _ = json.Marshal(d.snapshot.Generation)
	if err = writeDerivedJSON(root, AuditStagesFile, d.snapshot); err != nil {
		return err
	}
	if err = writeDerivedJSON(root, "capture-manifest.json", manifest); err != nil {
		return err
	}
	return d.restoreReady(root, current)
}

func (d *DerivedStage) restoreReady(root *os.Root, current CaptureManifest) error {
	if d.wasReady && current.Status == "done" && current.Error == "" && current.CoverageError == "" {
		return writeDerivedJSON(root, AuditReadyFile, struct {
			Version int    `json:"version"`
			RunID   string `json:"runId"`
		}{1, current.RunID})
	}
	return nil
}
