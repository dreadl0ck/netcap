package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/rules"
)

// SetAuditFinalizer registers file-level analysis after all audit writers close.
func (c *Collector) SetAuditFinalizer(finalize func(string) (int, error)) {
	c.config.FinalizeAudit = finalize
}

const alertStoreName = "Alert.ncap.gz"

func countAlertStore(directory string) (int64, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	file, _, err := artifactio.OpenInRoot(root, alertStoreName)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return rules.CountAlerts(context.Background(), file)
}

// recordFinalizedAlerts seals the Alert stage from the store itself: decoder,
// network, inline, replayed and preserved alerts all share one file.
func (c *Collector) recordFinalizedAlerts(n int) {
	atomic.AddInt64(&c.alertCount, int64(n))
	if c.captureEvidence == nil || c.config.DecoderConfig.Null || c.config.DecoderConfig.CSV || c.config.DecoderConfig.JSON {
		return
	}
	count, err := countAlertStore(c.outputDir())
	if errors.Is(err, os.ErrNotExist) {
		return // no local Alert track, e.g. outbox-only rule output
	}
	if err != nil {
		c.captureEvidenceError = errors.Join(c.captureEvidenceError, fmt.Errorf("count sealed alerts: %w", err))
		return
	}
	files := []evidence.SealedAuditFile{{Name: alertStoreName}}
	for i := range c.auditStages {
		if stage := &c.auditStages[i]; stage.Type == "Alert" {
			if stage.State == "sealed" {
				stage.Records, stage.Files = count, files
			}
			return
		}
	}
	c.auditStages = append(c.auditStages, evidence.AuditStage{Type: "Alert", Stage: "aggregate", State: "sealed", Coverage: "complete", Records: count, Files: files})
}
