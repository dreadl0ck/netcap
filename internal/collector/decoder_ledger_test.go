package collector

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

func TestAuditStagesListDecoderCapabilities(t *testing.T) {
	_, input := newBookCapture(t)
	out := t.TempDir()
	cfg := ultimateCaptureConfig(out, 1, 0)
	cfg.CaptureEvidence = true
	if err := New(cfg).CollectPcap(input); err != nil {
		t.Fatal(err)
	}
	stages := bookJSON[evidence.AuditStages](t, filepath.Join(out, evidence.AuditStagesFile))
	if stages.Version != 2 || len(stages.Decoders) != len(decoderutils.AllDecoderNames) {
		t.Fatalf("version %d, %d of %d decoders", stages.Version, len(stages.Decoders), len(decoderutils.AllDecoderNames))
	}
	if !slices.IsSortedFunc(stages.Decoders, func(a, b evidence.DecoderCapability) int { return strings.Compare(a.Name, b.Name) }) {
		t.Fatal("decoder ledger is not sorted")
	}
	byName := map[string]evidence.DecoderCapability{}
	for _, d := range stages.Decoders {
		byName[d.Name] = d
		if d.InitError != "" {
			t.Logf("%s ran after a failed init: %s", d.Name, d.InitError)
		}
	}
	if d := byName["Connection"]; !d.Enabled || !d.Initialized && d.InitError == "" {
		t.Fatalf("Connection %+v", d)
	}
	if d := byName["Software"]; d.Enabled || d.Initialized {
		t.Fatalf("excluded Software %+v", d)
	}
	for _, stage := range stages.Stages {
		if stage.Type == "Connection" && (stage.Writes == nil || stage.Writes.Accepted != stage.Records || stage.Coverage != "complete") {
			t.Fatalf("Connection writes %+v records %d coverage %s", stage.Writes, stage.Records, stage.Coverage)
		}
	}
	manifest := bookJSON[evidence.CaptureManifest](t, filepath.Join(out, "capture-manifest.json"))
	if _, _, err := evidence.ReadAuditStage(out, manifest.RunID, "Connection", manifest.AuditStagesGeneration); err != nil {
		t.Fatal(err)
	}
}

type initFailedDecoder struct{ core.DecoderAPI }

func (initFailedDecoder) GetType() types.Type                { return types.Type_NC_Connection }
func (initFailedDecoder) GetName() string                    { return "Connection" }
func (initFailedDecoder) NumRecords() int64                  { return 0 }
func (initFailedDecoder) GetWriter() netio.AuditRecordWriter { return nil }

// IgnoreDecoderInitErrors keeps a decoder running after PostInit fails; its
// stage must not claim complete coverage.
func TestDecoderInitFailureMarksStagePartial(t *testing.T) {
	failures := &config.DecoderInitFailures{}
	failures.Record("Connection", errors.New("missing database"))
	failures.Record("Connection", errors.New("second error"))
	c := &Collector{config: &Config{DecoderConfig: &config.Config{InitFailures: failures}}}
	c.collectAuditStages([]core.DecoderAPI{initFailedDecoder{}}, []auditClosedWriter{{}}, nil)
	if len(c.auditStages) != 1 || c.auditStages[0].Coverage != "partial" || !strings.Contains(c.auditStages[0].Reason, "missing database") {
		t.Fatalf("stages %+v", c.auditStages)
	}
	for _, d := range c.decoderLedger {
		if d.Name == "Connection" {
			if !d.Enabled || d.Initialized || d.InitError != "missing database" {
				t.Fatalf("ledger %+v", d)
			}
			return
		}
	}
	t.Fatal("Connection missing from ledger")
}

type accountedDecoder struct {
	initFailedDecoder
	records int64
	writer  netio.AuditRecordWriter
}

func (d accountedDecoder) NumRecords() int64                  { return d.records }
func (d accountedDecoder) GetWriter() netio.AuditRecordWriter { return d.writer }

type fixedAccounting struct {
	netio.AuditRecordWriter
	writes netio.WriteAccounting
}

func (w fixedAccounting) WriteAccounting() (netio.WriteAccounting, bool) { return w.writes, true }

func TestWriteAccountingMarksLossPartial(t *testing.T) {
	for name, tc := range map[string]struct {
		records int64
		writes  netio.WriteAccounting
		reason  string
	}{
		"dropped":    {1, netio.WriteAccounting{Attempted: 2, Accepted: 1, Dropped: 1}, "dropped"},
		"unbalanced": {3, netio.WriteAccounting{Attempted: 2, Accepted: 2}, "accepted 2"},
	} {
		c := &Collector{config: &Config{DecoderConfig: &config.Config{}}}
		c.collectAuditStages([]core.DecoderAPI{accountedDecoder{records: tc.records, writer: fixedAccounting{writes: tc.writes}}}, []auditClosedWriter{{name: "Connection.ncap.gz", size: 1}}, nil)
		stage := c.auditStages[0]
		if stage.Coverage != "partial" || !strings.Contains(stage.Reason, tc.reason) || stage.Writes.Attempted != tc.writes.Attempted {
			t.Fatalf("%s: %+v", name, stage)
		}
	}
}
