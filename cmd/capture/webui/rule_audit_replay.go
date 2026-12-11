package webui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/auditname"
	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

var errRuleAuditChanged = errors.New("rule audit changed during replay")

const maxRuleAuditFrameBytes = 16 << 20

func ruleReplayCanceled(stop, shutdown <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	case <-shutdown:
		return true
	default:
		return false
	}
}

type analysisStopReader struct {
	input          io.Reader
	stop, shutdown <-chan struct{}
}

func (r analysisStopReader) Read(p []byte) (int, error) {
	if ruleReplayCanceled(r.stop, r.shutdown) {
		return 0, errAnalysisStopping
	}
	return r.input.Read(p[:min(len(p), 64<<10)])
}

func scanRuleAudit(dir, auditType string, stop, shutdown <-chan struct{}, visit func(types.AuditRecord) error) (int, error) {
	if ruleReplayCanceled(stop, shutdown) {
		return 0, errAnalysisStopping
	}
	auditType = strings.TrimPrefix(auditType, "NC_")
	want, ok := types.Type_value["NC_"+auditType]
	if !ok {
		return 0, fmt.Errorf("unknown audit type: %s", auditType)
	}
	var (
		name   string
		f      *os.File
		opened os.FileInfo
		err    = error(os.ErrNotExist)
	)
	for _, name = range auditname.Candidates(auditType) {
		if f, opened, err = artifactio.Open(dir, name); !errors.Is(err, os.ErrNotExist) {
			break
		}
	}
	compressed := strings.HasSuffix(name, ".gz")
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open %s audit: %w", auditType, err)
	}
	reader, err := auditRecordReaderFromInput(f, io.NewSectionReader(f, 0, opened.Size()), compressed, func(input io.Reader) io.Reader {
		return analysisStopReader{input, stop, shutdown}
	})
	if err != nil {
		return 0, fmt.Errorf("open %s audit: %w", auditType, err)
	}
	defer reader.Close()
	reader.delimitedReader = delimited.NewReaderWithLimit(reader.reader, maxRuleAuditFrameBytes)
	header, err := reader.ReadHeader()
	if err != nil {
		return 0, fmt.Errorf("read %s audit header: %w", auditType, err)
	}
	if header.Type != types.Type(want) {
		return 0, fmt.Errorf("unexpected audit header type %s for %s", header.Type, auditType)
	}
	var count int
	for {
		if ruleReplayCanceled(stop, shutdown) {
			return count, errAnalysisStopping
		}
		record, err := reader.NextRecord()
		if err == io.EOF {
			if ruleReplayCanceled(stop, shutdown) {
				return count, errAnalysisStopping
			}
			current, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || !os.SameFile(opened, current) || opened.Size() != current.Size() || !opened.ModTime().Equal(current.ModTime()) {
				return count, fmt.Errorf("%s: %w", name, errRuleAuditChanged)
			}
			if !compressed {
				if _, err := os.Lstat(filepath.Join(dir, name+".gz")); !errors.Is(err, os.ErrNotExist) {
					return count, fmt.Errorf("%s.gz: %w", name, errRuleAuditChanged)
				}
			}
			return count, nil
		}
		if err != nil {
			return count, fmt.Errorf("read %s audit record %d: %w", auditType, count+1, err)
		}
		if ruleReplayCanceled(stop, shutdown) {
			return count, errAnalysisStopping
		}
		count++
		audit, ok := record.(types.AuditRecord)
		if !ok {
			return count, fmt.Errorf("%s record %d is not an audit record", auditType, count)
		}
		if err := visit(audit); err != nil {
			return count, err
		}
	}
}

func replayRuleAudit(dir, auditType string, stop <-chan struct{}, replay *rules.AuditReplay) (alerts, count int, err error) {
	return replayRuleAuditWithScratch(dir, auditType, stop, replay, &sharedRuleOrderScratch)
}

func replayRuleAuditWithScratch(dir, auditType string, stop <-chan struct{}, replay *rules.AuditReplay, scratch *ruleOrderScratch) (alerts, count int, err error) {
	count, err = scanOrderedRuleAuditWithScratch(dir, auditType, stop, nil, func(record types.AuditRecord) error {
		n, err := replay.Evaluate(record)
		alerts += n
		return err
	}, scratch)
	if err == nil {
		if ruleReplayCanceled(stop, nil) {
			return alerts, count, errAnalysisStopping
		}
		var final int
		final, err = replay.Finalize()
		alerts += final
	}
	return alerts, count, err
}

var manualRuleSlots = make(chan struct{}, 2)
var errManualRuleCapacity = errors.New("manual rule replay is busy")

func (s *Server) openRuleAlertWriter(dir string, stop <-chan struct{}) (*rules.FileAlertWriter, error) {
	if ruleReplayCanceled(stop, s.shutdownChan) {
		return nil, errAnalysisStopping
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-s.shutdownChan:
			cancel()
		case <-ctx.Done():
		}
	}()
	w, err := rules.NewFileAlertWriterContext(ctx, dir)
	if w != nil && ruleReplayCanceled(stop, s.shutdownChan) {
		return nil, errors.Join(errAnalysisStopping, w.Close())
	}
	if errors.Is(err, context.Canceled) {
		return nil, errAnalysisStopping
	}
	return w, err
}

func (s *Server) replayManualRules(dir string, selected []*rules.Rule, stop <-chan struct{}) (results []RuleExecResult, err error) {
	if ruleReplayCanceled(stop, s.shutdownChan) {
		return nil, errAnalysisStopping
	}
	select {
	case manualRuleSlots <- struct{}{}:
		defer func() { <-manualRuleSlots }()
	default:
		return nil, errManualRuleCapacity
	}
	release, available := leaseOfflineMutation(dir)
	if !available {
		return nil, fmt.Errorf("capture output is busy")
	}
	defer release()
	derivedStage, err := evidence.BeginDerivedStage(dir, "Alert")
	if err != nil {
		return nil, err
	}
	writer, err := s.openRuleAlertWriter(dir, stop)
	if err != nil {
		return nil, errors.Join(err, finishRuleAlertStage(dir, derivedStage, nil))
	}
	defer func() {
		closeErr := writer.Close()
		err = errors.Join(err, closeErr)
		if closeErr == nil {
			err = errors.Join(err, finishRuleAlertStage(dir, derivedStage, nil))
		}
	}()
	results = make([]RuleExecResult, len(selected))
	engines := make([]*rules.AuditReplay, len(selected))
	groups := make(map[string][]int)
	var order []string
	for i, rule := range selected {
		results[i].RuleName = rule.Name
		typ := strings.TrimPrefix(rule.Type, "NC_")
		if len(groups[typ]) == 0 {
			order = append(order, typ)
		}
		groups[typ] = append(groups[typ], i)
	}
	for _, typ := range order {
		group := groups[typ]
		start := time.Now()
		var active bool
		for _, i := range group {
			if ruleReplayCanceled(stop, s.shutdownChan) {
				return results, errAnalysisStopping
			}
			engine, err := rules.NewAuditReplay(&rules.Config{Rules: []*rules.Rule{selected[i]}}, writer)
			if err != nil {
				results[i].Error = err.Error()
				continue
			}
			engines[i], active = engine, true
		}
		if !active {
			continue
		}
		_, scanErr := scanOrderedRuleAudit(dir, typ, stop, s.shutdownChan, func(record types.AuditRecord) error {
			for _, i := range group {
				if ruleReplayCanceled(stop, s.shutdownChan) {
					return errAnalysisStopping
				}
				if results[i].Error != "" {
					continue
				}
				results[i].RecordsRead++
				count, err := engines[i].Evaluate(record)
				results[i].AlertsCount += count
				if err != nil {
					results[i].Error = err.Error()
				}
			}
			return nil
		})
		for _, i := range group {
			result := &results[i]
			if result.Error == "" {
				if scanErr == nil && ruleReplayCanceled(stop, s.shutdownChan) {
					scanErr = errAnalysisStopping
				}
				finalErr := scanErr
				if finalErr == nil {
					var count int
					count, finalErr = engines[i].Finalize()
					result.AlertsCount += count
				}
				result.Success = finalErr == nil
				if finalErr != nil {
					result.Error = finalErr.Error()
				}
			}
			result.ExecutionTime = time.Since(start).Milliseconds()
			engines[i] = nil
		}
		if errors.Is(scanErr, errAnalysisStopping) {
			return results, scanErr
		}
	}
	return results, nil
}
