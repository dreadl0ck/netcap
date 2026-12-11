package webui

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dreadl0ck/netcap/internal/auditname"
	"github.com/dreadl0ck/netcap/internal/evidence"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
)

// ReplayCaptureRules is the shared finalized-file evaluation path for CLI and
// service captures. Each record type has its own engine and capture-time order.
func ReplayCaptureRules(dir string, config *rules.Config, stop <-chan struct{}, writer rules.AlertWriter) (int, error) {
	return replayCaptureRules(dir, config, stop, writer, &sharedRuleOrderScratch)
}

func replayCaptureRules(dir string, config *rules.Config, stop <-chan struct{}, writer rules.AlertWriter, scratch *ruleOrderScratch) (int, error) {
	groups := make(map[string][]*rules.Rule)
	var order []string
	for _, rule := range config.Rules {
		if !rule.Enabled {
			continue
		}
		typ := strings.TrimPrefix(rule.Type, "NC_")
		if len(groups[typ]) == 0 {
			order = append(order, typ)
		}
		groups[typ] = append(groups[typ], rule)
	}
	total := 0
	for _, typ := range order {
		if _, ok := types.Type_value["NC_"+typ]; !ok {
			return total, fmt.Errorf("unknown audit type: %s", typ)
		}
		if ruleReplayCanceled(stop, nil) {
			return total, errAnalysisStopping
		}
		if _, err := auditname.Resolve(dir, typ); errors.Is(err, os.ErrNotExist) {
			continue
		}
		engine, err := rules.NewAuditReplay(&rules.Config{Rules: groups[typ]}, writer)
		if err != nil {
			return total, err
		}
		n, _, err := replayRuleAuditWithScratch(dir, typ, stop, engine, scratch)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// FinalizeCaptureRules closes the alert writer before the caller seals output.
func FinalizeCaptureRules(dir string, config *rules.Config) (n int, err error) {
	writer, err := rules.NewFileAlertWriter(dir)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, writer.Close()) }()
	// Local files have no concurrent visitor jobs sharing scratch. Large tracks
	// use external index runs, keeping resident ordering state bounded.
	scratch := &ruleOrderScratch{limit: 16 << 30}
	n, err = replayCaptureRules(dir, config, nil, writer, scratch)
	return n, err
}

// finishRuleAlertStage republishes the Alert stage from the records actually
// stored after post-capture rules appended to it.
func finishRuleAlertStage(dir string, stage *evidence.DerivedStage, stop <-chan struct{}) error {
	if stage == nil {
		return nil
	}
	count, err := scanRuleAudit(dir, "Alert", stop, nil, func(types.AuditRecord) error { return nil })
	if err != nil {
		return err
	}
	return stage.Finish(int64(count))
}
