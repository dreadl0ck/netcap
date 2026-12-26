package webui

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/dreadl0ck/netcap/internal/rules"
)

var errNoRuleOutputDir = errors.New("No output directory selected")

// ruleExecutionSources returns the captures a rule run should replay.
// Multi selections list every member; otherwise the current capture is used.
func (s *Server) ruleExecutionSources(r *http.Request) ([]captureSource, error) {
	if selected, ok := r.Context().Value(captureSelectionKey{}).(captureSelection); ok && len(selected.Sources) > 0 {
		return selected.Sources, nil
	}
	outDir, _ := s.resolveOutDirFromRequest(r)
	if outDir == "" {
		return nil, errNoRuleOutputDir
	}
	return []captureSource{{OutputDir: outDir}}, nil
}

func captureRefs(sources []captureSource) []captureRef {
	refs := make([]captureRef, len(sources))
	for i, src := range sources {
		refs[i] = src.ref()
	}
	return refs
}

func (s *Server) findRule(ruleID string) (*rules.Rule, error) {
	config, err := s.loadRulesConfig()
	if err != nil {
		return nil, err
	}
	for _, rule := range config.Rules {
		if rule.Name == ruleID {
			return rule, nil
		}
	}
	return nil, errRuleNotFound
}

var errRuleNotFound = errors.New("Rule not found")

func (s *Server) executeRuleAcrossCaptures(w http.ResponseWriter, r *http.Request, ruleID string, sources []captureSource) {
	targetRule, err := s.findRule(ruleID)
	if err != nil {
		if errors.Is(err, errRuleNotFound) {
			RespondJSON(w, http.StatusNotFound, map[string]any{"error": "Rule not found"})
			return
		}
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("Failed to load rules: %v", err),
		})
		return
	}

	startTime := time.Now()
	results := make([]RuleCaptureResult, 0, len(sources))
	totalAlerts, totalRecords, failed := 0, 0, 0
	for _, src := range sources {
		captureStart := time.Now()
		replay, replayErr := s.replayManualRules(src.OutputDir, []*rules.Rule{targetRule}, r.Context().Done())
		item := RuleCaptureResult{
			Capture:       src.ref(),
			ExecutionTime: time.Since(captureStart).Milliseconds(),
		}
		if replayErr == nil && (len(replay) == 0 || !replay[0].Success) {
			if len(replay) == 0 {
				replayErr = errors.New("rule replay produced no result")
			} else {
				replayErr = errors.New(replay[0].Error)
			}
		}
		if replayErr != nil {
			item.Error = replayErr.Error()
			failed++
			if len(replay) > 0 {
				item.AlertsCount, item.RecordsRead = replay[0].AlertsCount, replay[0].RecordsRead
			}
		} else {
			item.Success = true
			item.AlertsCount, item.RecordsRead = replay[0].AlertsCount, replay[0].RecordsRead
			totalAlerts += item.AlertsCount
			totalRecords += item.RecordsRead
		}
		results = append(results, item)
		if errors.Is(replayErr, errAnalysisStopping) || errors.Is(replayErr, errManualRuleCapacity) {
			RespondJSON(w, manualRuleErrorStatus(replayErr), map[string]any{
				"error": fmt.Sprintf("Failed to execute rule: %v", replayErr),
			})
			return
		}
	}

	executionTime := time.Since(startTime).Milliseconds()
	logRuleExecution(ruleID, totalAlerts, totalRecords, executionTime, len(sources))
	RespondJSON(w, http.StatusOK, ExecuteRuleResponse{
		Success:        failed == 0,
		Message:        fmt.Sprintf("Rule executed successfully: %d alerts generated from %d records", totalAlerts, totalRecords),
		MessageI18n:    requestUIMessage(r, "rule.executed", "Rule executed successfully: {alerts} alerts generated from {records} records", map[string]any{"alerts": totalAlerts, "records": totalRecords}),
		AlertsCount:    totalAlerts,
		RecordsRead:    totalRecords,
		ExecutionTime:  executionTime,
		Captures:       captureRefs(sources),
		CaptureResults: results,
	})
}

func (s *Server) executeAllRulesAcrossCaptures(w http.ResponseWriter, r *http.Request, sources []captureSource) {
	config, err := s.loadRulesConfig()
	if err != nil {
		RespondJSON(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("Failed to load rules: %v", err),
		})
		return
	}
	enabledRules := make([]*rules.Rule, 0)
	for _, rule := range config.Rules {
		if rule.Enabled {
			enabledRules = append(enabledRules, rule)
		}
	}
	if len(enabledRules) == 0 {
		RespondJSON(w, http.StatusBadRequest, map[string]any{"error": "No enabled rules found"})
		return
	}

	startTime := time.Now()
	captureResults := make([]RuleCaptureResult, 0, len(sources))
	merged := map[string]*RuleExecResult{}
	order := make([]string, 0, len(enabledRules))
	totalAlerts, totalRecords, failedCaptures := 0, 0, 0

	for _, src := range sources {
		captureStart := time.Now()
		replay, replayErr := s.replayManualRules(src.OutputDir, enabledRules, r.Context().Done())
		item := RuleCaptureResult{
			Capture:       src.ref(),
			ExecutionTime: time.Since(captureStart).Milliseconds(),
			RuleResults:   replay,
		}
		if replayErr != nil {
			item.Error = replayErr.Error()
			failedCaptures++
			captureResults = append(captureResults, item)
			if errors.Is(replayErr, errAnalysisStopping) || errors.Is(replayErr, errManualRuleCapacity) {
				RespondJSON(w, manualRuleErrorStatus(replayErr), map[string]string{"error": replayErr.Error()})
				return
			}
			continue
		}
		item.Success = true
		for _, result := range replay {
			if result.Success {
				item.AlertsCount += result.AlertsCount
				item.RecordsRead += result.RecordsRead
			} else {
				item.Success = false
			}
			acc, ok := merged[result.RuleName]
			if !ok {
				copied := result
				merged[result.RuleName] = &copied
				order = append(order, result.RuleName)
				continue
			}
			acc.AlertsCount += result.AlertsCount
			acc.RecordsRead += result.RecordsRead
			acc.ExecutionTime += result.ExecutionTime
			if !result.Success {
				acc.Success = false
				if acc.Error == "" {
					acc.Error = result.Error
				}
			}
		}
		if !item.Success {
			failedCaptures++
		}
		totalAlerts += item.AlertsCount
		totalRecords += item.RecordsRead
		captureResults = append(captureResults, item)
	}

	ruleResults := make([]RuleExecResult, 0, len(order))
	failedRules := 0
	for _, name := range order {
		result := *merged[name]
		if !result.Success {
			failedRules++
		}
		ruleResults = append(ruleResults, result)
	}

	executionTime := time.Since(startTime).Milliseconds()
	RespondJSON(w, http.StatusOK, ExecuteAllRulesResponse{
		Success:        failedCaptures == 0 && failedRules == 0,
		Message:        fmt.Sprintf("Completed %d of %d rules: %d alerts generated from %d records", len(ruleResults)-failedRules, len(ruleResults), totalAlerts, totalRecords),
		MessageI18n:    requestUIMessage(r, "rule.batch_completed", "Completed {done} of {total} rules: {alerts} alerts generated from {records} records", map[string]any{"done": len(ruleResults) - failedRules, "total": len(ruleResults), "alerts": totalAlerts, "records": totalRecords}),
		TotalAlerts:    totalAlerts,
		TotalRecords:   totalRecords,
		ExecutionTime:  executionTime,
		RuleResults:    ruleResults,
		Captures:       captureRefs(sources),
		CaptureResults: captureResults,
	})
}

func logRuleExecution(ruleID string, alertsCount, recordsRead int, executionTime int64, captures int) {
	if captures > 1 {
		log.Printf("[WebUI] Executed rule %s across %d captures: %d alerts from %d records in %dms",
			ruleID, captures, alertsCount, recordsRead, executionTime)
		return
	}
	log.Printf("[WebUI] Executed rule %s: %d alerts from %d records in %dms",
		ruleID, alertsCount, recordsRead, executionTime)
}
