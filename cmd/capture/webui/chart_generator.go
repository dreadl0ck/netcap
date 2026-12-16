/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package webui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	netcaptypes "github.com/dreadl0ck/netcap/types"
)

// dataPoint represents a time-series data point
type dataPoint struct {
	time  time.Time
	value float64
}

// kvPair represents a key-value pair for categorical data
type kvPair struct {
	key   string
	value int
}

// maxChartCategories keeps categorical charts readable.
const maxChartCategories = 20

// errNoChartData marks an absence of plottable values, as opposed to a read
// or configuration failure. Handlers answer it with 204 so the UI can hide
// the chart rather than present an error.
var errNoChartData = errors.New("no chart data")

// topCategories returns the most frequent categories, ties broken by name so
// the cut-off is deterministic.
func topCategories(counts map[string]int, limit int) []kvPair {
	sorted := make([]kvPair, 0, len(counts))
	for k, v := range counts {
		sorted = append(sorted, kvPair{k, v})
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].value != sorted[j].value {
			return sorted[i].value > sorted[j].value
		}
		return sorted[i].key < sorted[j].key
	})
	if limit > 0 && len(sorted) > limit {
		sorted = sorted[:limit]
	}
	return sorted
}

// ChartGenerator handles chart generation from audit records
type ChartGenerator struct {
	Coverage      RenderedChartCoverage
	Presentation  Presentation
	auditType     string
	field         string
	chartType     string
	interval      string
	showLegend    bool
	maxDataPoints int
}

// NewChartGenerator creates a new chart generator
func NewChartGenerator(auditType, field, chartType, interval string, showLegend bool, maxDataPoints int, presentation ...Presentation) *ChartGenerator {
	// Default to 1000 if not specified or invalid
	if maxDataPoints <= 0 {
		maxDataPoints = 1000
	}
	p := Presentation{}
	if len(presentation) > 0 {
		p = presentation[0]
	}
	return &ChartGenerator{
		Presentation:  p.normalized(),
		auditType:     canonicalAuditType(auditType),
		field:         field,
		chartType:     chartType,
		interval:      interval,
		showLegend:    showLegend,
		maxDataPoints: maxDataPoints,
	}
}

// GenerateChart generates a chart and returns it as display data
func (cg *ChartGenerator) GenerateChart(outDir string) (*displayChart, error) {
	return cg.GenerateChartFromDirs([]string{outDir})
}

// GenerateChartFromDirs generates a chart aggregating audit records from
// multiple output directories. When called with a single directory it behaves
// identically to GenerateChart. Directories that don't contain the requested
// audit file are skipped silently. Returns an error if no directory yields
// any data.
func (cg *ChartGenerator) GenerateChartFromDirs(outDirs []string) (*displayChart, error) {
	cg.Coverage = RenderedChartCoverage{Basis: "retained-audit-records", Selection: "prefix-of-usable-values", PointLimit: cg.maxDataPoints, SourcesRequested: len(outDirs)}
	if len(outDirs) == 0 {
		return nil, fmt.Errorf("no output directories provided")
	}

	switch cg.chartType {
	case "chord", "matrix":
		return cg.hostPairs(outDirs)
	case "rank", "treemap", "ring":
		return cg.generateCategoricalChartFromDirs(outDirs)
	}

	// Probe field type using the first dir that has the file. Audit record
	// schemas are identical across captures, so a single probe is enough.
	var probeReader *AuditRecordReader
	var probePath string
	for _, dir := range outDirs {
		path := auditFilePath(dir, cg.auditType)
		r, err := NewAuditRecordReader(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		if _, hErr := r.ReadHeader(); hErr != nil {
			r.Close()
			return nil, hErr
		}
		probeReader = r
		probePath = path
		break
	}
	if probeReader == nil {
		return nil, fmt.Errorf("%w: audit file %s not found in any of %d directories", errNoChartData, cg.auditType, len(outDirs))
	}

	isNumeric, err := cg.isFieldNumeric(probeReader)
	probeReader.Close()
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %s contains no records", errNoChartData, probePath)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to probe field type for %s: %w", probePath, err)
	}

	// Categorical sankey chart needs raw access to the reader to build link
	// pairs; aggregating across multiple files would need a new flat
	// reader-of-readers implementation. For v1 the sankey path falls back to
	// the first directory that has the file when scope is multi-dir.
	// It must not call GenerateChart, which re-enters here and recursed until
	// the stack overflowed, killing the whole process.
	if !isNumeric && cg.chartType == "sankey" {
		cg.Coverage.Selection = "first-available-capture-only; schematic links"
		cg.Coverage.SourcesRead = 1
		sankeyReader, err := NewAuditRecordReader(probePath)
		if err != nil {
			return nil, fmt.Errorf("failed to reopen audit file for sankey: %w", err)
		}
		defer sankeyReader.Close()
		if _, err := sankeyReader.ReadHeader(); err != nil {
			return nil, fmt.Errorf("failed to read audit file header for sankey: %w", err)
		}
		return cg.generateSankeyChart(sankeyReader)
	}

	if isNumeric {
		return cg.generateNumericChartFromDirs(outDirs)
	}
	return cg.generateCategoricalChartFromDirs(outDirs)
}

func (cg *ChartGenerator) generateNumericChartFromDirs(outDirs []string) (*displayChart, error) {
	dataPoints, err := cg.collectNumericDataMulti(outDirs)
	if err != nil {
		return nil, err
	}
	if len(dataPoints) == 0 {
		return nil, fmt.Errorf("%w: no records found with valid numeric field %s in any of %d directories", errNoChartData, cg.field, len(outDirs))
	}
	kind := cg.chartType
	switch kind {
	case "bar", "area", "scatter", "funnel", "radar", "beeswarm", "jitter":
	default:
		kind = "line"
	}
	items := make([]displayPoint, len(dataPoints))
	for i, dp := range dataPoints {
		items[i] = displayPoint{Name: dp.time.Format("15:04:05"), Timestamp: strconv.FormatInt(dp.time.UnixNano(), 10), Value: dp.value}
	}
	return cg.dataset(kind, items, nil), nil
}

// generateCategoricalChartFromDirs aggregates categorical counts across dirs
// and renders the chart.
func (cg *ChartGenerator) generateCategoricalChartFromDirs(outDirs []string) (*displayChart, error) {
	counts, err := cg.collectCategoricalDataMulti(outDirs)
	if err != nil {
		return nil, err
	}
	if len(counts) == 0 {
		return nil, fmt.Errorf("%w: no records found with valid field %s in any of %d directories", errNoChartData, cg.field, len(outDirs))
	}

	sorted := topCategories(counts, maxChartCategories)

	kind := cg.chartType
	switch kind {
	case "bar", "wordcloud", "funnel", "graph", "rank", "treemap", "ring":
	default:
		kind = "pie"
	}
	items := make([]displayPoint, len(sorted))
	for i, kv := range sorted {
		items[i] = displayPoint{Name: kv.key, Value: kv.value}
	}
	return cg.dataset(kind, items, nil), nil
}
func (cg *ChartGenerator) dataset(kind string, items []displayPoint, links []displayLink) *displayChart {
	return &displayChart{Kind: kind, Title: cg.auditType + "." + cg.field, Field: cg.field, ShowLegend: cg.showLegend, Series: []displaySeries{{Name: cg.field, Data: items}}, Links: links, Coverage: &cg.Coverage, Schematic: kind == "graph" || kind == "sankey"}
}

// collectNumericDataMulti reads numeric data points from each directory,
// concatenating them up to maxDataPoints across the entire scope.
func (cg *ChartGenerator) collectNumericDataMulti(outDirs []string) ([]dataPoint, error) {
	var all []dataPoint
	bucketing := cg.interval != ""
	var duration time.Duration
	if bucketing {
		d, err := time.ParseDuration(cg.interval)
		if err != nil {
			return nil, fmt.Errorf("invalid interval: %w", err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("interval must be positive")
		}
		duration = d
		cg.Coverage.Selection = "prefix-of-time-bucket-means"
	}
	timeBuckets := make(map[int64][]float64)

	for _, dir := range outDirs {
		if len(all) >= cg.maxDataPoints && !bucketing {
			break
		}
		filePath := auditFilePath(dir, cg.auditType)
		reader, err := NewAuditRecordReader(filePath)
		if err != nil {
			if os.IsNotExist(err) {
				cg.Coverage.AbsentSources++
				continue
			}
			return nil, err
		}
		if _, err := reader.ReadHeader(); err != nil {
			reader.Close()
			return nil, err
		}
		cg.Coverage.SourcesRead++

		for bucketing || len(all) < cg.maxDataPoints {
			msg, err := reader.NextRecord()
			if err == io.EOF {
				break
			}
			if err != nil {
				reader.Close()
				return nil, err
			}
			ar, ok := msg.(netcaptypes.AuditRecord)
			if !ok {
				continue
			}
			value, err := extractNumericField(msg, cg.field)
			if err != nil {
				continue
			}
			ts := ar.Time()
			if bucketing {
				bucket := (ts / int64(duration)) * int64(duration)
				timeBuckets[bucket] = append(timeBuckets[bucket], value)
			} else {
				all = append(all, dataPoint{time: time.Unix(0, ts), value: value})
			}
		}
		reader.Close()
	}

	if bucketing {
		for bucket, values := range timeBuckets {
			var sum float64
			for _, v := range values {
				sum += v
			}
			avg := sum / float64(len(values))
			all = append(all, dataPoint{time: time.Unix(0, bucket), value: avg})
		}
	}

	sort.Slice(all, func(i, j int) bool {
		return all[i].time.Before(all[j].time)
	})

	// Cap final size to avoid blowing up the chart with very large multi-dir
	// aggregates.
	if len(all) > cg.maxDataPoints {
		cg.Coverage.LimitReached = true
		all = all[:cg.maxDataPoints]
	}
	cg.Coverage.ValuesKnown = true
	cg.Coverage.RenderedValues = len(all)
	if !bucketing && len(all) >= cg.maxDataPoints {
		cg.Coverage.LimitReached = true
	}
	return all, nil
}

// collectCategoricalDataMulti accumulates value counts across all directories,
// stopping once the total record count reaches maxDataPoints.
func (cg *ChartGenerator) collectCategoricalDataMulti(outDirs []string) (map[string]int, error) {
	counts := make(map[string]int)
	err := cg.visitValues(outDirs, func(msg any) bool {
		value, err := extractStringField(msg, cg.field)
		if err != nil || value == "" {
			return false
		}
		if len(value) > 100 {
			cg.Coverage.TruncatedLabels++
			value = value[:100] + "..."
		}
		counts[value]++
		return true
	})
	return counts, err
}

func (cg *ChartGenerator) hostPairs(dirs []string) (*displayChart, error) {
	if cg.auditType != "Connection" {
		return nil, fmt.Errorf("host charts require Connection records")
	}
	type pair struct{ source, target string }
	counts := make(map[pair]int)
	activity := make(map[string]int)
	cg.maxDataPoints = min(cg.maxDataPoints, 5000)
	cg.Coverage.PointLimit = cg.maxDataPoints
	err := cg.visitValues(dirs, func(msg any) bool {
		conn, ok := msg.(*netcaptypes.Connection)
		if !ok || conn.SrcIP == "" || conn.DstIP == "" {
			return false
		}
		counts[pair{conn.SrcIP, conn.DstIP}]++
		activity[conn.SrcIP]++
		activity[conn.DstIP]++
		return true
	})
	if err != nil {
		return nil, err
	}
	if len(counts) == 0 {
		return nil, errNoChartData
	}
	limit := 24
	if cg.chartType == "matrix" {
		limit = 12
	}
	var nodes []displayPoint
	for _, host := range topCategories(activity, limit) {
		nodes = append(nodes, displayPoint{Name: host.key})
	}
	var links []displayLink
	for _, src := range nodes {
		for _, dst := range nodes {
			if n := counts[pair{src.Name, dst.Name}]; n > 0 {
				links = append(links, displayLink{Source: src.Name, Target: dst.Name, Value: float32(n)})
			}
		}
	}
	return cg.dataset(cg.chartType, nodes, links), nil
}

func (cg *ChartGenerator) visitValues(outDirs []string, accept func(any) bool) error {
	totalRecords := 0
	for _, dir := range outDirs {
		if totalRecords >= cg.maxDataPoints {
			break
		}
		filePath := auditFilePath(dir, cg.auditType)
		reader, err := NewAuditRecordReader(filePath)
		if err != nil {
			if os.IsNotExist(err) {
				cg.Coverage.AbsentSources++
				continue
			}
			return err
		}
		if _, err := reader.ReadHeader(); err != nil {
			reader.Close()
			return err
		}
		cg.Coverage.SourcesRead++
		for totalRecords < cg.maxDataPoints {
			msg, err := reader.NextRecord()
			if err == io.EOF {
				break
			}
			if err != nil {
				reader.Close()
				return err
			}
			if accept(msg) {
				totalRecords++
			}
		}
		reader.Close()
	}
	cg.Coverage.ValuesKnown = true
	cg.Coverage.RenderedValues = totalRecords
	cg.Coverage.LimitReached = totalRecords >= cg.maxDataPoints
	return nil
}

// isFieldNumeric checks if the specified field is numeric
// Supports nested field access using dot notation
func (cg *ChartGenerator) isFieldNumeric(reader *AuditRecordReader) (bool, error) {
	msg, err := reader.NextRecord()
	if err != nil {
		return false, fmt.Errorf("failed to read record: %w", err)
	}

	v := reflect.ValueOf(msg)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}

	// Navigate to the field using dot notation
	field, err := navigateToField(v, cg.field)
	if err != nil {
		return false, err
	}

	switch field.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return true, nil
	default:
		return false, nil
	}
}

func (cg *ChartGenerator) generateSankeyChart(reader *AuditRecordReader) (*displayChart, error) {
	type flow struct {
		source string
		target string
		value  int
	}
	flows := make(map[string]*flow)
	nodes := make(map[string]bool)

	// Read records and build flow map
	count := 0
	for count < 1000 { // Limit to 1000 records for performance
		msg, err := reader.NextRecord()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}

		// Try to get source and destination from AuditRecord interface
		if ar, ok := msg.(netcaptypes.AuditRecord); ok {
			src := ar.Src()
			dst := ar.Dst()

			if src == "" || dst == "" {
				continue
			}

			// Truncate long addresses
			if len(src) > 40 {
				src = src[:40] + "..."
			}
			if len(dst) > 40 {
				dst = dst[:40] + "..."
			}

			key := src + "->" + dst
			if f, exists := flows[key]; exists {
				f.value++
			} else {
				flows[key] = &flow{source: src, target: dst, value: 1}
			}

			nodes[src] = true
			nodes[dst] = true
			count++
		}
	}

	// Convert to nodes and links
	nodeList := make([]displayPoint, 0, len(nodes))
	for node := range nodes {
		nodeList = append(nodeList, displayPoint{Name: node})
	}

	linkList := make([]displayLink, 0, len(flows))
	for _, f := range flows {
		linkList = append(linkList, displayLink{
			Source: f.source,
			Target: f.target,
			Value:  float32(f.value),
		})
	}

	// Limit to top 50 flows
	if len(linkList) > 50 {
		sort.Slice(linkList, func(i, j int) bool {
			return linkList[i].Value > linkList[j].Value
		})
		linkList = linkList[:50]
	}

	// Always show labels for sankey diagrams (they're designed to show relationships)
	return cg.dataset("sankey", nodeList, linkList), nil
}
func extractStringField(msg any, fieldPath string) (string, error) {
	v := reflect.ValueOf(msg)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}

	if v.Kind() != reflect.Struct {
		return "", fmt.Errorf("message is not a struct")
	}

	// Navigate to the field using dot notation
	field, err := navigateToField(v, fieldPath)
	if err != nil {
		return "", err
	}

	switch field.Kind() {
	case reflect.String:
		return field.String(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return fmt.Sprintf("%d", field.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return fmt.Sprintf("%d", field.Uint()), nil
	case reflect.Bool:
		return fmt.Sprintf("%t", field.Bool()), nil
	case reflect.Slice:
		if field.Type().Elem().Kind() == reflect.String {
			var strs []string
			for i := 0; i < field.Len(); i++ {
				strs = append(strs, field.Index(i).String())
			}
			return strings.Join(strs, ", "), nil
		}
		return fmt.Sprintf("[%d items]", field.Len()), nil
	default:
		return fmt.Sprintf("%v", field.Interface()), nil
	}
}
