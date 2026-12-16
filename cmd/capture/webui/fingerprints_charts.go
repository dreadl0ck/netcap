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
	"net/http"
)

// handleFingerprintsTypeDistribution returns display data for pie chart showing fingerprint type distribution
func (s *Server) handleFingerprintsTypeDistribution(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	snapshot, ok := s.fingerprintChartSnapshot(w, r)
	if !ok {
		return
	}

	// Parse showLegend parameter (default to true for pie charts)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr != "false"

	chart := generateFingerprintsTypeDistributionChart(snapshot.rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleFingerprintsTopJA4 returns display data for bar chart showing top JA4 fingerprints
func (s *Server) handleFingerprintsTopJA4(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	snapshot, ok := s.fingerprintChartSnapshot(w, r)
	if !ok {
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateFingerprintsTopJA4Chart(snapshot.rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleFingerprintsTopJA4SSH returns display data for bar chart showing top JA4SSH fingerprints
func (s *Server) handleFingerprintsTopJA4SSH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	snapshot, ok := s.fingerprintChartSnapshot(w, r)
	if !ok {
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateFingerprintsTopJA4SSHChart(snapshot.rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleFingerprintsHostsPerFingerprint returns display data for scatter chart showing hosts per fingerprint
func (s *Server) handleFingerprintsHostsPerFingerprint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	snapshot, ok := s.fingerprintChartSnapshot(w, r)
	if !ok {
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateFingerprintsHostsPerFingerprintChart(snapshot.rows, showLegend)
	writeDisplay(w, r, chart)
}

// generateFingerprintsTypeDistributionChart creates a pie chart showing fingerprint type distribution
func generateFingerprintsTypeDistributionChart(fingerprints []FingerprintSummary, showLegend bool) *displayChart {

	// Aggregate by type
	typeCount := make(map[string]int)
	for _, fp := range fingerprints {
		typeCount[fp.Type] += fp.Count
	}

	// Prepare data
	pieData := make([]displayPoint, 0, len(typeCount))
	for fpType, count := range typeCount {
		pieData = append(pieData, displayPoint{
			Name:  fpType,
			Value: count,
		})
	}

	return &displayChart{Kind: "pie", Title: "Fingerprint Type Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Fingerprints", Data: pieData}}}
}

// generateFingerprintsTopJA4Chart creates a bar chart showing top JA4 fingerprints
func generateFingerprintsTopJA4Chart(fingerprints []FingerprintSummary, showLegend bool) *displayChart {

	// Filter JA4 fingerprints
	ja4Fingerprints := make([]FingerprintSummary, 0)
	for _, fp := range fingerprints {
		if fp.Type == "JA4" {
			ja4Fingerprints = append(ja4Fingerprints, fp)
		}
	}

	// Take top 15
	limit := min(len(ja4Fingerprints), 15)
	topFingerprints := ja4Fingerprints[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topFingerprints))
	countData := make([]displayPoint, 0, len(topFingerprints))
	hostsData := make([]displayPoint, 0, len(topFingerprints))

	for _, fp := range topFingerprints {
		label := fp.Fingerprint
		if len(label) > 16 {
			label = label[:13] + "..."
		}
		if fp.Description != "" {
			label = fp.Description
			if len(label) > 30 {
				label = label[:27] + "..."
			}
		}
		xAxis = append(xAxis, label)
		countData = append(countData, displayPoint{Value: fp.Count})
		hostsData = append(hostsData, displayPoint{Value: len(fp.Hosts)})
	}

	return &displayChart{Kind: "bar", Title: "Top JA4 Fingerprints", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Occurrences", Data: countData}, {Name: "Hosts", Data: hostsData}}}
}

// generateFingerprintsTopJA4SSHChart creates a bar chart showing top JA4SSH fingerprints
func generateFingerprintsTopJA4SSHChart(fingerprints []FingerprintSummary, showLegend bool) *displayChart {

	// Filter JA4SSH fingerprints
	ja4sshFingerprints := make([]FingerprintSummary, 0)
	for _, fp := range fingerprints {
		if fp.Type == "JA4SSH" {
			ja4sshFingerprints = append(ja4sshFingerprints, fp)
		}
	}

	// Take top 15
	limit := min(len(ja4sshFingerprints), 15)
	topFingerprints := ja4sshFingerprints[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topFingerprints))
	countData := make([]displayPoint, 0, len(topFingerprints))
	hostsData := make([]displayPoint, 0, len(topFingerprints))

	for _, fp := range topFingerprints {
		label := fp.Fingerprint
		if len(label) > 16 {
			label = label[:13] + "..."
		}
		if fp.Description != "" {
			label = fp.Description
			if len(label) > 30 {
				label = label[:27] + "..."
			}
		}
		xAxis = append(xAxis, label)
		countData = append(countData, displayPoint{Value: fp.Count})
		hostsData = append(hostsData, displayPoint{Value: len(fp.Hosts)})
	}

	return &displayChart{Kind: "bar", Title: "Top JA4SSH Fingerprints", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Occurrences", Data: countData}, {Name: "Hosts", Data: hostsData}}}
}

// generateFingerprintsHostsPerFingerprintChart creates a scatter chart showing hosts per fingerprint
func generateFingerprintsHostsPerFingerprintChart(fingerprints []FingerprintSummary, showLegend bool) *displayChart {

	// Prepare scatter data: [occurrence count, unique hosts]
	scatterData := make([]displayPoint, 0, len(fingerprints))
	for _, fp := range fingerprints {
		scatterData = append(scatterData, displayPoint{
			Value: []any{fp.Count, len(fp.Hosts)},
		})
	}

	return &displayChart{Kind: "scatter", Title: "Fingerprint Usage Patterns", ShowLegend: showLegend, XName: "Occurrences", YName: "Unique Hosts", Series: []displaySeries{{Name: "Fingerprints", Data: scatterData}}}
}

func (s *Server) fingerprintChartSnapshot(w http.ResponseWriter, r *http.Request) (*fingerprintSnapshot, bool) {
	selected, ok := s.selectedCapture(w, r)
	if !ok {
		return nil, false
	}
	snapshot, err := fingerprintSnapshotWithPolicy(r.Context(), selected.OutputDir, s.preloadedSelection(r))
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, errFingerprintBuildBusy):
			code = http.StatusTooManyRequests
		case errors.Is(err, errFingerprintAuditChanged):
			code = http.StatusConflict
		case errors.Is(err, errInventoryAuditLimit):
			code = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "Fingerprint chart inventory unavailable", code)
		return nil, false
	}
	if snapshot.partial {
		w.Header().Set("X-Netcap-Coverage", "partial")
	}
	return snapshot, true
}
