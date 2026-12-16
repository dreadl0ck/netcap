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
	"net/http"
)

// handleVulnerabilitiesSeverity returns display data for pie chart showing vulnerability severity distribution
func (s *Server) handleVulnerabilitiesSeverity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	showLegend := r.URL.Query().Get("showLegend") != "false"
	chart := generateVulnerabilitiesSeverityChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleVulnerabilitiesTopVulnerableSoftware returns display data for bar chart
func (s *Server) handleVulnerabilitiesTopVulnerableSoftware(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	showLegend := r.URL.Query().Get("showLegend") == "true"
	chart := generateTopVulnerableSoftwareChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleVulnerabilitiesAccessVectors returns display data for pie chart showing access vector distribution
func (s *Server) handleVulnerabilitiesAccessVectors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	showLegend := r.URL.Query().Get("showLegend") != "false"
	chart := generateAccessVectorsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleVulnerabilitiesExploitTypes returns display data for pie chart showing exploit type distribution
func (s *Server) handleVulnerabilitiesExploitTypes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	showLegend := r.URL.Query().Get("showLegend") != "false"
	chart := generateExploitTypesChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleVulnerabilitiesTopAffectedHosts returns display data for bar chart showing most affected hosts
func (s *Server) handleVulnerabilitiesTopAffectedHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	showLegend := r.URL.Query().Get("showLegend") == "true"
	chart := generateTopAffectedHostsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateAccessVectorsChart creates a pie chart showing access vector distribution
func generateAccessVectorsChart(outDir string, showLegend bool) *displayChart {
	data := cachedVulnerabilityResponse(outDir)

	accessVectorCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, v := range data.Vulnerabilities {
		av := labels.name(v.AccessVector, "Unknown")
		accessVectorCount[av]++
	}

	pieData := make([]displayPoint, 0)
	for k, v := range accessVectorCount {
		pieData = append(pieData, displayPoint{Name: k, Value: v, Label: labels.label(k)})
	}

	return &displayChart{Kind: "pie", Title: "Access Vectors", ShowLegend: showLegend, Series: []displaySeries{{Name: "Access Vector", Data: pieData}}}
}

// generateExploitTypesChart creates a pie chart showing exploit type distribution
func generateExploitTypesChart(outDir string, showLegend bool) *displayChart {
	data := cachedVulnerabilityResponse(outDir)

	typeCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, e := range data.Exploits {
		t := labels.name(e.Type, "Unknown")
		typeCount[t]++
	}

	pieData := make([]displayPoint, 0)
	for k, v := range typeCount {
		pieData = append(pieData, displayPoint{Name: k, Value: v, Label: labels.label(k)})
	}

	return &displayChart{Kind: "pie", Title: "Exploit Types", ShowLegend: showLegend, Series: []displaySeries{{Name: "Type", Data: pieData}}}
}

// generateTopAffectedHostsChart creates a bar chart showing the most affected hosts
func generateTopAffectedHostsChart(outDir string, showLegend bool) *displayChart {
	data := cachedVulnerabilityResponse(outDir)

	// Convert to arrays for sorting
	type kv struct {
		Key   string
		Value int
	}
	var ss []kv
	for _, h := range data.AffectedHosts {
		// Total vulnerabilities + exploits for each host
		total := h.Vulnerabilities + h.Exploits
		if total > 0 {
			ss = append(ss, kv{h.Host, total})
		}
	}

	// Sort desc
	for i := 0; i < len(ss); i++ {
		for j := i + 1; j < len(ss); j++ {
			if ss[j].Value > ss[i].Value {
				ss[i], ss[j] = ss[j], ss[i]
			}
		}
	}

	// Top 10
	if len(ss) > 10 {
		ss = ss[:10]
	}

	xAxis := make([]string, len(ss))
	barData := make([]displayPoint, len(ss))
	for i, item := range ss {
		xAxis[i] = item.Key
		barData[i] = displayPoint{Value: item.Value}
	}

	return &displayChart{Kind: "bar", Title: "Top Affected Hosts", ShowLegend: showLegend, Categories: xAxis, Series: []displaySeries{{Name: "Issues", Data: barData}}}
}
func generateVulnerabilitiesSeverityChart(outDir string, showLegend bool) *displayChart {
	data := cachedVulnerabilityResponse(outDir)

	severityCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, v := range data.Vulnerabilities {
		severity := labels.name(v.Severity, "Unknown")
		severityCount[severity]++
	}

	pieData := make([]displayPoint, 0)
	for k, v := range severityCount {
		pieData = append(pieData, displayPoint{Name: k, Value: v, Label: labels.label(k)})
	}

	return &displayChart{Kind: "pie", Title: "Vulnerability Severity", ShowLegend: showLegend, Series: []displaySeries{{Name: "Severity", Data: pieData}}}
}

// generateTopVulnerableSoftwareChart creates a bar chart
func generateTopVulnerableSoftwareChart(outDir string, showLegend bool) *displayChart {
	data := cachedVulnerabilityResponse(outDir)

	softwareVulns := make(map[string]int)
	for _, v := range data.Vulnerabilities {
		if v.Software != nil && v.Software.Product != "" {
			// Create a string representation of the software
			softwareKey := v.Software.Product
			if v.Software.Vendor != "" {
				softwareKey = v.Software.Vendor + " " + softwareKey
			}
			if v.Software.Version != "" {
				softwareKey += " " + v.Software.Version
			}
			softwareVulns[softwareKey]++
		}
	}

	// Convert to arrays for sorting
	type kv struct {
		Key   string
		Value int
	}
	var ss []kv
	for k, v := range softwareVulns {
		ss = append(ss, kv{k, v})
	}
	// Sort desc
	for i := 0; i < len(ss); i++ {
		for j := i + 1; j < len(ss); j++ {
			if ss[j].Value > ss[i].Value {
				ss[i], ss[j] = ss[j], ss[i]
			}
		}
	}

	// Top 10
	if len(ss) > 10 {
		ss = ss[:10]
	}

	xAxis := make([]string, len(ss))
	barData := make([]displayPoint, len(ss))
	for i, item := range ss {
		xAxis[i] = item.Key
		barData[i] = displayPoint{Value: item.Value}
	}

	return &displayChart{Kind: "bar", Title: "Top Vulnerable Software", ShowLegend: showLegend, Categories: xAxis, Series: []displaySeries{{Name: "Vulnerabilities", Data: barData}}}
}
