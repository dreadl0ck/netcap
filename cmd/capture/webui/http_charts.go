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
	"log"
	"net/http"
	"sort"
)

// handleHTTPTopHosts returns display data for bar chart showing top hosts by request count
func (s *Server) handleHTTPTopHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	httpRecords, err := readHTTP(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to read HTTP records for chart: %v", err)
		http.Error(w, "Failed to read HTTP records", http.StatusInternalServerError)
		return
	}

	// Count requests per host
	hostCounts := make(map[string]int)
	for _, h := range httpRecords {
		if h.Host != "" {
			hostCounts[h.Host]++
		}
	}

	// Sort by count
	type hostCount struct {
		host  string
		count int
	}
	hostList := make([]hostCount, 0, len(hostCounts))
	for host, count := range hostCounts {
		hostList = append(hostList, hostCount{host, count})
	}
	sort.Slice(hostList, func(i, j int) bool {
		return hostList[i].count > hostList[j].count
	})

	// Take top 20
	limit := min(len(hostList), 20)
	hostList = hostList[:limit]

	// Check if legend should be shown
	showLegend := r.URL.Query().Get("showLegend") != "false"

	// Prepare chart data

	xAxis := make([]string, len(hostList))
	yAxis := make([]displayPoint, len(hostList))

	for i, hc := range hostList {
		xAxis[i] = hc.host
		yAxis[i] = displayPoint{Value: hc.count}
	}

	writeDisplay(w, r, &displayChart{Kind: "bar", Title: "Top HTTP Hosts", ShowLegend: showLegend, Categories: xAxis, YName: "Requests", Series: []displaySeries{{Name: "Requests", Data: yAxis}}})
}

// handleHTTPStatusCodes returns display data for pie chart showing status code distribution
func (s *Server) handleHTTPStatusCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	httpRecords, err := readHTTP(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to read HTTP records for chart: %v", err)
		http.Error(w, "Failed to read HTTP records", http.StatusInternalServerError)
		return
	}

	// Count status code groups
	statusGroups := make(map[string]int)
	for _, h := range httpRecords {
		if h.StatusCode >= 200 && h.StatusCode < 300 {
			statusGroups["2xx Success"]++
		} else if h.StatusCode >= 300 && h.StatusCode < 400 {
			statusGroups["3xx Redirect"]++
		} else if h.StatusCode >= 400 && h.StatusCode < 500 {
			statusGroups["4xx Client Error"]++
		} else if h.StatusCode >= 500 {
			statusGroups["5xx Server Error"]++
		} else {
			statusGroups["Other"]++
		}
	}

	// Check if legend should be shown
	showLegend := r.URL.Query().Get("showLegend") != "false"

	// Prepare chart data

	pieData := make([]displayPoint, 0, len(statusGroups))
	for status, count := range statusGroups {
		pieData = append(pieData, displayPoint{
			Name:  status,
			Label: ownedText(status),
			Value: count,
		})
	}

	writeDisplay(w, r, &displayChart{Kind: "pie", Title: "HTTP Status Code Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Status Codes", Data: pieData}}})
}

// handleHTTPMethods returns display data for bar chart showing HTTP method distribution
func (s *Server) handleHTTPMethods(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	httpRecords, err := readHTTP(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to read HTTP records for chart: %v", err)
		http.Error(w, "Failed to read HTTP records", http.StatusInternalServerError)
		return
	}

	// Count methods
	methodCounts := make(map[string]int)
	for _, h := range httpRecords {
		if h.Method != "" {
			methodCounts[h.Method]++
		}
	}

	// Sort by count
	type methodCount struct {
		method string
		count  int
	}
	methodList := make([]methodCount, 0, len(methodCounts))
	for method, count := range methodCounts {
		methodList = append(methodList, methodCount{method, count})
	}
	sort.Slice(methodList, func(i, j int) bool {
		return methodList[i].count > methodList[j].count
	})

	// Check if legend should be shown
	showLegend := r.URL.Query().Get("showLegend") != "false"

	// Prepare chart data

	xAxis := make([]string, len(methodList))
	yAxis := make([]displayPoint, len(methodList))

	for i, mc := range methodList {
		xAxis[i] = mc.method
		yAxis[i] = displayPoint{Value: mc.count}
	}

	writeDisplay(w, r, &displayChart{Kind: "bar", Title: "HTTP Request Methods", ShowLegend: showLegend, Categories: xAxis, YName: "Requests", Series: []displaySeries{{Name: "Requests", Data: yAxis}}})
}

// handleHTTPContentTypes returns display data for pie chart showing content type distribution
func (s *Server) handleHTTPContentTypes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	httpRecords, err := readHTTP(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to read HTTP records for chart: %v", err)
		http.Error(w, "Failed to read HTTP records", http.StatusInternalServerError)
		return
	}

	// Count content types (simplified)
	contentTypeCounts := make(map[string]int)
	labels := newChartLabelSet()
	for _, h := range httpRecords {
		if h.ContentType != "" {
			// Simplify content type to just the main type
			ct := h.ContentType
			if idx := len(ct); idx > 0 {
				// Extract just the main part (before semicolon)
				if semiIdx := 0; semiIdx < len(ct) {
					for i, c := range ct {
						if c == ';' {
							ct = ct[:i]
							break
						}
					}
				}
				contentTypeCounts[ct]++
				labels.name(ct, "")
			}
		} else {
			contentTypeCounts["unknown"]++
			labels.name("", "unknown")
		}
	}

	// Sort by count and take top 15
	type ctCount struct {
		contentType string
		count       int
	}
	ctList := make([]ctCount, 0, len(contentTypeCounts))
	for ct, count := range contentTypeCounts {
		ctList = append(ctList, ctCount{ct, count})
	}
	sort.Slice(ctList, func(i, j int) bool {
		return ctList[i].count > ctList[j].count
	})

	// Limit to top 15
	limit := min(len(ctList), 15)
	ctList = ctList[:limit]

	// Check if legend should be shown
	showLegend := r.URL.Query().Get("showLegend") != "false"

	// Prepare chart data

	pieData := make([]displayPoint, len(ctList))
	for i, ct := range ctList {
		pieData[i] = displayPoint{
			Name:  ct.contentType,
			Label: labels.label(ct.contentType),
			Value: ct.count,
		}
	}

	writeDisplay(w, r, &displayChart{Kind: "pie", Title: "HTTP Content Types", ShowLegend: showLegend, Series: []displaySeries{{Name: "Content Types", Data: pieData}}})
}
