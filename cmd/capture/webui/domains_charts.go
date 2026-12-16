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
	"strings"
)

// handleDomainsTopByQueries returns display data for bar chart showing top domains by query count
func (s *Server) handleDomainsTopByQueries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateDomainsTopByQueriesChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDomainsTLDs returns display data for pie chart showing TLD distribution
func (s *Server) handleDomainsTLDs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	// Parse showLegend parameter (default to true for pie charts)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr != "false"

	chart := generateDomainsTLDsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDomainsRecordTypes returns display data for bar chart showing DNS record type distribution
func (s *Server) handleDomainsRecordTypes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateDomainsRecordTypesChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDomainsSubdomainDistribution returns display data for sunburst chart showing subdomain hierarchy
func (s *Server) handleDomainsSubdomainDistribution(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	chart := generateDomainsSubdomainDistributionChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateDomainsTopByQueriesChart creates a bar chart showing top domains by query count
func generateDomainsTopByQueriesChart(outDir string, showLegend bool) *displayChart {
	domains, err := readDomains(outDir)
	if err != nil {
		domains = []DomainSummary{}
	}

	// Take top 20 domains
	limit := min(len(domains), 20)
	topDomains := domains[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topDomains))
	queriesData := make([]displayPoint, 0, len(topDomains))
	clientsData := make([]displayPoint, 0, len(topDomains))

	for _, domain := range topDomains {
		label := domain.Domain
		if len(label) > 40 {
			// Truncate long domain names
			label = label[:37] + "..."
		}
		xAxis = append(xAxis, label)
		queriesData = append(queriesData, displayPoint{Value: domain.QueryCount})
		clientsData = append(clientsData, displayPoint{Value: domain.UniqueClients})
	}

	return &displayChart{Kind: "bar", Title: "Top Domains by Query Count", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Queries", Data: queriesData}, {Name: "Unique Clients", Data: clientsData}}}
}

// generateDomainsTLDsChart creates a pie chart showing TLD distribution
func generateDomainsTLDsChart(outDir string, showLegend bool) *displayChart {
	domains, err := readDomains(outDir)
	if err != nil {
		domains = []DomainSummary{}
	}

	// Aggregate TLDs
	tldCount := make(map[string]int)
	for _, domain := range domains {
		parts := strings.Split(domain.Domain, ".")
		if len(parts) > 0 {
			tld := parts[len(parts)-1]
			tldCount[tld] += domain.QueryCount
		}
	}

	// Convert to sortable slice
	type tldPair struct {
		name  string
		count int
	}
	tlds := make([]tldPair, 0, len(tldCount))
	for name, count := range tldCount {
		tlds = append(tlds, tldPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(tlds); i++ {
		for j := i + 1; j < len(tlds); j++ {
			if tlds[j].count > tlds[i].count {
				tlds[i], tlds[j] = tlds[j], tlds[i]
			}
		}
	}

	// Prepare data (top 10 + "Other")
	pieData := make([]displayPoint, 0)
	limit := 10
	otherCount := 0
	for i, tld := range tlds {
		if i < limit {
			pieData = append(pieData, displayPoint{
				Name:  "." + tld.name,
				Value: tld.count,
			})
		} else {
			otherCount += tld.count
		}
	}
	if otherCount > 0 {
		pieData = append(pieData, displayPoint{
			Name:  "Other",
			Label: ownedText("Other"),
			Value: otherCount,
		})
	}

	return &displayChart{Kind: "pie", Title: "Top Level Domains (TLDs)", ShowLegend: showLegend, Series: []displaySeries{{Name: "TLDs", Data: pieData}}}
}

// generateDomainsRecordTypesChart creates a bar chart showing DNS record type distribution
func generateDomainsRecordTypesChart(outDir string, showLegend bool) *displayChart {
	domains, err := readDomains(outDir)
	if err != nil {
		domains = []DomainSummary{}
	}

	// Aggregate record types
	recordTypeCount := make(map[string]int)
	for _, domain := range domains {
		for _, rt := range domain.RecordTypes {
			if rt != "" {
				recordTypeCount[rt]++
			}
		}
	}

	// Convert to sortable slice
	type rtPair struct {
		name  string
		count int
	}
	recordTypes := make([]rtPair, 0, len(recordTypeCount))
	for name, count := range recordTypeCount {
		recordTypes = append(recordTypes, rtPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(recordTypes); i++ {
		for j := i + 1; j < len(recordTypes); j++ {
			if recordTypes[j].count > recordTypes[i].count {
				recordTypes[i], recordTypes[j] = recordTypes[j], recordTypes[i]
			}
		}
	}

	// Take top 15
	limit := min(len(recordTypes), 15)
	topRecordTypes := recordTypes[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topRecordTypes))
	barData := make([]displayPoint, 0, len(topRecordTypes))

	for _, rt := range topRecordTypes {
		xAxis = append(xAxis, rt.name)
		barData = append(barData, displayPoint{Value: rt.count})
	}

	return &displayChart{Kind: "bar", Title: "DNS Record Types", ShowLegend: showLegend, Categories: xAxis, YName: "Query Count", Series: []displaySeries{{Name: "Queries", Data: barData}}}
}

// generateDomainsSubdomainDistributionChart creates a pie chart showing subdomain vs domain distribution
func generateDomainsSubdomainDistributionChart(outDir string, showLegend bool) *displayChart {
	domains, err := readDomains(outDir)
	if err != nil {
		domains = []DomainSummary{}
	}

	// Count subdomains vs root domains
	var subdomainQueries, rootDomainQueries int
	for _, domain := range domains {
		if domain.IsSubdomain {
			subdomainQueries += domain.QueryCount
		} else {
			rootDomainQueries += domain.QueryCount
		}
	}

	// Prepare data
	pieData := []displayPoint{
		{Name: "Root Domains", Value: rootDomainQueries, Label: ownedText("Root Domains")},
		{Name: "Subdomains", Value: subdomainQueries, Label: ownedText("Subdomains")},
	}

	return &displayChart{Kind: "pie", Title: "Subdomain Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Domains", Data: pieData}}}
}
