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

// handleHostsTopTalkers returns display data for bar chart showing top hosts by traffic
func (s *Server) handleHostsTopTalkers(w http.ResponseWriter, r *http.Request) {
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

	chart := generateHostsTopTalkersChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleHostsTrafficDistribution returns display data for pie chart showing internal vs external traffic
func (s *Server) handleHostsTrafficDistribution(w http.ResponseWriter, r *http.Request) {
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

	chart := generateHostsTrafficDistributionChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleHostsApplications returns display data for bar chart showing top applications
func (s *Server) handleHostsApplications(w http.ResponseWriter, r *http.Request) {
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

	chart := generateHostsApplicationsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleHostsProtocols returns display data for sunburst chart showing protocol distribution
func (s *Server) handleHostsProtocols(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	// Parse showLegend parameter (default to true)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr != "false"

	chart := generateHostsProtocolsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateHostsTopTalkersChart creates a bar chart showing top hosts by traffic
func generateHostsTopTalkersChart(outDir string, showLegend bool) *displayChart {
	hosts, err := readHosts(outDir)
	if err != nil {
		hosts = []HostSummary{}
	}

	// Take top 20 hosts
	limit := min(len(hosts), 20)
	topHosts := hosts[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topHosts))
	packetsData := make([]displayPoint, 0, len(topHosts))
	bytesData := make([]displayPoint, 0, len(topHosts))

	for _, host := range topHosts {
		xAxis = append(xAxis, host.Addr)
		packetsData = append(packetsData, displayPoint{Value: host.NumPackets})
		bytesData = append(bytesData, displayPoint{Value: host.Bytes / 1024}) // Convert to KB
	}

	return &displayChart{Kind: "bar", Title: "Top Hosts by Traffic", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Packets", Data: packetsData}, {Name: "Bytes (KB)", Data: bytesData}}}
}

// generateHostsTrafficDistributionChart creates a pie chart showing internal vs external traffic
func generateHostsTrafficDistributionChart(outDir string, showLegend bool) *displayChart {
	hosts, err := readHosts(outDir)
	if err != nil {
		hosts = []HostSummary{}
	}

	// Aggregate internal vs external traffic
	var internalPackets, externalPackets int64
	var internalBytes, externalBytes uint64

	for _, host := range hosts {
		if host.IsInternal {
			internalPackets += host.NumPackets
			internalBytes += host.Bytes
		} else {
			externalPackets += host.NumPackets
			externalBytes += host.Bytes
		}
	}

	// Prepare data
	pieData := make([]displayPoint, 0, 4)
	pieData = append(pieData, displayPoint{
		Name:  "Internal Packets",
		Label: ownedText("Internal Packets"),
		Value: internalPackets,
	})
	pieData = append(pieData, displayPoint{
		Name:  "External Packets",
		Label: ownedText("External Packets"),
		Value: externalPackets,
	})
	pieData = append(pieData, displayPoint{
		Name:  "Internal Bytes",
		Label: ownedText("Internal Bytes"),
		Value: internalBytes / 1024, // Convert to KB
	})
	pieData = append(pieData, displayPoint{
		Name:  "External Bytes",
		Label: ownedText("External Bytes"),
		Value: externalBytes / 1024, // Convert to KB
	})

	return &displayChart{Kind: "pie", Title: "Traffic Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Traffic", Data: pieData}}}
}

// generateHostsApplicationsChart creates a bar chart showing top applications
func generateHostsApplicationsChart(outDir string, showLegend bool) *displayChart {
	hosts, err := readHosts(outDir)
	if err != nil {
		hosts = []HostSummary{}
	}

	// Aggregate applications
	appCount := make(map[string]int)
	for _, host := range hosts {
		for _, app := range host.Applications {
			if app != "" {
				appCount[app]++
			}
		}
	}

	// Convert to sortable slice
	type appPair struct {
		name  string
		count int
	}
	apps := make([]appPair, 0, len(appCount))
	for name, count := range appCount {
		apps = append(apps, appPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(apps); i++ {
		for j := i + 1; j < len(apps); j++ {
			if apps[j].count > apps[i].count {
				apps[i], apps[j] = apps[j], apps[i]
			}
		}
	}

	// Take top 20
	limit := min(len(apps), 20)
	topApps := apps[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topApps))
	barData := make([]displayPoint, 0, len(topApps))

	for _, app := range topApps {
		xAxis = append(xAxis, app.name)
		barData = append(barData, displayPoint{Value: app.count})
	}

	return &displayChart{Kind: "bar", Title: "Top Applications", ShowLegend: showLegend, Categories: xAxis, YName: "Host Count", Series: []displaySeries{{Name: "Hosts", Data: barData}}}
}

// generateHostsProtocolsChart creates a sunburst chart showing protocol distribution
func generateHostsProtocolsChart(outDir string, showLegend bool) *displayChart {
	hosts, err := readHosts(outDir)
	if err != nil {
		hosts = []HostSummary{}
	}

	// Aggregate protocols by category
	categoryProtos := make(map[string]map[string]uint64)
	labels := newChartLabelSet()

	for _, host := range hosts {
		for _, proto := range host.TopProtocols {
			category := labels.name(proto.Category, "Uncategorized")

			if categoryProtos[category] == nil {
				categoryProtos[category] = make(map[string]uint64)
			}
			categoryProtos[category][proto.Name] += proto.Packets
		}
	}

	// Build sunburst data
	sunburstData := make([]displayPoint, 0)

	for category, protos := range categoryProtos {
		children := make([]*displayPoint, 0)
		for name, packets := range protos {
			children = append(children, &displayPoint{
				Name:  name,
				Value: float64(packets),
			})
		}

		// Calculate category total
		var categoryTotal uint64
		for _, packets := range protos {
			categoryTotal += packets
		}

		sunburstData = append(sunburstData, displayPoint{
			Name:     category,
			Label:    labels.label(category),
			Value:    float64(categoryTotal),
			Children: children,
		})
	}

	return &displayChart{Kind: "sunburst", Title: "Protocol Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Protocols", Data: sunburstData}}}
}
