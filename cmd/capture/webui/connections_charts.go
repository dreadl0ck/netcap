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

// handleConnectionsTopByTraffic returns display data for bar chart showing top connections by traffic
func (s *Server) handleConnectionsTopByTraffic(w http.ResponseWriter, r *http.Request) {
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

	release := admitConnectionResponse(w, r)
	if release == nil {
		return
	}
	defer release()
	snapshot := serveConnectionSnapshot(w, r, outDir)
	if snapshot == nil {
		return
	}
	rows, ok := countryChartRows(w, r, outDir, snapshot.currentRows())
	if !ok {
		return
	}
	chart := generateConnectionsTopByTrafficChart(rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleConnectionsProtocols returns display data for pie chart showing protocol distribution
func (s *Server) handleConnectionsProtocols(w http.ResponseWriter, r *http.Request) {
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

	release := admitConnectionResponse(w, r)
	if release == nil {
		return
	}
	defer release()
	snapshot := serveConnectionSnapshot(w, r, outDir)
	if snapshot == nil {
		return
	}
	rows, ok := countryChartRows(w, r, outDir, snapshot.currentRows())
	if !ok {
		return
	}
	chart := generateConnectionsProtocolsChart(rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleConnectionsApplications returns display data for bar chart showing top applications
func (s *Server) handleConnectionsApplications(w http.ResponseWriter, r *http.Request) {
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

	release := admitConnectionResponse(w, r)
	if release == nil {
		return
	}
	defer release()
	snapshot := serveConnectionSnapshot(w, r, outDir)
	if snapshot == nil {
		return
	}
	rows, ok := countryChartRows(w, r, outDir, snapshot.currentRows())
	if !ok {
		return
	}
	chart := generateConnectionsApplicationsChart(rows, showLegend)
	writeDisplay(w, r, chart)
}

// handleConnectionsDuration returns display data for scatter chart showing connection duration vs size
func (s *Server) handleConnectionsDuration(w http.ResponseWriter, r *http.Request) {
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

	release := admitConnectionResponse(w, r)
	if release == nil {
		return
	}
	defer release()
	snapshot := serveConnectionSnapshot(w, r, outDir)
	if snapshot == nil {
		return
	}
	rows, ok := countryChartRows(w, r, outDir, snapshot.currentRows())
	if !ok {
		return
	}
	chart := generateConnectionsDurationChart(rows, showLegend)
	writeDisplay(w, r, chart)
}

// generateConnectionsTopByTrafficChart creates a bar chart showing top connections by traffic
func generateConnectionsTopByTrafficChart(connections []ConnectionSummary, showLegend bool) *displayChart {

	// Take top 20 connections
	limit := min(len(connections), 20)
	topConnections := connections[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topConnections))
	packetsData := make([]displayPoint, 0, len(topConnections))
	bytesData := make([]displayPoint, 0, len(topConnections))

	for _, conn := range topConnections {
		label := conn.SrcIP + ":" + conn.SrcPort + " → " + conn.DstIP + ":" + conn.DstPort
		if len(label) > 40 {
			// Truncate long labels
			label = label[:37] + "..."
		}
		xAxis = append(xAxis, label)
		packetsData = append(packetsData, displayPoint{Value: conn.NumPackets})
		bytesData = append(bytesData, displayPoint{Value: conn.TotalSize / 1024}) // Convert to KB
	}

	return &displayChart{Kind: "bar", Title: "Top Connections by Traffic", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Packets", Data: packetsData}, {Name: "Bytes (KB)", Data: bytesData}}}
}

// generateConnectionsProtocolsChart creates a pie chart showing protocol distribution
func generateConnectionsProtocolsChart(connections []ConnectionSummary, showLegend bool) *displayChart {

	// Aggregate protocols (use TransportProto or ApplicationProto)
	protoCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, conn := range connections {
		proto := conn.TransportProto
		if conn.ApplicationProto != "" {
			proto = conn.ApplicationProto
		}
		proto = labels.name(proto, "Unknown")
		protoCount[proto]++
	}

	// Convert to sortable slice
	type protoPair struct {
		name  string
		count int
	}
	protos := make([]protoPair, 0, len(protoCount))
	for name, count := range protoCount {
		protos = append(protos, protoPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(protos); i++ {
		for j := i + 1; j < len(protos); j++ {
			if protos[j].count > protos[i].count {
				protos[i], protos[j] = protos[j], protos[i]
			}
		}
	}

	// Prepare data (top 10 + "Other")
	pieData := make([]displayPoint, 0)
	limit := 10
	otherCount := 0
	for i, proto := range protos {
		if i < limit {
			pieData = append(pieData, displayPoint{
				Name:  proto.name,
				Label: labels.label(proto.name),
				Value: proto.count,
			})
		} else {
			otherCount += proto.count
		}
	}
	if otherCount > 0 {
		pieData = append(pieData, displayPoint{
			Name:  "Other",
			Label: ownedText("Other"),
			Value: otherCount,
		})
	}

	return &displayChart{Kind: "pie", Title: "Protocol Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Protocols", Data: pieData}}}
}

// generateConnectionsApplicationsChart creates a bar chart showing top applications
func generateConnectionsApplicationsChart(connections []ConnectionSummary, showLegend bool) *displayChart {

	// Aggregate applications
	appCount := make(map[string]int)
	for _, conn := range connections {
		for _, app := range conn.Applications {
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

	return &displayChart{Kind: "bar", Title: "Top Applications", ShowLegend: showLegend, Categories: xAxis, YName: "Connection Count", Series: []displaySeries{{Name: "Connections", Data: barData}}}
}

// generateConnectionsDurationChart creates a scatter chart showing connection duration vs size
func generateConnectionsDurationChart(connections []ConnectionSummary, showLegend bool) *displayChart {

	// Prepare scatter data: [duration (seconds), size (KB)]
	// Limit to reasonable sample size for performance
	limit := min(len(connections), 1000)
	sampleConns := connections[:limit]

	scatterData := make([]displayPoint, 0, len(sampleConns))
	for _, conn := range sampleConns {
		durationSeconds := float64(conn.Duration) / 1e9 // Convert nanoseconds to seconds
		sizeKB := float64(conn.TotalSize) / 1024
		scatterData = append(scatterData, displayPoint{
			Value: []any{durationSeconds, sizeKB},
		})
	}

	return &displayChart{Kind: "scatter", Title: "Connection Duration vs Size", ShowLegend: showLegend, XName: "Duration (seconds)", YName: "Size (KB)", Series: []displaySeries{{Name: "Connections", Data: scatterData}}}
}
