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
	"encoding/json"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/dreadl0ck/netcap/types"
)

// handleVisualizeTreemap returns display data for treemap chart of audit record types
func (s *Server) handleVisualizeTreemap(w http.ResponseWriter, r *http.Request) {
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

	chart := generateTreemapChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// HandleVisualizeTreemap is an exported handler factory for service mode
func HandleVisualizeTreemap(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		chart := generateTreemapChart(outDir, showLegend)
		writeDisplay(w, r, chart)
	}
}

// handleVisualizeBar3D returns display data for 3D bar chart of audit record types
func (s *Server) handleVisualizeBar3D(w http.ResponseWriter, r *http.Request) {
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

	chart := generateBar3DChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// HandleVisualizeBar3D is an exported handler factory for service mode
func HandleVisualizeBar3D(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		chart := generateBar3DChart(outDir, showLegend)
		writeDisplay(w, r, chart)
	}
}

// handleVisualizeGraph returns display data for graph chart of audit record types
func (s *Server) handleVisualizeGraph(w http.ResponseWriter, r *http.Request) {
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

	// Parse layout parameter (default to "circular")
	layout := sanitizeGraphLayout(r.URL.Query().Get("layout"))

	chart := generateGraphChart(outDir, showLegend, layout)
	writeDisplay(w, r, chart)
}

// HandleVisualizeGraph is an exported handler factory for service mode
func HandleVisualizeGraph(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		// Parse layout parameter (default to "circular")
		layout := sanitizeGraphLayout(r.URL.Query().Get("layout"))

		chart := generateGraphChart(outDir, showLegend, layout)
		writeDisplay(w, r, chart)
	}
}

// handleVisualizeGeo returns display data for geo chart showing IP geolocation distribution
func (s *Server) handleVisualizeGeo(w http.ResponseWriter, r *http.Request) {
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

	chart := generateGeoChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// HandleVisualizeGeo is an exported handler factory for service mode
func HandleVisualizeGeo(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		chart := generateGeoChart(outDir, showLegend)
		writeDisplay(w, r, chart)
	}
}

// handleVisualizeScatter3D returns display data for 3D scatter chart showing connection patterns
func (s *Server) handleVisualizeScatter3D(w http.ResponseWriter, r *http.Request) {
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

	// Parse maxConnections parameter (default to 100000)
	maxConnections := 100000
	if maxConnStr := r.URL.Query().Get("maxConnections"); maxConnStr != "" {
		if val, err := strconv.Atoi(maxConnStr); err == nil && val > 0 {
			maxConnections = val
		}
	}

	chart := generateScatter3DChart(outDir, showLegend, maxConnections)
	writeDisplay(w, r, chart)
}

// HandleVisualizeScatter3D is an exported handler factory for service mode
func HandleVisualizeScatter3D(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		// Parse maxConnections parameter (default to 100000)
		maxConnections := 100000
		if maxConnStr := r.URL.Query().Get("maxConnections"); maxConnStr != "" {
			if val, err := strconv.Atoi(maxConnStr); err == nil && val > 0 {
				maxConnections = val
			}
		}

		chart := generateScatter3DChart(outDir, showLegend, maxConnections)
		writeDisplay(w, r, chart)
	}
}

// handleVisualizeHostsGraph returns display data for network graph showing IP communication patterns
func (s *Server) handleVisualizeHostsGraph(w http.ResponseWriter, r *http.Request) {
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

	// Parse maxNodes parameter (default to 100)
	maxNodes := 100
	maxNodesStr := r.URL.Query().Get("maxNodes")
	if maxNodesStr != "" {
		if parsedMaxNodes, err := strconv.Atoi(maxNodesStr); err == nil && parsedMaxNodes > 0 {
			maxNodes = parsedMaxNodes
		}
	}

	// Parse layout parameter (default to "circular")
	layout := sanitizeGraphLayout(r.URL.Query().Get("layout"))

	chart := generateHostsGraph(outDir, showLegend, maxNodes, layout)
	writeDisplay(w, r, chart)
}

// HandleVisualizeHostsGraph is an exported handler factory for service mode
func HandleVisualizeHostsGraph(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		// Parse showLegend parameter (default to false)
		showLegendStr := r.URL.Query().Get("showLegend")
		showLegend := showLegendStr == "true"

		// Parse maxNodes parameter (default to 100)
		maxNodes := 100
		maxNodesStr := r.URL.Query().Get("maxNodes")
		if maxNodesStr != "" {
			if parsedMaxNodes, err := strconv.Atoi(maxNodesStr); err == nil && parsedMaxNodes > 0 {
				maxNodes = parsedMaxNodes
			}
		}

		// Parse layout parameter (default to "circular")
		layout := sanitizeGraphLayout(r.URL.Query().Get("layout"))

		chart := generateHostsGraph(outDir, showLegend, maxNodes, layout)
		writeDisplay(w, r, chart)
	}
}

// generateTreemapChart creates a treemap chart showing audit record types by count
func generateTreemapChart(outDir string, showLegend bool) *displayChart {
	stats := getAuditRecordStats(outDir)

	// Build treemap data organized by layer
	layerMap := getLayerMap()
	layerNodes := make(map[string]*displayPoint)

	// Initialize layer nodes
	for _, layer := range []string{"Link Layer", "Network Layer", "Transport Layer", "Application Layer", "Abstract Decoders"} {
		layerNodes[layer] = &displayPoint{
			Name:     layer,
			Children: []*displayPoint{},
		}
	}

	// Add protocols to their layers
	for protocol, pstats := range stats {
		layer := layerMap[protocol]
		if layer == "" {
			layer = "Abstract Decoders"
		}

		if node, ok := layerNodes[layer]; ok {
			node.Children = append(node.Children, &displayPoint{
				Name:  protocol,
				Value: int(pstats.Count),
			})
		}
	}

	// Build final tree structure
	treeData := []displayPoint{}
	for _, layer := range []string{"Link Layer", "Network Layer", "Transport Layer", "Application Layer", "Abstract Decoders"} {
		if node, ok := layerNodes[layer]; ok && len(node.Children) > 0 {
			treeData = append(treeData, *node)
		}
	}

	return &displayChart{Kind: "treemap", Title: "Audit Record Types Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Audit Records", Data: treeData}}}
}

// generateBar3DChart creates a 3D bar chart showing audit record types by count
func generateBar3DChart(outDir string, showLegend bool) *displayChart {
	stats := getAuditRecordStats(outDir)
	layerMap := getLayerMap()

	// Define layer order and colors
	layers := []string{"Link Layer", "Network Layer", "Transport Layer", "Application Layer", "Abstract Decoders"}

	// Organize protocols by layer and sort them
	layerProtocols := make(map[string][]string)
	for protocol := range stats {
		layer := layerMap[protocol]
		if layer == "" {
			layer = "Abstract Decoders"
		}
		layerProtocols[layer] = append(layerProtocols[layer], protocol)
	}

	// Sort protocols within each layer alphabetically
	for layer := range layerProtocols {
		protocols := layerProtocols[layer]
		sort.Strings(protocols)
		layerProtocols[layer] = protocols
	}

	// Build list of all protocols in layer order
	var allProtocols []string
	for _, layer := range layers {
		if protos, ok := layerProtocols[layer]; ok {
			allProtocols = append(allProtocols, protos...)
		}
	}

	// Build 3D data with proper indices
	data := make([]displayPoint, 0)
	protocolIdx := 0

	for _, layer := range layers {
		protos := layerProtocols[layer]
		for _, protocol := range protos {
			if pstats, ok := stats[protocol]; ok {
				// Get layer index for coloring
				layerIdx := 0
				for i, l := range layers {
					if l == layer {
						layerIdx = i
						break
					}
				}

				data = append(data, displayPoint{
					Name: protocol,
					Value: []any{
						protocolIdx,  // X: Protocol index
						layerIdx,     // Y: Layer
						pstats.Count, // Z: Count
					},
					Category: layerIdx,
				})
				protocolIdx++
			}
		}
	}

	return &displayChart{Kind: "bar3d", Title: "Audit Record Types by Layer (3D)", ShowLegend: showLegend, XName: "Audit Record Type", YName: "Layer", ZName: "Record Count", Categories: allProtocols, Groups: layers, Series: []displaySeries{{Name: "Audit Records", Data: data}}}
}

// generateGraphChart creates a graph chart showing audit record types as nodes
func generateGraphChart(outDir string, showLegend bool, layout string) *displayChart {
	stats := getAuditRecordStats(outDir)
	layerMap := getLayerMap()

	// Create nodes for each audit record type
	nodes := make([]displayPoint, 0)
	categories := []string{"Link Layer", "Network Layer", "Transport Layer", "Application Layer", "Other"}

	for protocol, pstats := range stats {
		layer := layerMap[protocol]
		if layer == "" {
			layer = "Other"
		}

		// Determine category index
		categoryIdx := 4 // default to "Other"
		for i, cat := range categories {
			if cat == layer {
				categoryIdx = i
				break
			}
		}

		// Node size based on record count (logarithmic scale for better visualization)
		size := float32(10)
		if pstats.Count > 0 {
			size = float32(10 + (pstats.Count / 1000))
			if size > 100 {
				size = 100
			}
		}

		nodes = append(nodes, displayPoint{
			Name:       protocol,
			Value:      float32(pstats.Count),
			SymbolSize: size,
			Category:   categoryIdx,
		})
	}

	// Create links based on protocol hierarchy
	links := make([]displayLink, 0)
	// Link protocols in adjacent layers
	linkLayerProtos := []string{}
	networkLayerProtos := []string{}
	transportLayerProtos := []string{}
	appLayerProtos := []string{}

	for protocol := range stats {
		layer := layerMap[protocol]
		switch layer {
		case "Link Layer":
			linkLayerProtos = append(linkLayerProtos, protocol)
		case "Network Layer":
			networkLayerProtos = append(networkLayerProtos, protocol)
		case "Transport Layer":
			transportLayerProtos = append(transportLayerProtos, protocol)
		case "Application Layer":
			appLayerProtos = append(appLayerProtos, protocol)
		}
	}

	// Link Link Layer -> Network Layer
	for _, link := range linkLayerProtos {
		for _, network := range networkLayerProtos {
			links = append(links, displayLink{
				Source: link,
				Target: network,
			})
		}
	}

	// Link Network Layer -> Transport Layer
	for _, network := range networkLayerProtos {
		for _, transport := range transportLayerProtos {
			links = append(links, displayLink{
				Source: network,
				Target: transport,
			})
		}
	}

	// Link Transport Layer -> Application Layer
	for _, transport := range transportLayerProtos {
		for _, app := range appLayerProtos {
			links = append(links, displayLink{
				Source: transport,
				Target: app,
			})
		}
	}

	return &displayChart{Kind: "graph", Title: "Protocol Relationship Graph", ShowLegend: showLegend, Layout: layout, Links: links, Groups: categories, Series: []displaySeries{{Name: "protocols", Data: nodes}}}
}

// getAuditRecordStats reads audit files and returns record counts
func getAuditRecordStats(outDir string) map[string]ProtocolStats {
	stats := make(map[string]ProtocolStats)

	files, err := os.ReadDir(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to read output directory: %v", err)
		return stats
	}

	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".ncap.gz") {
			continue
		}

		fileName := strings.TrimSuffix(file.Name(), ".ncap.gz")
		parts := strings.Split(fileName, ".")
		if len(parts) < 1 {
			continue
		}

		protocol := parts[0]
		fullPath := filepath.Join(outDir, file.Name())
		fileInfo, err := os.Stat(fullPath)
		if err != nil {
			continue
		}

		count := int64(0)
		bytes := fileInfo.Size()

		// Try to read metadata
		metaPath := fullPath + ".meta.json"
		if metaData, err := os.ReadFile(metaPath); err == nil {
			var meta struct {
				RecordCount int64 `json:"recordCount"`
			}
			if err := json.Unmarshal(metaData, &meta); err == nil && meta.RecordCount > 0 {
				count = meta.RecordCount
			}
		}

		// If no metadata, count records properly instead of estimating
		if count == 0 {
			count = CountRecords(fullPath)
		}

		layer := getLayerMap()[protocol]
		if layer == "" {
			layer = "Custom Abstraction"
		}

		stats[protocol] = ProtocolStats{
			Count: count,
			Bytes: bytes,
			Layer: layer,
		}
	}

	return stats
}

// getLayerMap returns the layer mapping for protocols
func getLayerMap() map[string]string {
	return map[string]string{
		// Link Layer
		"Ethernet":               "Link Layer",
		"Dot1Q":                  "Link Layer",
		"Dot11":                  "Link Layer",
		"LLC":                    "Link Layer",
		"SNAP":                   "Link Layer",
		"ARP":                    "Link Layer",
		"CiscoDiscovery":         "Link Layer",
		"NortelDiscovery":        "Link Layer",
		"LinkLayerDiscovery":     "Link Layer",
		"LinkLayerDiscoveryInfo": "Link Layer",
		"STP":                    "Link Layer",
		"LLDP":                   "Link Layer",
		"PPPoE":                  "Link Layer",
		"PPP":                    "Link Layer",
		// Network Layer
		"IPv4":                         "Network Layer",
		"IPv6":                         "Network Layer",
		"IPv6HopByHop":                 "Network Layer",
		"ICMPv4":                       "Network Layer",
		"ICMPv6":                       "Network Layer",
		"ICMPv6Echo":                   "Network Layer",
		"ICMPv6RouterSolicitation":     "Network Layer",
		"ICMPv6RouterAdvertisement":    "Network Layer",
		"ICMPv6NeighborSolicitation":   "Network Layer",
		"ICMPv6NeighborAdvertisement":  "Network Layer",
		"IGMP":                         "Network Layer",
		"IPSecAH":                      "Network Layer",
		"IPSecESP":                     "Network Layer",
		"GRE":                          "Network Layer",
		"MPLS":                         "Network Layer",
		"OSPFv2":                       "Network Layer",
		"OSPFv3":                       "Network Layer",
		"MLDv2MulticastListenerQuery":  "Network Layer",
		"MLDv2MulticastListenerReport": "Network Layer",
		// Transport Layer
		"QUIC":            "Transport Layer",
		"QUICClientHello": "Transport Layer",
		"TCP":             "Transport Layer",
		"UDP":             "Transport Layer",
		"SCTP":            "Transport Layer",
		// Application Layer
		"HTTP":           "Application Layer",
		"TLS":            "Application Layer",
		"TLSClientHello": "Application Layer",
		"TLSServerHello": "Application Layer",
		"DNS":            "Application Layer",
		"SMTP":           "Application Layer",
		"POP3":           "Application Layer",
		"SSH":            "Application Layer",
		"FTP":            "Application Layer",
		"Telnet":         "Application Layer",
		"SIP":            "Application Layer",
		"NTP":            "Application Layer",
		"DHCPv4":         "Application Layer",
		"DHCPv6":         "Application Layer",
		"DHCP":           "Application Layer",
		"Modbus":         "Application Layer",
		"ENIP":           "Application Layer",
		"CIP":            "Application Layer",
		"Diameter":       "Application Layer",
		"VXLAN":          "Application Layer",
		"Geneve":         "Application Layer",
		"PKTAP":          "Link Layer",
		"TLSRecord":      "Transport Layer",
		"IRC":            "Application Layer",
		"SMB":            "Application Layer",
		"IMAP":           "Application Layer",
		"RADIUS":         "Application Layer",
		"Syslog":         "Application Layer",
		"RDP":            "Application Layer",
		"BGP":            "Application Layer",
		"DNP3":           "Application Layer",
		"SOCKS":          "Application Layer",
		"GTP":            "Application Layer",
		"RMCP":           "Application Layer",
		// Industrial protocols
		"BACnetIP": "Application Layer",
		"OPCUA":    "Application Layer",
		"PROFINET": "Application Layer",
		"S7Comm":   "Application Layer",
		"IEC62351": "Application Layer",
		"MQTTSN":   "Application Layer",
	}
}

// generateGeoChart creates a geo chart showing IP geolocation distribution from IPProfile data
func generateGeoChart(outDir string, showLegend bool) *displayChart {
	geoData := getHostGeolocations(outDir)

	return &displayChart{Kind: "geo", Title: "IP Geolocation Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "IP Locations", Data: geoData}}}
}

// getHostGeolocations reads IPProfile data and extracts geolocation information
func getHostGeolocations(outDir string) []displayPoint {
	geoMap := make(map[string]int) // country/city -> count
	locationCoords := getLocationCoordinates()

	filePath := filepath.Join(outDir, "Host.ncap.gz")

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("[WebUI] IPProfile file not found: %s", filePath)
		return []displayPoint{}
	}

	// Read IPProfile records
	reader, err := NewAuditRecordReader(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open IPProfile file: %v", err)
		return []displayPoint{}
	}
	defer reader.Close()

	// Read header
	_, err = reader.ReadHeader()
	if err != nil {
		log.Printf("[WebUI] Failed to read IPProfile header: %v", err)
		return []displayPoint{}
	}

	// Read records
	for {
		record, err := reader.NextRecord()
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("[WebUI] Error reading IPProfile record: %v", err)
			continue
		}

		// Type assert to IPProfile
		ipProfile, ok := record.(*types.Host)
		if !ok {
			continue
		}

		// Extract geolocation
		geoloc := ipProfile.GetGeolocation()
		if geoloc != "" {
			// Parse geolocation string (format: "US (New York)" or just "US")
			location := parseGeolocation(geoloc)
			if location != "" {
				geoMap[location]++
			}
		}
	}

	// Convert to GeoData slice
	geoData := make([]displayPoint, 0, len(geoMap))
	for location, count := range geoMap {
		if coords, ok := locationCoords[location]; ok {
			geoData = append(geoData, displayPoint{
				Name:  location,
				Value: []float64{coords[0], coords[1], float64(count)},
			})
		}
	}

	return geoData
}

// parseGeolocation extracts country code from geolocation string
func parseGeolocation(geoloc string) string {
	// Format can be "US (New York)" or just "US"
	// For now, we'll use the country code as the key
	if len(geoloc) >= 2 {
		// Extract country code (first 2 characters)
		return geoloc[:2]
	}
	return ""
}

// getMaxGeoCount returns the maximum count from geo data
func getMaxGeoCount(geoData []displayPoint) int {
	max := 0
	for _, data := range geoData {
		if values, ok := data.Value.([]float64); ok && len(values) >= 3 {
			count := int(values[2])
			if count > max {
				max = count
			}
		}
	}
	if max == 0 {
		max = 100 // default max
	}
	return max
}

// handleVisualizeGeoAll returns display data for geo chart showing IP geolocation distribution across all captures
func (s *Server) handleVisualizeGeoAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse showLegend parameter (default to false)
	showLegendStr := r.URL.Query().Get("showLegend")
	showLegend := showLegendStr == "true"

	dirs, status, err := s.resolveChartScopeDirs(r.URL.Query().Get("scope"), r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	chart := s.generateGeoChartAll(showLegend, dirs)
	writeDisplay(w, r, chart)
}

// HandleVisualizeGeoAll is an exported handler factory for service mode
func HandleVisualizeGeoAll() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// This simplified version won't work - need server reference
		http.Error(w, "Not implemented in standalone mode", http.StatusNotImplemented)
	}
}

// generateGeoChartAll creates a geo chart showing IP geolocation distribution from all captures
func (s *Server) generateGeoChartAll(showLegend bool, dirs []string) *displayChart {
	geoData := getCapturesGeolocations(dirs)

	return &displayChart{Kind: "geo", Title: "Global IP Geolocation Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "IP Locations", Data: geoData}}}
}

// getAllCapturesGeolocations aggregates geolocation data from the captures the
// caller may read: its own sessions plus the preloaded demo pcaps.
//
// This used to aggregate GetAllSessions(), so in service mode the chart plotted
// every visitor's uploaded capture into one map.
func getCapturesGeolocations(outputDirs []string) []displayPoint {
	geoMap := make(map[string]int) // country code -> count
	locationCoords := getLocationCoordinates()

	// If no output directories found, return empty data
	if len(outputDirs) == 0 {
		log.Printf("[WebUI] No output directories found for geolocation aggregation")
		return []displayPoint{}
	}

	// Iterate through all output directories and aggregate geolocation data
	for _, dir := range outputDirs {
		filePath := filepath.Join(dir, "Host.ncap.gz")

		// Check if file exists
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			continue
		}

		// Read IPProfile records
		reader, err := NewAuditRecordReader(filePath)
		if err != nil {
			log.Printf("[WebUI] Failed to open IPProfile file %s: %v", filePath, err)
			continue
		}

		// Read header
		_, err = reader.ReadHeader()
		if err != nil {
			log.Printf("[WebUI] Failed to read IPProfile header from %s: %v", filePath, err)
			reader.Close()
			continue
		}

		// Read records
		for {
			record, err := reader.NextRecord()
			if err != nil {
				if err == io.EOF {
					break
				}
				log.Printf("[WebUI] Error reading IPProfile record from %s: %v", filePath, err)
				continue
			}

			// Type assert to IPProfile
			ipProfile, ok := record.(*types.Host)
			if !ok {
				continue
			}

			// Extract geolocation
			geoloc := ipProfile.GetGeolocation()
			if geoloc != "" {
				// Parse geolocation string (format: "US (New York)" or just "US")
				location := parseGeolocation(geoloc)
				if location != "" {
					geoMap[location]++
				}
			}
		}

		reader.Close()
	}

	// Convert to GeoData slice
	geoData := make([]displayPoint, 0, len(geoMap))
	for location, count := range geoMap {
		if coords, ok := locationCoords[location]; ok {
			geoData = append(geoData, displayPoint{
				Name:  location,
				Value: []float64{coords[0], coords[1], float64(count)},
			})
		}
	}

	log.Printf("[WebUI] Aggregated geolocation data from %d directories: %d unique locations", len(outputDirs), len(geoData))
	return geoData
}

// getLocationCoordinates returns a map of country codes to [longitude, latitude] coordinates
func getLocationCoordinates() map[string][]float64 {
	return map[string][]float64{
		// Major countries with their approximate center coordinates [longitude, latitude]
		"US": {-95.71, 37.09},  // United States
		"CN": {104.19, 35.86},  // China
		"JP": {138.25, 36.20},  // Japan
		"DE": {10.45, 51.16},   // Germany
		"GB": {-3.44, 55.38},   // United Kingdom
		"FR": {2.21, 46.23},    // France
		"CA": {-106.35, 56.13}, // Canada
		"AU": {133.77, -25.27}, // Australia
		"BR": {-51.93, -14.24}, // Brazil
		"IN": {78.96, 20.59},   // India
		"RU": {105.32, 61.52},  // Russia
		"IT": {12.57, 41.87},   // Italy
		"ES": {-3.75, 40.46},   // Spain
		"MX": {-102.55, 23.63}, // Mexico
		"KR": {127.77, 37.57},  // South Korea
		"NL": {5.29, 52.13},    // Netherlands
		"SE": {18.64, 60.13},   // Sweden
		"NO": {8.47, 60.47},    // Norway
		"FI": {25.75, 61.92},   // Finland
		"DK": {9.50, 56.26},    // Denmark
		"PL": {19.15, 51.92},   // Poland
		"BE": {4.47, 50.50},    // Belgium
		"CH": {8.23, 46.82},    // Switzerland
		"AT": {14.55, 47.52},   // Austria
		"IE": {-8.24, 53.41},   // Ireland
		"PT": {-8.22, 39.40},   // Portugal
		"GR": {21.82, 39.07},   // Greece
		"CZ": {15.47, 49.82},   // Czech Republic
		"RO": {24.97, 45.94},   // Romania
		"HU": {19.50, 47.16},   // Hungary
		"TR": {35.24, 38.96},   // Turkey
		"IL": {34.85, 31.05},   // Israel
		"SA": {45.08, 23.89},   // Saudi Arabia
		"AE": {53.85, 23.42},   // United Arab Emirates
		"ZA": {22.94, -30.56},  // South Africa
		"EG": {30.80, 26.82},   // Egypt
		"NG": {8.68, 9.08},     // Nigeria
		"KE": {37.91, -0.02},   // Kenya
		"AR": {-63.62, -38.42}, // Argentina
		"CL": {-71.54, -35.68}, // Chile
		"CO": {-74.30, 4.57},   // Colombia
		"PE": {-75.02, -9.19},  // Peru
		"VE": {-66.59, 6.42},   // Venezuela
		"TH": {100.99, 15.87},  // Thailand
		"VN": {108.28, 14.06},  // Vietnam
		"MY": {101.98, 4.21},   // Malaysia
		"SG": {103.82, 1.35},   // Singapore
		"ID": {113.92, -0.79},  // Indonesia
		"PH": {121.77, 12.88},  // Philippines
		"PK": {69.35, 30.38},   // Pakistan
		"BD": {90.36, 23.68},   // Bangladesh
		"NZ": {174.89, -40.90}, // New Zealand
		"UA": {31.17, 48.38},   // Ukraine
		"BY": {27.95, 53.71},   // Belarus
		"RS": {21.01, 44.02},   // Serbia
		"HR": {15.20, 45.10},   // Croatia
		"BG": {25.49, 42.73},   // Bulgaria
		"SK": {19.70, 48.67},   // Slovakia
		"SI": {14.99, 46.15},   // Slovenia
		"LT": {23.88, 55.17},   // Lithuania
		"LV": {24.60, 56.88},   // Latvia
		"EE": {25.01, 58.60},   // Estonia
		"IS": {-19.02, 64.96},  // Iceland
		"LU": {6.13, 49.82},    // Luxembourg
		"MT": {14.38, 35.94},   // Malta
		"CY": {33.43, 35.13},   // Cyprus
		"HK": {114.11, 22.40},  // Hong Kong
		"TW": {120.96, 23.70},  // Taiwan
		"MO": {113.54, 22.20},  // Macau
	}
}

// generateScatter3DChart creates a 3D scatter chart showing connection patterns
func generateScatter3DChart(outDir string, showLegend bool, maxConnections int) *displayChart {
	scatter3DData := getConnectionScatter3DData(outDir, maxConnections)

	return &displayChart{Kind: "scatter3d", Title: "Connection Pattern Analysis (3D)", ShowLegend: showLegend, XName: "Packets (log scale)", YName: "Bytes KB (log scale)", ZName: "Duration (s)", Series: []displaySeries{{Name: "Connections", Data: scatter3DData}}}
}

// getConnectionScatter3DData reads connection data and extracts 3D scatter data
func getConnectionScatter3DData(outDir string, maxConnections int) []displayPoint {
	filePath := filepath.Join(outDir, "Connection.ncap.gz")

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("[WebUI] Connection file not found: %s", filePath)
		return []displayPoint{}
	}

	// Read Connection records
	reader, err := NewAuditRecordReader(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open Connection file: %v", err)
		return []displayPoint{}
	}
	defer reader.Close()

	// Read header
	_, err = reader.ReadHeader()
	if err != nil {
		log.Printf("[WebUI] Failed to read Connection header: %v", err)
		return []displayPoint{}
	}

	data := make([]displayPoint, 0)
	count := 0

	// Read records
	for {
		record, err := reader.NextRecord()
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("[WebUI] Error reading Connection record: %v", err)
			continue
		}

		// Type assert to Connection
		conn, ok := record.(*types.Connection)
		if !ok {
			continue
		}

		// Calculate duration in seconds
		duration := float64(0)
		if conn.TimestampFirst > 0 && conn.TimestampLast > 0 {
			duration = float64(conn.TimestampLast-conn.TimestampFirst) / 1e9
		}

		// Convert bytes to KB for better visualization
		bytesKB := float64(conn.TotalSize) / 1024

		// Use logarithmic scaling for better visualization of varying magnitudes
		// This handles the wide range of connection sizes better than linear normalization
		// +1 to avoid log(0), multiply by 20 to scale into visible range
		packets := math.Log10(float64(conn.NumPackets)+1) * 20
		bytes := math.Log10(bytesKB+1) * 20
		dur := math.Min(duration, 300) // Cap at 5 minutes

		data = append(data, displayPoint{
			Name: conn.SrcIP + " -> " + conn.DstIP,
			Value: []any{
				packets, // Keep as float for better precision
				bytes,
				dur,
			},
		})

		count++
		if count >= maxConnections {
			log.Printf("[WebUI] Connection Pattern Analysis: Reached max connections limit (%d), stopping read", maxConnections)
			break
		}
	}

	log.Printf("[WebUI] Connection Pattern Analysis: Loaded %d connections", count)

	// If no connection data, try IPProfile
	if len(data) == 0 {
		return getHostScatter3DData(outDir)
	}

	return data
}

// getHostScatter3DData reads IPProfile data as fallback for 3D scatter
func getHostScatter3DData(outDir string) []displayPoint {
	filePath := filepath.Join(outDir, "Host.ncap.gz")

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("[WebUI] IPProfile file not found: %s", filePath)
		return []displayPoint{}
	}

	// Read IPProfile records
	reader, err := NewAuditRecordReader(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open IPProfile file: %v", err)
		return []displayPoint{}
	}
	defer reader.Close()

	// Read header
	_, err = reader.ReadHeader()
	if err != nil {
		log.Printf("[WebUI] Failed to read IPProfile header: %v", err)
		return []displayPoint{}
	}

	data := make([]displayPoint, 0)
	maxRecords := 500 // Limit to 500 points for performance

	// Read records
	for range maxRecords {
		record, err := reader.NextRecord()
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("[WebUI] Error reading IPProfile record: %v", err)
			continue
		}

		// Type assert to IPProfile
		ipProfile, ok := record.(*types.Host)
		if !ok {
			continue
		}

		// Convert bytes to KB
		bytesKB := float64(ipProfile.Bytes) / 1024

		// Count unique ports (as a metric of activity diversity)
		uniquePorts := len(ipProfile.SrcPorts) + len(ipProfile.DstPorts)

		// Normalize values for better visualization
		packets := normalizeValue(float64(ipProfile.NumPackets), 0, 10000, 0, 100)
		bytes := normalizeValue(bytesKB, 0, 10000, 0, 100)
		ports := normalizeValue(float64(uniquePorts), 0, 100, 0, 100)

		data = append(data, displayPoint{
			Name: ipProfile.Addr,
			Value: []any{
				int(packets),
				int(bytes),
				int(ports),
			},
		})
	}

	return data
}

// normalizeValue normalizes a value from one range to another
func normalizeValue(value, oldMin, oldMax, newMin, newMax float64) float64 {
	if oldMax == oldMin {
		return newMin
	}
	normalized := ((value-oldMin)/(oldMax-oldMin))*(newMax-newMin) + newMin

	// Clamp to new range
	if normalized < newMin {
		normalized = newMin
	}
	if normalized > newMax {
		normalized = newMax
	}

	return normalized
}

// generateHostsGraph creates a network graph showing IP communication patterns
func generateHostsGraph(outDir string, showLegend bool, maxNodes int, layout string) *displayChart {
	nodes, links := getHostsCommunicationData(outDir, maxNodes)

	return &displayChart{Kind: "graph", Title: "Host Communication Graph", ShowLegend: showLegend, Layout: layout, Links: links, Groups: []string{"Internal Network", "External Network"}, Series: []displaySeries{{Name: "hosts", Data: nodes}}}
}

// getHostsCommunicationData reads connection data and builds a communication graph
func getHostsCommunicationData(outDir string, maxNodes int) ([]displayPoint, []displayLink) {
	filePath := filepath.Join(outDir, "Connection.ncap.gz")

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		log.Printf("[WebUI] Connection file not found: %s", filePath)
		return []displayPoint{}, []displayLink{}
	}

	// Read Connection records
	reader, err := NewAuditRecordReader(filePath)
	if err != nil {
		log.Printf("[WebUI] Failed to open Connection file: %v", err)
		return []displayPoint{}, []displayLink{}
	}
	defer reader.Close()

	// Read header
	_, err = reader.ReadHeader()
	if err != nil {
		log.Printf("[WebUI] Failed to read Connection header: %v", err)
		return []displayPoint{}, []displayLink{}
	}

	// Track unique IPs and their connections
	ipStats := make(map[string]*ipNodeStats)
	connectionPairs := make(map[string]int) // "srcIP->dstIP" -> count

	maxRecords := 5000 // Limit for performance

	// Read records
	for range maxRecords {
		record, err := reader.NextRecord()
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("[WebUI] Error reading Connection record: %v", err)
			continue
		}

		// Type assert to Connection
		conn, ok := record.(*types.Connection)
		if !ok {
			continue
		}

		srcIP := conn.SrcIP
		dstIP := conn.DstIP

		if srcIP == "" || dstIP == "" {
			continue
		}

		// Track IP statistics
		if _, exists := ipStats[srcIP]; !exists {
			ipStats[srcIP] = &ipNodeStats{
				packetsOut: 0,
				packetsIn:  0,
				bytesOut:   0,
				bytesIn:    0,
			}
		}
		if _, exists := ipStats[dstIP]; !exists {
			ipStats[dstIP] = &ipNodeStats{
				packetsOut: 0,
				packetsIn:  0,
				bytesOut:   0,
				bytesIn:    0,
			}
		}

		// Update stats
		ipStats[srcIP].packetsOut += int64(conn.NumPackets)
		ipStats[srcIP].bytesOut += uint64(conn.TotalSize)
		ipStats[dstIP].packetsIn += int64(conn.NumPackets)
		ipStats[dstIP].bytesIn += uint64(conn.TotalSize)

		// Track connection pairs
		pairKey := srcIP + "->" + dstIP
		connectionPairs[pairKey]++
	}

	// Build temporary node list with traffic info for sorting
	type nodeInfo struct {
		ip           string
		stats        *ipNodeStats
		totalPackets int64
	}
	nodeInfos := make([]nodeInfo, 0, len(ipStats))
	for ip, stats := range ipStats {
		totalPackets := stats.packetsIn + stats.packetsOut
		nodeInfos = append(nodeInfos, nodeInfo{
			ip:           ip,
			stats:        stats,
			totalPackets: totalPackets,
		})
	}

	// Sort nodes by total traffic (descending)
	sort.Slice(nodeInfos, func(i, j int) bool {
		return nodeInfos[i].totalPackets > nodeInfos[j].totalPackets
	})

	// Limit to maxNodes
	if len(nodeInfos) > maxNodes {
		nodeInfos = nodeInfos[:maxNodes]
	}

	// Create a set of selected IPs for fast lookup
	selectedIPs := make(map[string]bool, len(nodeInfos))
	for _, info := range nodeInfos {
		selectedIPs[info.ip] = true
	}

	// Build nodes from top N IPs
	nodes := make([]displayPoint, 0, len(nodeInfos))
	for _, info := range nodeInfos {
		// Calculate node size based on total traffic
		nodeSize := float32(20 + (info.totalPackets / 100))
		if nodeSize > 100 {
			nodeSize = 100
		}
		if nodeSize < 15 {
			nodeSize = 15
		}

		// Determine category based on internal/external
		// Node size already indicates traffic volume
		isInternal := isPrivateIP(info.ip)
		category := 0
		if isInternal {
			category = 0 // Internal Network
		} else {
			category = 1 // External Network
		}

		nodes = append(nodes, displayPoint{
			Name:       info.ip,
			SymbolSize: nodeSize,
			Category:   category,
			Value:      float32(info.totalPackets),
		})
	}

	// Build links - only include links between selected nodes
	links := make([]displayLink, 0, len(connectionPairs))
	for pair, count := range connectionPairs {
		// Parse pair
		parts := strings.Split(pair, "->")
		if len(parts) != 2 {
			continue
		}

		// Only include link if both nodes are in the selected set
		if !selectedIPs[parts[0]] || !selectedIPs[parts[1]] {
			continue
		}

		// Link width based on connection count
		linkValue := float32(count)

		links = append(links, displayLink{
			Source: parts[0],
			Target: parts[1],
			Value:  linkValue,
		})
	}

	log.Printf("[WebUI] Generated hosts graph with %d nodes (max: %d) and %d links", len(nodes), maxNodes, len(links))
	return nodes, links
}

// ipNodeStats tracks statistics for a single IP node
type ipNodeStats struct {
	packetsOut int64
	packetsIn  int64
	bytesOut   uint64
	bytesIn    uint64
}

// isPrivateIP checks if an IP address is in a private/internal network range
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	// Check for IPv4 private and special-use ranges
	ipv4 := ip.To4()
	if ipv4 != nil {
		// Use ipv4 (4-byte representation) for correct byte indexing
		// 0.0.0.0/8 (RFC 1122 - "This" Network)
		if ipv4[0] == 0 {
			return true
		}
		// 10.0.0.0/8 (RFC 1918)
		if ipv4[0] == 10 {
			return true
		}
		// 100.64.0.0/10 (RFC 6598 - Shared Address Space/CGN)
		if ipv4[0] == 100 && ipv4[1] >= 64 && ipv4[1] <= 127 {
			return true
		}
		// 127.0.0.0/8 (RFC 1122 - Loopback)
		if ipv4[0] == 127 {
			return true
		}
		// 169.254.0.0/16 (RFC 3927 - Link-Local)
		if ipv4[0] == 169 && ipv4[1] == 254 {
			return true
		}
		// 172.16.0.0/12 (RFC 1918)
		if ipv4[0] == 172 && ipv4[1] >= 16 && ipv4[1] <= 31 {
			return true
		}
		// 192.0.0.0/24 (RFC 6890 - IETF Protocol Assignments)
		if ipv4[0] == 192 && ipv4[1] == 0 && ipv4[2] == 0 {
			return true
		}
		// 192.0.2.0/24 (RFC 5737 - TEST-NET-1)
		if ipv4[0] == 192 && ipv4[1] == 0 && ipv4[2] == 2 {
			return true
		}
		// 192.168.0.0/16 (RFC 1918)
		if ipv4[0] == 192 && ipv4[1] == 168 {
			return true
		}
		// 198.18.0.0/15 (RFC 2544 - Benchmarking)
		if ipv4[0] == 198 && (ipv4[1] == 18 || ipv4[1] == 19) {
			return true
		}
		// 198.51.100.0/24 (RFC 5737 - TEST-NET-2)
		if ipv4[0] == 198 && ipv4[1] == 51 && ipv4[2] == 100 {
			return true
		}
		// 203.0.113.0/24 (RFC 5737 - TEST-NET-3)
		if ipv4[0] == 203 && ipv4[1] == 0 && ipv4[2] == 113 {
			return true
		}
		// 224.0.0.0/4 (RFC 5771 - Multicast)
		if ipv4[0] >= 224 && ipv4[0] <= 239 {
			return true
		}
		// 240.0.0.0/4 (RFC 1112 - Reserved)
		if ipv4[0] >= 240 {
			return true
		}
	} else {
		// Check for IPv6 private and special-use ranges
		// ::/128 (Unspecified)
		if ip.IsUnspecified() {
			return true
		}
		// ::1/128 (Loopback)
		if ip.IsLoopback() {
			return true
		}
		// fc00::/7 (Unique Local Address)
		if ip[0] == 0xfc || ip[0] == 0xfd {
			return true
		}
		// fe80::/10 (Link-Local)
		if ip[0] == 0xfe && (ip[1]&0xc0) == 0x80 {
			return true
		}
		// ff00::/8 (Multicast)
		if ip[0] == 0xff {
			return true
		}
		// 2001:db8::/32 (RFC 3849 - Documentation)
		if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
			return true
		}
	}

	return false
}

// handleVisualizeSankey returns display data for Sankey diagram of protocol hierarchy
func (s *Server) handleVisualizeSankey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	outDir, _ := s.resolveOutDirFromRequest(r)

	if outDir == "" {
		http.Error(w, "No output directory set", http.StatusServiceUnavailable)
		return
	}

	chart := generateSankeyChart(outDir)
	writeDisplay(w, r, chart)
}

// HandleVisualizeSankey is an exported handler factory for service mode
func HandleVisualizeSankey(outDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if outDir == "" {
			http.Error(w, "No output directory set", http.StatusServiceUnavailable)
			return
		}

		chart := generateSankeyChart(outDir)
		writeDisplay(w, r, chart)
	}
}

// generateSankeyChart creates a Sankey diagram showing protocol hierarchy
func generateSankeyChart(outDir string) *displayChart {
	// Build protocol hierarchy
	hierarchy, err := buildProtocolHierarchy(outDir)
	if err != nil {
		log.Printf("[WebUI] Failed to build protocol hierarchy: %v", err)
		hierarchy = &ProtocolHierarchyResponse{
			Links: []SankeyLink{},
			Nodes: []string{},
			Stats: map[string]ProtocolStats{},
		}
	}

	// Convert nodes
	nodes := make([]displayPoint, len(hierarchy.Nodes))
	for i, nodeName := range hierarchy.Nodes {
		nodes[i] = displayPoint{Name: nodeName}
	}

	// Convert links
	links := make([]displayLink, len(hierarchy.Links))
	for i, link := range hierarchy.Links {
		links[i] = displayLink{
			Source: link.Source,
			Target: link.Target,
			Value:  float32(link.Value),
		}
	}

	return &displayChart{Kind: "sankey", Title: "Protocol Hierarchy", ShowLegend: true, Links: links, Schematic: true, Series: []displaySeries{{Name: "Protocol Flow", Data: nodes}}}
}
