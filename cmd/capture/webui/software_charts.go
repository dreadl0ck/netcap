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

// handleSoftwareTopProducts returns display data for bar chart showing top software products
func (s *Server) handleSoftwareTopProducts(w http.ResponseWriter, r *http.Request) {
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

	chart := generateSoftwareTopProductsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleSoftwareVendors returns display data for pie chart showing vendor distribution
func (s *Server) handleSoftwareVendors(w http.ResponseWriter, r *http.Request) {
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

	chart := generateSoftwareVendorsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleSoftwareOperatingSystems returns display data for bar chart showing operating systems
func (s *Server) handleSoftwareOperatingSystems(w http.ResponseWriter, r *http.Request) {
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

	chart := generateSoftwareOperatingSystemsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleSoftwareVersions returns display data for sunburst chart showing product-version hierarchy
func (s *Server) handleSoftwareVersions(w http.ResponseWriter, r *http.Request) {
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

	chart := generateSoftwareVersionsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateSoftwareTopProductsChart creates a bar chart showing top software products
func generateSoftwareTopProductsChart(outDir string, showLegend bool) *displayChart {
	software, err := readSoftware(outDir)
	if err != nil {
		software = []SoftwareSummary{}
	}

	// Take top 20 software products
	limit := min(len(software), 20)
	topSoftware := software[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topSoftware))
	countData := make([]displayPoint, 0, len(topSoftware))
	devicesData := make([]displayPoint, 0, len(topSoftware))

	for _, sw := range topSoftware {
		label := sw.Product
		if sw.Version != "" {
			label += " " + sw.Version
		}
		if len(label) > 40 {
			label = label[:37] + "..."
		}
		xAxis = append(xAxis, label)
		countData = append(countData, displayPoint{Value: sw.Count})
		devicesData = append(devicesData, displayPoint{Value: len(sw.Devices)})
	}

	return &displayChart{Kind: "bar", Title: "Top Software Products", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Series: []displaySeries{{Name: "Detections", Data: countData}, {Name: "Devices", Data: devicesData}}}
}

// generateSoftwareVendorsChart creates a pie chart showing vendor distribution
func generateSoftwareVendorsChart(outDir string, showLegend bool) *displayChart {
	software, err := readSoftware(outDir)
	if err != nil {
		software = []SoftwareSummary{}
	}

	// Aggregate by vendor
	vendorCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, sw := range software {
		vendor := labels.name(sw.Vendor, "Unknown")
		vendorCount[vendor] += sw.Count
	}

	// Convert to sortable slice
	type vendorPair struct {
		name  string
		count int
	}
	vendors := make([]vendorPair, 0, len(vendorCount))
	for name, count := range vendorCount {
		vendors = append(vendors, vendorPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(vendors); i++ {
		for j := i + 1; j < len(vendors); j++ {
			if vendors[j].count > vendors[i].count {
				vendors[i], vendors[j] = vendors[j], vendors[i]
			}
		}
	}

	// Prepare data (top 10 + "Other")
	pieData := make([]displayPoint, 0)
	limit := 10
	otherCount := 0
	for i, vendor := range vendors {
		if i < limit {
			pieData = append(pieData, displayPoint{
				Name:  vendor.name,
				Label: labels.label(vendor.name),
				Value: vendor.count,
			})
		} else {
			otherCount += vendor.count
		}
	}
	if otherCount > 0 {
		pieData = append(pieData, displayPoint{
			Name:  "Other",
			Label: ownedText("Other"),
			Value: otherCount,
		})
	}

	return &displayChart{Kind: "pie", Title: "Software Vendors", ShowLegend: showLegend, Series: []displaySeries{{Name: "Vendors", Data: pieData}}}
}

// generateSoftwareOperatingSystemsChart creates a bar chart showing operating systems
func generateSoftwareOperatingSystemsChart(outDir string, showLegend bool) *displayChart {
	software, err := readSoftware(outDir)
	if err != nil {
		software = []SoftwareSummary{}
	}

	// Aggregate by OS
	osCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, sw := range software {
		os := labels.name(sw.OS, "Unknown")
		osCount[os] += sw.Count
	}

	// Convert to sortable slice
	type osPair struct {
		name  string
		count int
	}
	operatingSystems := make([]osPair, 0, len(osCount))
	for name, count := range osCount {
		operatingSystems = append(operatingSystems, osPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(operatingSystems); i++ {
		for j := i + 1; j < len(operatingSystems); j++ {
			if operatingSystems[j].count > operatingSystems[i].count {
				operatingSystems[i], operatingSystems[j] = operatingSystems[j], operatingSystems[i]
			}
		}
	}

	// Take top 15
	limit := min(len(operatingSystems), 15)
	topOS := operatingSystems[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topOS))
	barData := make([]displayPoint, 0, len(topOS))

	for _, os := range topOS {
		xAxis = append(xAxis, os.name)
		barData = append(barData, displayPoint{Value: os.count})
	}

	return &displayChart{Kind: "bar", Title: "Operating Systems", ShowLegend: showLegend, Categories: xAxis, YName: "Detection Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Detections", Data: barData}}}
}

// generateSoftwareVersionsChart creates a sunburst chart showing product-version hierarchy
func generateSoftwareVersionsChart(outDir string, showLegend bool) *displayChart {
	software, err := readSoftware(outDir)
	if err != nil {
		software = []SoftwareSummary{}
	}

	// Group by product, then by version
	productVersions := make(map[string]map[string]int)
	products, versionsLabels := newChartLabelSet(), newChartLabelSet()
	for _, sw := range software {
		product := products.name(sw.Product, "Unknown")
		version := versionsLabels.name(sw.Version, "Unknown Version")

		if productVersions[product] == nil {
			productVersions[product] = make(map[string]int)
		}
		productVersions[product][version] += sw.Count
	}

	// Build sunburst data - limit to top 15 products
	type productTotal struct {
		product string
		total   int
	}
	productTotals := make([]productTotal, 0)
	for product, versions := range productVersions {
		total := 0
		for _, count := range versions {
			total += count
		}
		productTotals = append(productTotals, productTotal{product, total})
	}

	// Sort by total descending
	for i := 0; i < len(productTotals); i++ {
		for j := i + 1; j < len(productTotals); j++ {
			if productTotals[j].total > productTotals[i].total {
				productTotals[i], productTotals[j] = productTotals[j], productTotals[i]
			}
		}
	}

	// Take top 15 products
	limit := min(len(productTotals), 15)

	sunburstData := make([]displayPoint, 0)
	for i := 0; i < limit; i++ {
		product := productTotals[i].product
		versions := productVersions[product]

		children := make([]*displayPoint, 0)
		for version, count := range versions {
			children = append(children, &displayPoint{
				Name:  version,
				Label: versionsLabels.label(version),
				Value: float64(count),
			})
		}

		sunburstData = append(sunburstData, displayPoint{
			Name:     product,
			Label:    products.label(product),
			Value:    float64(productTotals[i].total),
			Children: children,
		})
	}

	return &displayChart{Kind: "sunburst", Title: "Software Versions", ShowLegend: showLegend, Series: []displaySeries{{Name: "Software", Data: sunburstData}}}
}

// extractOSFamily returns a simplified OS family name
func extractOSFamily(os string) string {
	osLower := strings.ToLower(os)
	if strings.Contains(osLower, "windows") {
		return "Windows"
	}
	if strings.Contains(osLower, "linux") {
		return "Linux"
	}
	if strings.Contains(osLower, "mac") || strings.Contains(osLower, "osx") {
		return "macOS"
	}
	if strings.Contains(osLower, "ios") {
		return "iOS"
	}
	if strings.Contains(osLower, "android") {
		return "Android"
	}
	if strings.Contains(osLower, "unix") || strings.Contains(osLower, "bsd") {
		return "Unix/BSD"
	}
	if os != "" {
		return os
	}
	return "Unknown"
}
