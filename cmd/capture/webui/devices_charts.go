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

// handleDevicesMACVendors returns display data for bar chart showing top MAC vendors
func (s *Server) handleDevicesMACVendors(w http.ResponseWriter, r *http.Request) {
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

	chart := generateDevicesMACVendorsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDevicesHardware returns display data for bar chart showing top hardware/devices
func (s *Server) handleDevicesHardware(w http.ResponseWriter, r *http.Request) {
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

	chart := generateDevicesHardwareChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDevicesOperatingSystems returns display data for pie chart showing operating systems
func (s *Server) handleDevicesOperatingSystems(w http.ResponseWriter, r *http.Request) {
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

	chart := generateDevicesOperatingSystemsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDevicesApplications returns display data for bar chart showing top applications
func (s *Server) handleDevicesApplications(w http.ResponseWriter, r *http.Request) {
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

	chart := generateDevicesApplicationsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleDevicesTrafficDistribution returns display data for pie chart showing device traffic distribution
func (s *Server) handleDevicesTrafficDistribution(w http.ResponseWriter, r *http.Request) {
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

	chart := generateDevicesTrafficDistributionChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateDevicesMACVendorsChart creates a bar chart showing top MAC vendors
func generateDevicesMACVendorsChart(outDir string, showLegend bool) *displayChart {
	devices, err := readDeviceProfiles(outDir)
	if err != nil {
		devices = []DeviceProfileSummary{}
	}

	// Aggregate MAC vendors
	vendorCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, device := range devices {
		vendor := labels.name(device.DeviceManufacturer, "Unknown")
		vendorCount[vendor]++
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

	// Take top 20
	limit := min(len(vendors), 20)
	topVendors := vendors[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topVendors))
	barData := make([]displayPoint, 0, len(topVendors))

	for _, vendor := range topVendors {
		xAxis = append(xAxis, vendor.name)
		barData = append(barData, displayPoint{Value: vendor.count})
	}

	return &displayChart{Kind: "bar", Title: "Top MAC Vendors", ShowLegend: showLegend, Categories: xAxis, YName: "Device Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Devices", Data: barData}}}
}

// generateDevicesHardwareChart creates a bar chart showing top hardware/devices
func generateDevicesHardwareChart(outDir string, showLegend bool) *displayChart {
	devices, err := readDeviceProfiles(outDir)
	if err != nil {
		devices = []DeviceProfileSummary{}
	}

	// Aggregate device types
	deviceTypeCount := make(map[string]int)
	for _, device := range devices {
		for _, deviceType := range device.Devices {
			if deviceType != "" {
				deviceTypeCount[deviceType]++
			}
		}
	}

	labels := newChartLabelSet()
	// If no device types found, show a message
	if len(deviceTypeCount) == 0 {
		deviceTypeCount[labels.name("", "No device types detected")] = 1
	}

	// Convert to sortable slice
	type devicePair struct {
		name  string
		count int
	}
	deviceTypes := make([]devicePair, 0, len(deviceTypeCount))
	for name, count := range deviceTypeCount {
		deviceTypes = append(deviceTypes, devicePair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(deviceTypes); i++ {
		for j := i + 1; j < len(deviceTypes); j++ {
			if deviceTypes[j].count > deviceTypes[i].count {
				deviceTypes[i], deviceTypes[j] = deviceTypes[j], deviceTypes[i]
			}
		}
	}

	// Take top 20
	limit := min(len(deviceTypes), 20)
	topDeviceTypes := deviceTypes[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topDeviceTypes))
	barData := make([]displayPoint, 0, len(topDeviceTypes))

	for _, deviceType := range topDeviceTypes {
		xAxis = append(xAxis, deviceType.name)
		barData = append(barData, displayPoint{Value: deviceType.count})
	}

	return &displayChart{Kind: "bar", Title: "Top Device Types", ShowLegend: showLegend, Categories: xAxis, YName: "Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Devices", Data: barData}}}
}

// generateDevicesOperatingSystemsChart creates a pie chart showing operating systems
func generateDevicesOperatingSystemsChart(outDir string, showLegend bool) *displayChart {
	devices, err := readDeviceProfiles(outDir)
	if err != nil {
		devices = []DeviceProfileSummary{}
	}

	// Aggregate operating systems from device types
	osCount := make(map[string]int)
	for _, device := range devices {
		for _, deviceType := range device.Devices {
			if deviceType != "" {
				// Try to extract OS info from device type
				os := extractOSFromDeviceType(deviceType)
				osCount[os]++
			}
		}
	}

	labels := newChartLabelSet()
	// If no OS data, show a placeholder
	if len(osCount) == 0 {
		osCount[labels.name("", "Unknown OS")] = 1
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

	// Prepare data
	pieData := make([]displayPoint, 0, len(operatingSystems))
	for _, os := range operatingSystems {
		pieData = append(pieData, displayPoint{
			Name:  os.name,
			Label: labels.label(os.name),
			Value: os.count,
		})
	}

	return &displayChart{Kind: "pie", Title: "Operating Systems", ShowLegend: showLegend, Series: []displaySeries{{Name: "Operating Systems", Data: pieData}}}
}

// generateDevicesApplicationsChart creates a bar chart showing top applications
func generateDevicesApplicationsChart(outDir string, showLegend bool) *displayChart {
	devices, err := readDeviceProfiles(outDir)
	if err != nil {
		devices = []DeviceProfileSummary{}
	}

	// Aggregate applications
	appCount := make(map[string]int)
	for _, device := range devices {
		for _, app := range device.Applications {
			if app != "" {
				appCount[app]++
			}
		}
	}

	labels := newChartLabelSet()
	// If no applications found, show a message
	if len(appCount) == 0 {
		appCount[labels.name("", "No applications detected")] = 1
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

	return &displayChart{Kind: "bar", Title: "Top Applications", ShowLegend: showLegend, Categories: xAxis, YName: "Device Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Devices", Data: barData}}}
}

// generateDevicesTrafficDistributionChart creates a pie chart showing traffic distribution
func generateDevicesTrafficDistributionChart(outDir string, showLegend bool) *displayChart {
	devices, err := readDeviceProfiles(outDir)
	if err != nil {
		devices = []DeviceProfileSummary{}
	}

	// Take top 10 devices by traffic
	limit := min(len(devices), 10)
	topDevices := devices[:limit]

	// Prepare data
	pieData := make([]displayPoint, 0, len(topDevices))
	for _, device := range topDevices {
		label := device.MacAddr
		if device.DeviceManufacturer != "" {
			label = device.DeviceManufacturer + " (" + device.MacAddr + ")"
		}
		pieData = append(pieData, displayPoint{
			Name:  label,
			Value: device.Bytes / 1024, // Convert to KB
		})
	}

	// If no devices, show placeholder
	if len(pieData) == 0 {
		pieData = append(pieData, displayPoint{
			Name:  "No devices",
			Label: ownedText("No devices"),
			Value: 0,
		})
	}

	return &displayChart{Kind: "pie", Title: "Traffic Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Traffic", Data: pieData}}}
}

// extractOSFromDeviceType attempts to extract OS information from device type string
func extractOSFromDeviceType(deviceType string) string {
	deviceTypeLower := strings.ToLower(deviceType)

	// Check for common OS keywords
	if strings.Contains(deviceTypeLower, "windows") {
		return "Windows"
	}
	if strings.Contains(deviceTypeLower, "linux") {
		return "Linux"
	}
	if strings.Contains(deviceTypeLower, "macos") || strings.Contains(deviceTypeLower, "mac os") || strings.Contains(deviceTypeLower, "osx") {
		return "macOS"
	}
	if strings.Contains(deviceTypeLower, "ios") || strings.Contains(deviceTypeLower, "iphone") || strings.Contains(deviceTypeLower, "ipad") {
		return "iOS"
	}
	if strings.Contains(deviceTypeLower, "android") {
		return "Android"
	}
	if strings.Contains(deviceTypeLower, "ubuntu") {
		return "Ubuntu"
	}
	if strings.Contains(deviceTypeLower, "debian") {
		return "Debian"
	}
	if strings.Contains(deviceTypeLower, "centos") || strings.Contains(deviceTypeLower, "rhel") {
		return "CentOS/RHEL"
	}
	if strings.Contains(deviceTypeLower, "freebsd") {
		return "FreeBSD"
	}

	// If no specific OS found, return the device type itself or "Other"
	if deviceType != "" {
		return deviceType
	}
	return "Other"
}
