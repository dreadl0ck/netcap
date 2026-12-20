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
	"fmt"
	"net/http"
)

// handleCertificatesTopIssuers returns display data for bar chart showing top certificate issuers
func (s *Server) handleCertificatesTopIssuers(w http.ResponseWriter, r *http.Request) {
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

	chart := generateCertificatesTopIssuersChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleCertificatesStatusDistribution returns display data for pie chart showing certificate status distribution
func (s *Server) handleCertificatesStatusDistribution(w http.ResponseWriter, r *http.Request) {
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

	chart := generateCertificatesStatusDistributionChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleCertificatesKeyAlgorithms returns display data for bar chart showing key algorithm distribution
func (s *Server) handleCertificatesKeyAlgorithms(w http.ResponseWriter, r *http.Request) {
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

	chart := generateCertificatesKeyAlgorithmsChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// handleCertificatesExpirationTimeline returns display data for scatter chart showing certificate expiration timeline
func (s *Server) handleCertificatesExpirationTimeline(w http.ResponseWriter, r *http.Request) {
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

	chart := generateCertificatesExpirationTimelineChart(outDir, showLegend)
	writeDisplay(w, r, chart)
}

// generateCertificatesTopIssuersChart creates a bar chart showing top certificate issuers
func generateCertificatesTopIssuersChart(outDir string, showLegend bool) *displayChart {
	certificates := cachedCertificateRows(outDir)

	// Aggregate issuers
	issuerCount := make(map[string]int)
	labels := newChartLabelSet()
	for _, cert := range certificates {
		issuer := labels.name(cert.IssuerCommonName, "Unknown")
		issuerCount[issuer]++
	}

	// Convert to sortable slice
	type issuerPair struct {
		name  string
		count int
	}
	issuers := make([]issuerPair, 0, len(issuerCount))
	for name, count := range issuerCount {
		issuers = append(issuers, issuerPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(issuers); i++ {
		for j := i + 1; j < len(issuers); j++ {
			if issuers[j].count > issuers[i].count {
				issuers[i], issuers[j] = issuers[j], issuers[i]
			}
		}
	}

	// Take top 20
	limit := min(len(issuers), 20)
	topIssuers := issuers[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topIssuers))
	barData := make([]displayPoint, 0, len(topIssuers))

	for _, issuer := range topIssuers {
		label := issuer.name
		if len(label) > 40 {
			label = label[:37] + "..."
		}
		xAxis = append(xAxis, label)
		barData = append(barData, displayPoint{Value: issuer.count})
	}

	return &displayChart{Kind: "bar", Title: "Top Certificate Issuers", ShowLegend: showLegend, Categories: xAxis, YName: "Certificate Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Certificates", Data: barData}}}
}

// generateCertificatesStatusDistributionChart creates a pie chart showing certificate status distribution
func generateCertificatesStatusDistributionChart(outDir string, showLegend bool) *displayChart {
	certificates := cachedCertificateRows(outDir)

	// Count by status
	statusCount := make(map[string]int)
	for _, cert := range certificates {
		if cert.AssessmentBasis != "capture-time" || cert.ValidityState == "unavailable" || cert.ValidityState == "" {
			statusCount["Unavailable / legacy assessment"]++
		} else if cert.IsExpired {
			statusCount["Expired"]++
		} else if cert.IsNotYetValid {
			statusCount["Not Yet Valid"]++
		} else if cert.HasWeakSignature || cert.HasShortKeySize {
			statusCount["Weak Security"]++
		} else if cert.IsSelfSigned {
			statusCount["Self-Signed"]++
		} else if cert.DaysUntilExpiration < 30 {
			statusCount["Expiring Soon (<30 days)"]++
		} else {
			statusCount["Valid"]++
		}
	}

	// Prepare data
	pieData := make([]displayPoint, 0)
	for status, count := range statusCount {
		pieData = append(pieData, displayPoint{
			Name:  status,
			Label: ownedText(status),
			Value: count,
		})
	}

	return &displayChart{Kind: "pie", Title: "Certificate Status Distribution", ShowLegend: showLegend, Series: []displaySeries{{Name: "Status", Data: pieData}}}
}

// generateCertificatesKeyAlgorithmsChart creates a bar chart showing public key algorithm distribution
func generateCertificatesKeyAlgorithmsChart(outDir string, showLegend bool) *displayChart {
	certificates := cachedCertificateRows(outDir)

	// Aggregate algorithms with key size
	algoCount := make(map[string]int)
	labels := newChartLabelSet()
	literalAlgorithms := make(map[string]string)
	for _, cert := range certificates {
		algo := labels.name(cert.PublicKeyAlgorithm, "Unknown")
		// Include key size in the label
		label := algo
		if cert.PublicKeySize > 0 {
			label = fmt.Sprintf("%s (%d bits)", algo, cert.PublicKeySize)
			var algorithm any = algo
			if cert.PublicKeyAlgorithm == "" {
				algorithm = chartTextTemplate{Text: "Unknown"}
			}
			labels.fallbacks[label] = chartTextTemplate{Text: "{algorithm} ({bits} bits)", Params: map[string]any{"algorithm": algorithm, "bits": cert.PublicKeySize}}
			if cert.PublicKeyAlgorithm != "" {
				literalAlgorithms[label] = cert.PublicKeyAlgorithm
			}
		}
		algoCount[label]++
	}
	for label, algorithm := range literalAlgorithms {
		template := labels.fallbacks[label].(chartTextTemplate)
		template.Params["algorithm"] = algorithm
	}

	// Convert to sortable slice
	type algoPair struct {
		name  string
		count int
	}
	algos := make([]algoPair, 0, len(algoCount))
	for name, count := range algoCount {
		algos = append(algos, algoPair{name, count})
	}

	// Sort by count descending
	for i := 0; i < len(algos); i++ {
		for j := i + 1; j < len(algos); j++ {
			if algos[j].count > algos[i].count {
				algos[i], algos[j] = algos[j], algos[i]
			}
		}
	}

	// Take top 15
	limit := min(len(algos), 15)
	topAlgos := algos[:limit]

	// Prepare data
	xAxis := make([]string, 0, len(topAlgos))
	barData := make([]displayPoint, 0, len(topAlgos))

	for _, algo := range topAlgos {
		xAxis = append(xAxis, algo.name)
		barData = append(barData, displayPoint{Value: algo.count})
	}

	return &displayChart{Kind: "bar", Title: "Public Key Algorithms", ShowLegend: showLegend, Categories: xAxis, YName: "Certificate Count", Labels: labels.axisLabels(), Series: []displaySeries{{Name: "Certificates", Data: barData}}}
}

// generateCertificatesExpirationTimelineChart creates a scatter chart showing certificate expiration timeline
func generateCertificatesExpirationTimelineChart(outDir string, showLegend bool) *displayChart {
	certificates := cachedCertificateRows(outDir)

	// Filter out expired certificates and prepare data
	// X-axis: Days until expiration, Y-axis: Seen count
	scatterData := make([]displayPoint, 0)

	for _, cert := range certificates {
		// Skip expired or not yet valid certificates
		if cert.AssessmentBasis != "capture-time" || cert.ValidityState != "valid" || cert.IsExpired || cert.IsNotYetValid {
			continue
		}

		// Only show certificates expiring within the next year
		if cert.DaysUntilExpiration > 365 {
			continue
		}

		scatterData = append(scatterData, displayPoint{
			Value: []any{cert.DaysUntilExpiration, cert.SeenCount},
			// Add tooltip with subject name
			Name: cert.SubjectCommonName,
		})
	}

	return &displayChart{Kind: "scatter", Title: "Certificate Expiration Timeline", ShowLegend: showLegend, XName: "Days Until Expiration", YName: "Times Seen", Series: []displaySeries{{Name: "Certificates", Data: scatterData}}}
}
