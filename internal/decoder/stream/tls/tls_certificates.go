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

package tls

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/internal/decoder"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

// certificateEntry wraps a TLSCertificate with additional metadata
type certificateEntry struct {
	sync.Mutex
	*types.TLSCertificate
}

// atomicCertMap contains all certificates and provides synchronized access
type atomicCertMap struct {
	sync.Mutex
	Items map[string]*certificateEntry // Key is SHA256 fingerprint
}

// Size returns the number of elements in the Items map
func (a *atomicCertMap) Size() int {
	a.Lock()
	defer a.Unlock()
	return len(a.Items)
}

var certificates = &atomicCertMap{
	Items: make(map[string]*certificateEntry),
}

// ResetCertificates clears all certificates from memory
// This should be called when resetting state between processing different files
func ResetCertificates() {
	certificates.Lock()
	certificates.Items = make(map[string]*certificateEntry)
	certificates.Unlock()
}

// AddOrUpdateCertificate adds a new certificate or updates an existing one
// Returns true if this is a new certificate, false if it was updated
// Exported for testing
func AddOrUpdateCertificate(cert *types.TLSCertificate) bool {
	return addOrUpdateCertificate(cert)
}

// addOrUpdateCertificate is the internal implementation
func addOrUpdateCertificate(cert *types.TLSCertificate) bool {
	certificates.Lock()
	defer certificates.Unlock()

	fingerprint := cert.SHA256Fingerprint
	if cert.AssessmentBasis != "" {
		identity, _ := json.Marshal([]any{fingerprint, cert.CommunityID, cert.CertificateSender, cert.Timestamp, cert.ChainIndex, cert.SrcIP, cert.DstIP, cert.SrcPort, cert.DstPort})
		fingerprint = string(identity)
	}
	if cert.TCPObservation != "" {
		fingerprint += "\x00" + cert.TCPObservation
	}
	if entry, exists := certificates.Items[fingerprint]; exists {
		// Update existing certificate
		entry.Lock()
		firstSeen := min(entry.FirstSeen, cert.Timestamp)
		lastSeen := max(entry.LastSeen, cert.Timestamp)
		seenCount := entry.SeenCount + 1
		if cert.Timestamp < entry.Timestamp || (cert.Timestamp == entry.Timestamp && certificateObservationKey(cert) < certificateObservationKey(entry.TLSCertificate)) {
			entry.TLSCertificate = cert
		}
		entry.FirstSeen = firstSeen
		entry.LastSeen = lastSeen
		entry.SeenCount = seenCount
		entry.Unlock()

		tlsLog.Debug("Updated existing certificate",
			zap.String("fingerprint", fingerprint),
			zap.Int64("seenCount", entry.SeenCount),
		)
		return false
	}

	// Add new certificate
	cert.FirstSeen = cert.Timestamp
	cert.LastSeen = cert.Timestamp
	cert.SeenCount = 1

	certificates.Items[fingerprint] = &certificateEntry{
		TLSCertificate: cert,
	}

	tlsLog.Info("Added new certificate",
		zap.String("fingerprint", fingerprint),
		zap.String("subject", cert.SubjectCommonName),
		zap.String("issuer", cert.IssuerCommonName),
	)

	return true
}

func certificateObservationKey(cert *types.TLSCertificate) string {
	return cert.CommunityID + "\x00" + cert.SrcIP + "\x00" + cert.DstIP + "\x00" + fmt.Sprint(cert.SrcPort, "\x00", cert.DstPort)
}

// flushCertificates writes all cached certificates in fingerprint order. The
// writer serializes records anyway, and the order stays the same between runs.
func flushCertificates(d *decoder.StreamDecoder) {
	tlsLog.Info("Flushing certificates", zap.Int("count", certificates.Size()))

	certificates.Lock()
	defer certificates.Unlock()
	fingerprints := make([]string, 0, len(certificates.Items))
	for fingerprint := range certificates.Items {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)

	written := 0
	for _, fingerprint := range fingerprints {
		cert := certificates.Items[fingerprint]
		if d != nil && d.Writer != nil {
			if err := d.Writer.Write(cert.TLSCertificate); err != nil {
				tlsLog.Error("Failed to write certificate",
					zap.String("fingerprint", cert.SHA256Fingerprint),
					zap.Error(err),
				)
			} else {
				atomic.AddInt64(&d.NumRecordsWritten, 1)
			}
		}
		written++
		if !decoderconfig.Instance.Quiet {
			utils.ClearLine()
			fmt.Print("processing remaining TLSCertificate audit records... ", "(", written, "/", len(fingerprints), ")")
		}
	}

	if !decoderconfig.Instance.Quiet {
		utils.ClearLine()
		fmt.Println("Flushed", written, "TLSCertificate audit records")
	}
}

// GetCertificateCount returns the number of certificates in the cache
// Exported for testing
func GetCertificateCount() int {
	return certificates.Size()
}

// GetCertificate returns a certificate by its SHA256 fingerprint
// Exported for testing
func GetCertificate(fingerprint string) *types.TLSCertificate {
	certificates.Lock()
	defer certificates.Unlock()

	if entry, exists := certificates.Items[fingerprint]; exists {
		return entry.TLSCertificate
	}
	var earliest *types.TLSCertificate
	for _, entry := range certificates.Items {
		cert := entry.TLSCertificate
		if cert.SHA256Fingerprint == fingerprint && (earliest == nil || cert.Timestamp < earliest.Timestamp || (cert.Timestamp == earliest.Timestamp && certificateObservationKey(cert) < certificateObservationKey(earliest))) {
			earliest = cert
		}
	}
	return earliest
}
