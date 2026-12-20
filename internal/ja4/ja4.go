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

// Package ja4 implements BSD-3-Clause-licensed JA4 TLS client fingerprinting.
// JA4+ methods are intentionally isolated from this package and official builds.
package ja4

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// GREASE (Generate Random Extensions And Sustain Extensibility) values
// These are intentionally invalid values used by browsers to test server tolerance
// Reference: RFC 8701
var greaseValues = map[uint16]bool{
	0x0a0a: true, 0x1a1a: true, 0x2a2a: true, 0x3a3a: true,
	0x4a4a: true, 0x5a5a: true, 0x6a6a: true, 0x7a7a: true,
	0x8a8a: true, 0x9a9a: true, 0xaaaa: true, 0xbaba: true,
	0xcaca: true, 0xdada: true, 0xeaea: true, 0xfafa: true,
}

// TLS Extension types to exclude from JA4_c
const (
	ExtensionSNI  uint16 = 0  // Server Name Indication
	ExtensionALPN uint16 = 16 // Application-Layer Protocol Negotiation
)

// isGrease checks if a value is a GREASE value
func isGrease(v uint16) bool {
	return greaseValues[v]
}

// ClientHelloData contains the data needed to compute a JA4 fingerprint
type ClientHelloData struct {
	// Version is the ClientHello client_version. It is not the record-layer
	// version: the JA4 specification calls that the "handshake version" and says
	// to ignore it, and tshark agrees.
	Version             uint16
	CipherSuites        []uint16 // Cipher suites offered
	Extensions          []uint16 // Extension types in wire order, GREASE included
	SNI                 string   // Server Name Indication; the d/i flag follows the extension, see computeJA4a
	ALPNs               []string // Application-Layer Protocol Negotiation values
	SupportedVers       uint16   // Highest non-GREASE supported_versions entry, 0 when absent; see HighestSupportedVersion
	IsQUIC              bool     // Whether this is QUIC (not TCP/TLS)
	SignatureAlgorithms []uint16 // Signature algorithms from extension 13 (signature_algorithms)
}

// ComputeJA4 computes the JA4 fingerprint for a TLS ClientHello
// Format: {ja4_a}_{ja4_b}_{ja4_c}
// Example: t13d1516h2_8daaf6152771_e5627efa2ab1
func ComputeJA4(data *ClientHelloData) string {
	ja4a := computeJA4a(data)
	ja4b := computeJA4b(data.CipherSuites)
	ja4c := computeJA4c(data.Extensions, data.SignatureAlgorithms)

	return fmt.Sprintf("%s_%s_%s", ja4a, ja4b, ja4c)
}

// computeJA4a computes the first part of JA4 (10 characters)
// Format: {protocol}{version}{sni}{cipher_count:2d}{ext_count:2d}{alpn_first}
func computeJA4a(data *ClientHelloData) string {
	// Protocol: t for TCP/TLS, q for QUIC
	protocol := "t"
	if data.IsQUIC {
		protocol = "q"
	}

	// TLS Version
	version := getTLSVersionString(data.Version, data.SupportedVers)

	// SNI: d when the server_name extension is present, i when it is absent.
	// An IP literal inside the extension still counts as present.
	sni := "i"
	if slices.Contains(data.Extensions, ExtensionSNI) || data.SNI != "" {
		sni = "d"
	}

	// Cipher count (without GREASE), capped at 99
	cipherCount := min(countNonGrease(data.CipherSuites), 99)

	// Extension count (without GREASE), capped at 99
	extCount := min(countNonGreaseExtensions(data.Extensions), 99)

	alpn := alpnChars(data.ALPNs)

	return fmt.Sprintf("%s%s%s%02d%02d%s", protocol, version, sni, cipherCount, extCount, alpn)
}

// computeJA4b computes the second part of JA4 (12 character truncated SHA256)
// Hash of sorted cipher suites (GREASE filtered, comma-separated hex)
func computeJA4b(cipherSuites []uint16) string {
	// Filter out GREASE values
	var filtered []uint16
	for _, cs := range cipherSuites {
		if !isGrease(cs) {
			filtered = append(filtered, cs)
		}
	}

	// Sort numerically
	slices.Sort(filtered)

	// Convert to hex strings and join
	var hexStrs []string
	for _, cs := range filtered {
		hexStrs = append(hexStrs, fmt.Sprintf("%04x", cs))
	}

	// Hash and truncate
	return truncatedSHA256(strings.Join(hexStrs, ","))
}

// computeJA4c computes the third part of JA4 (12 character truncated SHA256)
// Hash of sorted extensions (GREASE, SNI, ALPN filtered, comma-separated hex)
// followed by underscore and signature algorithms (if present)
func computeJA4c(extensions []uint16, signatureAlgorithms []uint16) string {
	// Filter out GREASE, SNI, and ALPN
	var filtered []uint16
	for _, ext := range extensions {
		if !isGrease(ext) && ext != ExtensionSNI && ext != ExtensionALPN {
			filtered = append(filtered, ext)
		}
	}

	// Sort numerically
	slices.Sort(filtered)

	// Convert to hex strings and join
	var hexStrs []string
	for _, ext := range filtered {
		hexStrs = append(hexStrs, fmt.Sprintf("%04x", ext))
	}

	extStr := strings.Join(hexStrs, ",")

	// Add signature algorithms if present (after underscore)
	if len(signatureAlgorithms) > 0 {
		var sigStrs []string
		for _, sig := range signatureAlgorithms {
			sigStrs = append(sigStrs, fmt.Sprintf("%04x", sig))
		}
		extStr += "_" + strings.Join(sigStrs, ",")
	}

	// Hash and truncate
	return truncatedSHA256(extStr)
}

// getTLSVersionString returns the JA4 version field: the highest
// supported_versions entry when that extension is present, otherwise the
// ClientHello client_version.
func getTLSVersionString(version, supportedVers uint16) string {
	if supportedVers != 0 {
		version = supportedVers
	}

	switch version {
	case 0x0304:
		return "13" // TLS 1.3
	case 0x0303:
		return "12" // TLS 1.2
	case 0x0302:
		return "11" // TLS 1.1
	case 0x0301:
		return "10" // TLS 1.0
	case 0x0300:
		return "s3" // SSL 3.0
	case 0x0002:
		return "s2" // SSL 2.0
	case 0xfeff:
		return "d1" // DTLS 1.0
	case 0xfefd:
		return "d2" // DTLS 1.2
	case 0xfefc:
		return "d3" // DTLS 1.3
	default:
		return "00"
	}
}

// HighestSupportedVersion returns the highest non-GREASE entry of a
// supported_versions extension, or 0 when the extension is absent or lists
// only GREASE. Feed the result to ClientHelloData.SupportedVers.
func HighestSupportedVersion[V ~uint16](versions []V) uint16 {
	var highest uint16
	for _, v := range versions {
		if value := uint16(v); !isGrease(value) && value > highest {
			highest = value
		}
	}
	return highest
}

// alpnChars returns the two ALPN characters of JA4_a: the first and last
// character of the first ALPN value, "00" when there is none. A value whose
// first or last byte is not ASCII alphanumeric is replaced by the first and
// last hex digit of its bytes, so a one-byte value is doubled ("x" is "xx").
func alpnChars(alpns []string) string {
	if len(alpns) == 0 || alpns[0] == "" {
		return "00"
	}

	value := alpns[0]
	first, last := value[0], value[len(value)-1]
	if isAlphanumeric(first) && isAlphanumeric(last) {
		return string([]byte{first, last})
	}

	digits := hex.EncodeToString([]byte(value))

	return string([]byte{digits[0], digits[len(digits)-1]})
}

func isAlphanumeric(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

// countNonGrease counts values that are not GREASE
func countNonGrease(values []uint16) int {
	count := 0
	for _, v := range values {
		if !isGrease(v) {
			count++
		}
	}
	return count
}

// countNonGreaseExtensions counts extensions that are not GREASE
func countNonGreaseExtensions(extensions []uint16) int {
	count := 0
	for _, ext := range extensions {
		if !isGrease(ext) {
			count++
		}
	}
	return count
}

// truncatedSHA256 computes SHA256 and returns first 12 hex characters
func truncatedSHA256(input string) string {
	if input == "" {
		return "000000000000"
	}
	hash := sha256.Sum256([]byte(input))
	return hex.EncodeToString(hash[:])[:12]
}

// ParseCipherSuites converts int32 slice to uint16 slice
func ParseCipherSuites(ciphers []int32) []uint16 {
	result := make([]uint16, len(ciphers))
	for i, c := range ciphers {
		result[i] = uint16(c)
	}
	return result
}

// ParseExtensions converts int32 slice to uint16 slice
func ParseExtensions(extensions []int32) []uint16 {
	result := make([]uint16, len(extensions))
	for i, e := range extensions {
		result[i] = uint16(e)
	}
	return result
}

// FormatJA4 formats a JA4 fingerprint for display
func FormatJA4(fingerprint string) string {
	return fingerprint
}

// ValidateJA4 checks if a JA4 fingerprint has the correct format
func ValidateJA4(fingerprint string) bool {
	parts := strings.Split(fingerprint, "_")
	if len(parts) != 3 {
		return false
	}
	// JA4_a should be 10 chars, JA4_b and JA4_c should be 12 chars each
	return len(parts[0]) == 10 && len(parts[1]) == 12 && len(parts[2]) == 12
}

// JA4Raw returns the raw (unhashed) JA4 fingerprint for debugging
// Format: {ja4_a}_{sorted_ciphers}_{sorted_extensions_signature_algorithms}
func JA4Raw(data *ClientHelloData) string {
	ja4a := computeJA4a(data)

	// Raw cipher suites (filtered and sorted numerically)
	var filteredCiphers []uint16
	for _, cs := range data.CipherSuites {
		if !isGrease(cs) {
			filteredCiphers = append(filteredCiphers, cs)
		}
	}
	slices.Sort(filteredCiphers)
	var ciphers []string
	for _, cs := range filteredCiphers {
		ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
	}

	// Raw extensions (filtered and sorted numerically)
	var filteredExts []uint16
	for _, ext := range data.Extensions {
		if !isGrease(ext) && ext != ExtensionSNI && ext != ExtensionALPN {
			filteredExts = append(filteredExts, ext)
		}
	}
	slices.Sort(filteredExts)
	var exts []string
	for _, ext := range filteredExts {
		exts = append(exts, fmt.Sprintf("%04x", ext))
	}

	extStr := strings.Join(exts, ",")

	// Add signature algorithms if present
	if len(data.SignatureAlgorithms) > 0 {
		var sigStrs []string
		for _, sig := range data.SignatureAlgorithms {
			sigStrs = append(sigStrs, fmt.Sprintf("%04x", sig))
		}
		extStr += "_" + strings.Join(sigStrs, ",")
	}

	return fmt.Sprintf("%s_%s_%s", ja4a, strings.Join(ciphers, ","), extStr)
}
