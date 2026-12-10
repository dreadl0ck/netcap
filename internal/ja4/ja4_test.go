/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package ja4

import (
	"testing"
)

func TestComputeJA4(t *testing.T) {
	tests := []struct {
		name     string
		data     *ClientHelloData
		wantA    string // JA4_a part
		validate bool   // Whether result should pass validation
	}{
		{
			name: "Chrome TLS 1.3",
			data: &ClientHelloData{
				Version: 0x0303, // TLS 1.2 in handshake
				CipherSuites: []uint16{
					0x1301, 0x1302, 0x1303, // TLS 1.3 ciphers
					0xc02b, 0xc02f, 0xc02c, 0xc030, // TLS 1.2 ciphers
					0xcca9, 0xcca8,
					0x0a0a, // GREASE - should be filtered
				},
				Extensions: []uint16{
					0x0000, // SNI - should be filtered from JA4_c
					0x0017, 0x0023, 0x000d, 0x0005, 0x0033, 0x002b,
					0x002d, 0x0010, // ALPN - should be filtered from JA4_c
					0x001b, 0x0029,
					0x1a1a, // GREASE - should be filtered
				},
				SNI:           "example.com",
				ALPNs:         []string{"h2", "http/1.1"},
				SupportedVers: 0x0304, // TLS 1.3
			},
			wantA:    "t13d",
			validate: true,
		},
		{
			name: "TLS 1.2 without SNI",
			data: &ClientHelloData{
				Version: 0x0303,
				CipherSuites: []uint16{
					0xc02b, 0xc02f, 0xc02c, 0xc030,
				},
				Extensions: []uint16{
					0x0017, 0x0023, 0x000d,
				},
				SNI:           "",
				ALPNs:         []string{},
				SupportedVers: 0,
			},
			wantA:    "t12i",
			validate: true,
		},
		{
			name: "IP address as SNI",
			data: &ClientHelloData{
				Version: 0x0303,
				CipherSuites: []uint16{
					0xc02b, 0xc02f,
				},
				Extensions: []uint16{
					0x0000, 0x0017,
				},
				SNI:           "192.168.1.1",
				ALPNs:         []string{"http/1.1"},
				SupportedVers: 0,
			},
			wantA:    "t12d", // the flag follows the extension, not what the name looks like
			validate: true,
		},
		{
			name: "QUIC",
			data: &ClientHelloData{
				Version: 0x0303,
				CipherSuites: []uint16{
					0x1301, 0x1302, 0x1303,
				},
				Extensions: []uint16{
					0x0000, 0x002b, 0x0033,
				},
				SNI:           "quic.example.com",
				ALPNs:         []string{"h3"},
				SupportedVers: 0x0304,
				IsQUIC:        true,
			},
			wantA:    "q13d",
			validate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ComputeJA4(tt.data)

			// Check JA4_a prefix
			if len(result) < 4 || result[:4] != tt.wantA {
				t.Errorf("ComputeJA4() JA4_a = %s, want prefix %s", result, tt.wantA)
			}

			// Check format validation
			if tt.validate && !ValidateJA4(result) {
				t.Errorf("ComputeJA4() result %s failed validation", result)
			}

			t.Logf("JA4 = %s", result)
		})
	}
}

func TestIsGrease(t *testing.T) {
	greaseVals := []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0xfafa}
	nonGreaseVals := []uint16{0x0000, 0x1301, 0xc02f, 0xffff}

	for _, v := range greaseVals {
		if !isGrease(v) {
			t.Errorf("isGrease(0x%04x) = false, want true", v)
		}
	}

	for _, v := range nonGreaseVals {
		if isGrease(v) {
			t.Errorf("isGrease(0x%04x) = true, want false", v)
		}
	}
}

func TestGetTLSVersionString(t *testing.T) {
	tests := []struct {
		version       uint16
		supportedVers uint16
		want          string
	}{
		{0x0304, 0, "13"},
		{0x0303, 0x0304, "13"}, // TLS 1.3 via supported_versions
		{0x0303, 0, "12"},
		{0x0302, 0, "11"},
		{0x0301, 0, "10"},
		{0x0300, 0, "s3"},
		{0x0002, 0, "s2"},
		{0xfeff, 0, "d1"},
		{0xfefd, 0, "d2"},
		{0xfefc, 0, "d3"},
		{0x0000, 0, "00"},
		// supported_versions wins whenever it is present, whatever it holds.
		{0x0303, 0x0302, "11"},
		{0x0303, 0x7f1c, "00"}, // an unassigned draft value is not mapped
		{0x0301, 0x0304, "13"},
	}

	for _, tt := range tests {
		got := getTLSVersionString(tt.version, tt.supportedVers)
		if got != tt.want {
			t.Errorf("getTLSVersionString(0x%04x, 0x%04x) = %s, want %s",
				tt.version, tt.supportedVers, got, tt.want)
		}
	}
}

func TestTruncatedSHA256(t *testing.T) {
	// Empty string should return zeros
	result := truncatedSHA256("")
	if result != "000000000000" {
		t.Errorf("truncatedSHA256(\"\") = %s, want 000000000000", result)
	}

	// Non-empty should return 12 char hex
	result = truncatedSHA256("test")
	if len(result) != 12 {
		t.Errorf("truncatedSHA256(\"test\") length = %d, want 12", len(result))
	}
}

func TestValidateJA4(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"t13d1516h2_8daaf6152771_e5627efa2ab1", true},
		{"q13d0305h3_abcdef123456_fedcba654321", true},
		{"invalid", false},
		{"t13d1516h2_short_e5627efa2ab1", false},
		{"t13d1516h2_8daaf6152771", false}, // Missing part
	}

	for _, tt := range tests {
		got := ValidateJA4(tt.input)
		if got != tt.want {
			t.Errorf("ValidateJA4(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestParseHelpers(t *testing.T) {
	ciphers := []int32{0x1301, 0x1302, 0xc02f}
	parsed := ParseCipherSuites(ciphers)

	if len(parsed) != 3 {
		t.Errorf("ParseCipherSuites length = %d, want 3", len(parsed))
	}
	if parsed[0] != 0x1301 {
		t.Errorf("ParseCipherSuites[0] = 0x%04x, want 0x1301", parsed[0])
	}

	exts := []int32{0x0000, 0x0017, 0x000d}
	parsedExts := ParseExtensions(exts)

	if len(parsedExts) != 3 {
		t.Errorf("ParseExtensions length = %d, want 3", len(parsedExts))
	}
}

// The expected values below were produced by tshark 4.6.6 (tls.handshake.ja4)
// on hellos carrying exactly these fields, so they pin Netcap to the
// reference implementation rather than to itself. Every hello offers the
// ciphers c02f and c030 (JA4_b 04659ec43a24) unless it says otherwise.
func TestComputeJA4MatchesTshark(t *testing.T) {
	ciphers := []uint16{0xc02f, 0xc030}
	sniALPN := []uint16{ExtensionSNI, ExtensionALPN}

	tests := []struct {
		name string
		data ClientHelloData
		want string
	}{
		{"TLS 1.0 hello without supported_versions and ALPN http/1.1",
			ClientHelloData{Version: 0x0301, CipherSuites: ciphers, Extensions: sniALPN, SNI: "example.com", ALPNs: []string{"http/1.1"}},
			"t10d0202h1_04659ec43a24_000000000000"},
		{"TLS 1.2 hello with ALPN h2",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: sniALPN, SNI: "example.com", ALPNs: []string{"h2"}},
			"t12d0202h2_04659ec43a24_000000000000"},
		{"IP literal in the server_name extension is still d",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: sniALPN, SNI: "192.0.2.7", ALPNs: []string{"h2"}},
			"t12d0202h2_04659ec43a24_000000000000"},
		{"empty server_name extension is still d",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: sniALPN, ALPNs: []string{"h2"}},
			"t12d0202h2_04659ec43a24_000000000000"},
		{"supported_versions [GREASE 1.2 1.1] picks 1.2",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: []uint16{0x002b}, SupportedVers: HighestSupportedVersion([]uint16{0x0a0a, 0x0303, 0x0302})},
			"t12i020100_04659ec43a24_b9a491fefe05"},
		{"supported_versions [1.1 1.0] picks 1.1",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: []uint16{0x002b}, SupportedVers: HighestSupportedVersion([]uint16{0x0302, 0x0301})},
			"t11i020100_04659ec43a24_b9a491fefe05"},
		{"supported_versions with a draft value is unmapped",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: []uint16{0x002b}, SupportedVers: HighestSupportedVersion([]uint16{0x7f1c, 0x0303})},
			"t00i020100_04659ec43a24_b9a491fefe05"},
		{"GREASE-only supported_versions falls back to client_version",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: []uint16{0x002b}, SupportedVers: HighestSupportedVersion([]uint16{0x0a0a})},
			"t12i020100_04659ec43a24_b9a491fefe05"},
		{"signature algorithms keep their order and their GREASE value",
			ClientHelloData{Version: 0x0303, CipherSuites: ciphers, Extensions: []uint16{0x000d}, SignatureAlgorithms: []uint16{0x0403, 0x2a2a, 0x0804}},
			"t12i020100_04659ec43a24_f930cf996592"},
		{"SSL 3.0", ClientHelloData{Version: 0x0300, CipherSuites: ciphers}, "ts3i020000_04659ec43a24_000000000000"},
		{"TLS 1.1", ClientHelloData{Version: 0x0302, CipherSuites: ciphers}, "t11i020000_04659ec43a24_000000000000"},
		{"unassigned client_version", ClientHelloData{Version: 0x0305, CipherSuites: ciphers}, "t00i020000_04659ec43a24_000000000000"},
		{"TLS 1.3 client_version", ClientHelloData{Version: 0x0304, CipherSuites: ciphers}, "t13i020000_04659ec43a24_000000000000"},
		{"no extensions at all", ClientHelloData{Version: 0x0303, CipherSuites: ciphers}, "t12i020000_04659ec43a24_000000000000"},
		{"SCSV and 0xFE00 are counted and hashed",
			ClientHelloData{Version: 0x0303, CipherSuites: []uint16{0xc02f, 0x00ff, 0xfe00}},
			"t12i030000_65fbe66cb9ef_000000000000"},
		{"120 ciphers: the count is capped at 99, the hash covers all",
			ClientHelloData{Version: 0x0303, CipherSuites: sequence(0x0100, 120)},
			"t12i990000_78cd3e4e4f62_000000000000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ComputeJA4(&tt.data); got != tt.want {
				t.Errorf("ComputeJA4() = %s, want %s", got, tt.want)
			}
		})
	}
}

func sequence(start uint16, n int) []uint16 {
	out := make([]uint16, n)
	for i := range out {
		out[i] = start + uint16(i)
	}
	return out
}

// GREASE values are invisible to every part of the fingerprint.
func TestComputeJA4IgnoresGreaseCiphersAndExtensions(t *testing.T) {
	plain := ClientHelloData{Version: 0x0303, CipherSuites: []uint16{0xc02f, 0xc030}, Extensions: []uint16{ExtensionSNI, 0x000d, ExtensionALPN}, ALPNs: []string{"h2"}}
	greased := plain
	greased.CipherSuites = []uint16{0x0a0a, 0xc02f, 0xdada, 0xc030}
	greased.Extensions = []uint16{0x1a1a, ExtensionSNI, 0x000d, 0xfafa, ExtensionALPN}

	if got, want := ComputeJA4(&greased), ComputeJA4(&plain); got != want {
		t.Errorf("GREASE changed the fingerprint: %s, want %s", got, want)
	}
}

func TestJA4RawShowsTheHashedInputs(t *testing.T) {
	tests := []struct {
		name string
		data ClientHelloData
		want string
	}{
		{"no extension hash input", ClientHelloData{Version: 0x0301, CipherSuites: []uint16{0xc02f, 0xc030}, Extensions: []uint16{ExtensionSNI, ExtensionALPN}, SNI: "example.com", ALPNs: []string{"http/1.1"}},
			"t10d0202h1_c02f,c030_"},
		{"signature algorithms follow the extensions", ClientHelloData{Version: 0x0303, CipherSuites: []uint16{0xc02f, 0xc030}, Extensions: []uint16{0x000d}, SignatureAlgorithms: []uint16{0x0403, 0x2a2a, 0x0804}},
			"t12i020100_c02f,c030_000d_0403,2a2a,0804"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := JA4Raw(&tt.data); got != tt.want {
				t.Errorf("JA4Raw() = %s, want %s", got, tt.want)
			}
		})
	}
}

// The ALPN vectors from the JA4 specification, plus the real protocols that
// the 2026-12 retest found fingerprinted with their first two characters.
func TestAlpnChars(t *testing.T) {
	tests := []struct {
		name  string
		alpns []string
		want  string
	}{
		{"none", nil, "00"},
		{"empty value", []string{""}, "00"},
		{"h2", []string{"h2"}, "h2"},
		{"http/1.1 uses first and last", []string{"http/1.1", "h2"}, "h1"},
		{"h3", []string{"h3"}, "h3"},
		{"h3-29", []string{"h3-29"}, "h9"},
		{"doq", []string{"doq"}, "dq"},
		{"dot", []string{"dot"}, "dt"},
		{"ntske/1", []string{"ntske/1"}, "n1"},
		{"single character is doubled", []string{"x"}, "xx"},
		{"spec: AB", []string{"\xab"}, "ab"},
		{"spec: AB CD", []string{"\xab\xcd"}, "ad"},
		{"spec: 30 AB", []string{"0\xab"}, "3b"},
		{"spec: 20", []string{" "}, "20"},
		{"spec: 20 61", []string{" a"}, "21"},
		{"spec: 61 20", []string{"a "}, "60"},
		{"spec: 30 31 AB CD", []string{"01\xab\xcd"}, "3d"},
		{"spec: 30 AB CD 31 has alphanumeric ends", []string{"0\xab\xcd1"}, "01"},
		{"only the first value counts", []string{"spdy/3", "h2"}, "s3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := alpnChars(tt.alpns); got != tt.want {
				t.Errorf("alpnChars(%q) = %q, want %q", tt.alpns, got, tt.want)
			}
		})
	}
}

func TestHighestSupportedVersion(t *testing.T) {
	type version uint16 // tlsx.Version is a named uint16

	tests := []struct {
		name string
		in   []version
		want uint16
	}{
		{"nil", nil, 0},
		{"empty", []version{}, 0},
		{"GREASE only", []version{0x0a0a, 0xfafa}, 0},
		{"GREASE first", []version{0x0a0a, 0x0304, 0x0303}, 0x0304},
		{"order does not matter", []version{0x0303, 0x0304}, 0x0304},
		{"a draft value outranks 1.2", []version{0x7f1c, 0x0303}, 0x7f1c},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HighestSupportedVersion(tt.in); got != tt.want {
				t.Errorf("HighestSupportedVersion(%v) = 0x%04x, want 0x%04x", tt.in, got, tt.want)
			}
		})
	}
}
