package tlshello

import (
	"testing"

	"github.com/dreadl0ck/tlsx"
)

func hello(recordVersion, clientVersion tlsx.Version) *tlsx.ClientHello {
	h := &tlsx.ClientHello{
		ALPNs:         []string{"h2"},
		SignatureAlgs: nil,
	}
	h.Version = recordVersion
	h.HandshakeVersion = clientVersion
	h.CipherSuites = []tlsx.CipherSuite{0xc02f, 0xc030}
	h.AllExtensions = []uint16{0, 16}
	h.SNI = "example.com"

	return h
}

// The version field is the hello's own client_version. The record-layer
// version in front of it is frequently 1.0, and the stream decoder fabricates
// one when it deframes a hello, so reading it fingerprinted every TLS 1.0 hello
// as TLS 1.2 and every old-record-version TLS 1.2 hello as TLS 1.0.
func TestJA4UsesClientVersionNotRecordVersion(t *testing.T) {
	tests := []struct {
		name   string
		hello  *tlsx.ClientHello
		alpn   []string
		expect string
	}{
		{"TLS 1.0 hello in a TLS 1.2 record", hello(0x0303, 0x0301), []string{"http/1.1"}, "t10d0202h1_04659ec43a24_000000000000"},
		{"TLS 1.2 hello in a TLS 1.0 record", hello(0x0301, 0x0303), []string{"h2"}, "t12d0202h2_04659ec43a24_000000000000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.hello.ALPNs = tt.alpn
			if got := JA4(tt.hello); got != tt.expect {
				t.Errorf("JA4() = %s, want %s", got, tt.expect)
			}
		})
	}
}

// TLS 1.3 is recognised from the supported_versions extension and nothing else.
func TestJA4RecognisesTLS13OnlyFromSupportedVersions(t *testing.T) {
	// TLS 1.3 cipher suites offered by a client that never advertises 1.3.
	suites := hello(0x0303, 0x0303)
	suites.CipherSuites = []tlsx.CipherSuite{0x1301, 0xc02f}
	if got := JA4(suites)[:3]; got != "t12" {
		t.Errorf("TLS 1.3 cipher suites alone gave %s, want t12", got)
	}

	// A Chrome-style hello: GREASE first, then 1.3 and 1.2.
	chrome := hello(0x0301, 0x0303)
	chrome.AllExtensions = []uint16{0x0a0a, 0, 0x002b, 16}
	chrome.SupportedVersions = []tlsx.Version{0x0a0a, 0x0304, 0x0303}
	if got := JA4(chrome)[:3]; got != "t13" {
		t.Errorf("supported_versions [GREASE 1.3 1.2] gave %s, want t13", got)
	}

	// An extension that lists nothing above 1.2 keeps the client_version.
	legacy := hello(0x0301, 0x0303)
	legacy.AllExtensions = []uint16{0, 0x002b, 16}
	legacy.SupportedVersions = []tlsx.Version{0x0302, 0x0301}
	if got := JA4(legacy)[:3]; got != "t11" {
		t.Errorf("supported_versions [1.1 1.0] gave %s, want t11", got)
	}
}
