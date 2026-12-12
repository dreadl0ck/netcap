package secret

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/dreadl0ck/netcap/internal/osrelease"
)

// An NTLM token's Version names its sender's release whether or not the
// credential harvesters run (V1623-2).
func TestNTLMTokensReportTheSendersRelease(t *testing.T) {
	var got []string
	t.Cleanup(osrelease.SetObserver(func(ip string, r osrelease.Release) { got = append(got, ip+" "+r.Label()) }))
	authenticate := make([]byte, 88)
	copy(authenticate, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(authenticate[8:], 3)
	binary.LittleEndian.PutUint32(authenticate[60:], 0x02000000)
	copy(authenticate[64:], []byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f})
	HarvestHTTPNTLMIdentity("NTLM "+base64.StdEncoding.EncodeToString(authenticate), "10.0.0.5", "10.0.0.80", 50000, 80, 1, "1:x")
	HarvestHTTPNTLMIdentity("Basic dXNlcjpwYXNz", "10.0.0.6", "10.0.0.80", 50001, 80, 1, "1:y")
	if len(got) != 1 || got[0] != "10.0.0.5 Windows 7 / Server 2008 R2 (NT 6.1.7601; NTLM AUTHENTICATE)" {
		t.Fatalf("reported %v", got)
	}
}
