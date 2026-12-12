package smb

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/dreadl0ck/netcap/internal/osrelease"
)

// ntlmChallenge is an NTLMSSP CHALLENGE carrying Version 6.1.7601.
func ntlmChallenge() []byte {
	m := make([]byte, 56)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint32(m[20:], 0x02000000|0x00080000)
	copy(m[48:], []byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f})
	return m
}

func utf16z(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return append(out, 0, 0)
}

// sessionSetupAndX builds an SMB1 SESSION_SETUP_ANDX with extended security.
func sessionSetupAndX(response bool, blob []byte, nativeOS, lanMan string) []byte {
	frame := make([]byte, 33)
	copy(frame, "\xffSMB")
	frame[4] = SMB1_COM_SESSION_SETUP_ANDX
	if response {
		frame[9] = 0x80
		binary.LittleEndian.PutUint32(frame[5:], 0xC0000016)
	}
	binary.LittleEndian.PutUint16(frame[10:], 0x8000|0x0800)
	params := make([]byte, 8)
	params[0] = 0xff
	binary.LittleEndian.PutUint16(params[6:], uint16(len(blob)))
	frame[32] = byte(len(params) / 2)
	frame = append(frame, params...)
	data := append([]byte(nil), blob...)
	if (35+len(params)+len(data))%2 != 0 {
		data = append(data, 0)
	}
	data = append(data, utf16z(nativeOS)...)
	data = append(data, utf16z(lanMan)...)
	frame = binary.LittleEndian.AppendUint16(frame, uint16(len(data)))
	return append(frame, data...)
}

func observeReleases(t *testing.T) *[]string {
	t.Helper()
	var got []string
	t.Cleanup(osrelease.SetObserver(func(ip string, r osrelease.Release) { got = append(got, ip+" "+r.Label()) }))
	return &got
}

// The server's SESSION_SETUP response names its release twice, in the NTLM
// CHALLENGE and in NativeOS; a client's own NativeOS is attacker-chosen and
// ignored (V1623-2).
func TestSMB1SessionSetupReportsTheServerRelease(t *testing.T) {
	got := observeReleases(t)
	s := newTestSMBReader()
	if err := s.parseSMB1Message(sessionSetupAndX(false, nil, "Windows 2000 2195", "Windows 2000 5.0"), true); err != nil {
		t.Fatal(err)
	}
	if err := s.parseSMB1Message(sessionSetupAndX(true, ntlmChallenge()[:55], "Windows 7 Enterprise 7601 Service Pack 1", "Windows 7 Enterprise 6.1"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.parseSMB1Message(sessionSetupAndX(true, ntlmChallenge(), "Windows 7 Enterprise 7601 Service Pack 1", "Windows 7 Enterprise 6.1"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.parseSMB1Message(sessionSetupAndX(true, nil, "Unix", "Samba 3.6.25"), false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"192.168.1.2 Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)",
		"192.168.1.2 Windows 7 / Server 2008 R2 (NT 6.1.7601; NTLM CHALLENGE)",
		"192.168.1.2 Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)",
	}
	if len(*got) != len(want) {
		t.Fatalf("reported %v", *got)
	}
	for i := range want {
		if (*got)[i] != want[i] {
			t.Fatalf("report %d: %q, want %q", i, (*got)[i], want[i])
		}
	}
}

// SMB2 carries NTLM in the session setup security buffer: the CHALLENGE in a
// response describes the server, a NEGOTIATE in a request the client.
func TestSMB2SessionSetupReportsNTLMVersionsPerDirection(t *testing.T) {
	got := observeReleases(t)
	s := newTestSMBReader()
	negotiate := make([]byte, 40)
	copy(negotiate, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(negotiate[8:], 1)
	binary.LittleEndian.PutUint32(negotiate[12:], 0x02000000)
	copy(negotiate[32:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 0x0f}) // 10.0.19041
	s.parseSMB2SessionSetup(append(make([]byte, 24), negotiate...), false, 0)
	s.parseSMB2SessionSetup(append(make([]byte, 8), ntlmChallenge()...), true, 0xC0000016)
	// A CHALLENGE in a request is not the server's.
	s.parseSMB2SessionSetup(ntlmChallenge(), false, 0)
	if len(*got) != 2 || (*got)[0] != "192.168.1.1 Windows 10 or later (NT 10.0.19041; NTLM NEGOTIATE)" || (*got)[1] != "192.168.1.2 Windows 7 / Server 2008 R2 (NT 6.1.7601; NTLM CHALLENGE)" {
		t.Fatalf("reported %v", *got)
	}
}
