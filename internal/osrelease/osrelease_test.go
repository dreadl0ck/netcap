package osrelease

import (
	"encoding/binary"
	"testing"
)

// ntlmMessage builds an NTLMSSP message of the given type with a Version field.
func ntlmMessage(typ uint32, flags uint32, version [8]byte) []byte {
	sizes := map[uint32][2]int{1: {12, 32}, 2: {20, 48}, 3: {60, 64}}
	m := make([]byte, sizes[typ][1]+8+16)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], typ)
	binary.LittleEndian.PutUint32(m[sizes[typ][0]:], flags)
	copy(m[sizes[typ][1]:], version[:])
	return append([]byte("prefix"), m...)
}

func TestNTLMVersion(t *testing.T) {
	const withVersion = 0x02000000 | 0x00080000
	win7 := [8]byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f} // 6.1.7601
	for _, c := range []struct {
		name   string
		data   []byte
		ok     bool
		source string
		rank   int
	}{
		{"challenge", ntlmMessage(2, withVersion, win7), true, "NTLM CHALLENGE", RankAnnounced},
		{"negotiate", ntlmMessage(1, withVersion, win7), true, "NTLM NEGOTIATE", RankClaimed},
		{"authenticate", ntlmMessage(3, withVersion, win7), true, "NTLM AUTHENTICATE", RankClaimed},
		{"no version flag", ntlmMessage(2, 0x00080000, win7), false, "", 0},
		{"Samba build 0", ntlmMessage(2, withVersion, [8]byte{6, 1, 0, 0, 0, 0, 0, 0x0f}), false, "", 0},
		{"wrong revision", ntlmMessage(2, withVersion, [8]byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0a}), false, "", 0},
		{"unknown release", ntlmMessage(2, withVersion, [8]byte{7, 0, 0xb1, 0x1d, 0, 0, 0, 0x0f}), false, "", 0},
		{"truncated", ntlmMessage(2, withVersion, win7)[:40], false, "", 0},
		{"no NTLMSSP", []byte("hello"), false, "", 0},
	} {
		r, ok := NTLMVersion(c.data)
		if ok != c.ok || ok && (r.Major != 6 || r.Minor != 1 || r.Build != 7601 || r.Source != c.source || r.Rank != c.rank) {
			t.Errorf("%s: %+v %v", c.name, r, ok)
		}
	}
}

func TestNativeOS(t *testing.T) {
	for _, c := range []struct {
		nativeOS, lanMan string
		major, minor     int
		build            int
	}{
		{"Windows 7 Enterprise 7601 Service Pack 1", "Windows 7 Enterprise 6.1", 6, 1, 7601},
		{"Windows Server 2008 R2 Standard 7601 Service Pack 1", "", 6, 1, 7601},
		{"Windows Server 2012 R2 Standard 9600", "", 6, 3, 9600},
		{"Windows 8.1 Pro 9600", "", 6, 3, 9600},
		{"Windows Server 2003 3790 Service Pack 2", "", 5, 2, 3790},
		{"Windows 5.1", "Windows 2000 LAN Manager", 5, 1, 0},
		{"Windows 2002 Service Pack 2 2600", "", 5, 1, 2600},
		{"Windows 10 Pro 19045", "", 10, 0, 19045},
		{"Windows Server 2016 Standard 14393", "", 10, 0, 14393},
		{"Windows Server 2008", "", 6, 0, 0},
		{"Unix", "Samba 3.6.25", 0, 0, 0},
		{"Windows 6.1", "Samba 4.9.5", 0, 0, 0},
		{"Mac OS X 10.15", "", 0, 0, 0},
	} {
		r, ok := NativeOS(c.nativeOS, c.lanMan)
		if ok != (c.major != 0) || r.Major != c.major || r.Minor != c.minor || r.Build != c.build {
			t.Errorf("%q: %+v %v", c.nativeOS, r, ok)
		}
	}
}

func TestCryptoAPIBrowserAndUPnP(t *testing.T) {
	for ua, want := range map[string][3]int{
		"Microsoft-CryptoAPI/6.1":             {6, 1, 0},
		"Microsoft-CryptoAPI/10.0":            {10, 0, 0},
		"Microsoft-CryptoAPI/5.131.2600.5512": {5, 1, 2600},
		"Microsoft-CryptoAPI/5.131.3790.3959": {5, 2, 3790},
		"Mozilla/5.0 (Windows NT 6.1)":        {},
		"Microsoft-CryptoAPI/x":               {},
	} {
		r, ok := CryptoAPI(ua)
		if got := [3]int{r.Major, r.Minor, r.Build}; got != want || ok != (want[0] != 0) {
			t.Errorf("%q: %v %v", ua, got, ok)
		}
	}
	if r, ok := Browser(6, 1, 0x00011003); !ok || r.Major != 6 || r.Minor != 1 || r.Rank != RankAnnounced {
		t.Errorf("Windows 7 announcement: %+v %v", r, ok)
	}
	if _, ok := Browser(6, 1, 0x00011803); ok {
		t.Error("Samba announcement (Unix server type) accepted")
	}
	if _, ok := Browser(6, 1, 0x00000003); ok {
		t.Error("announcement without the NT server type accepted")
	}
	for server, want := range map[string][2]int{
		"Microsoft-Windows/6.1 UPnP/1.0 UPnP-Device-Host/1.0":    {6, 1},
		"Microsoft-Windows-NT/5.1 UPnP/1.0 UPnP-Device-Host/1.0": {5, 1},
		"Microsoft-Windows/10.0 UPnP/1.0 UPnP-Device-Host/1.0":   {10, 0},
		"Linux/2.6 UPnP/1.0 MiniUPnPd/1.4":                       {},
	} {
		r, ok := UPnPServer(server)
		if [2]int{r.Major, r.Minor} != want || ok != (want[0] != 0) {
			t.Errorf("%q: %+v %v", server, r, ok)
		}
	}
}

func TestLabelOrderingAndWeakHints(t *testing.T) {
	win7 := Release{Major: 6, Minor: 1, Build: 7601, Source: "SMB1 NativeOS", Rank: RankAnnounced}
	if got := win7.Label(); got != "Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)" {
		t.Fatal(got)
	}
	if got := (Release{Major: 10, Source: "CryptoAPI user agent", Rank: RankClaimed}).Label(); got != "Windows 10 or later (NT 10.0; CryptoAPI user agent)" {
		t.Fatal(got)
	}
	win10 := Release{Major: 10, Build: 19045, Source: "NTLM AUTHENTICATE", Rank: RankClaimed}
	if !win7.Better(win10) || win10.Better(win7) {
		t.Fatal("a server's own statement must outrank a client claim")
	}
	newer := Release{Major: 10, Source: "NetBIOS browser announcement", Rank: RankAnnounced}
	if !newer.Better(win7) || win7.Better(newer) {
		t.Fatal("conflicting statements of one rank must favor the newer release")
	}
	for os, weak := range map[string]bool{"": true, "MSFT 5.0": true, "MSFT 98": true, "Microsoft-Windows/6.1 UPnP/1.0": true, "Cisco IOS Software, C2960": false, "Windows 7 / Server 2008 R2 (NT 6.1; NTLM CHALLENGE)": false} {
		if WeakHint(os) != weak {
			t.Errorf("WeakHint(%q) = %v", os, !weak)
		}
	}
}
