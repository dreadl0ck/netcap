// Package osrelease recognizes the Windows NT release a host reports about
// itself, so a device profile can name it instead of a DHCP vendor class:
// "MSFT 5.0" is sent by every Windows release from 2000 to 11.
package osrelease

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

var observer atomic.Pointer[func(ip string, r Release)]

// SetObserver directs Report to fn for the current capture. The returned
// function removes fn unless another capture has replaced it since.
func SetObserver(fn func(ip string, r Release)) (remove func()) {
	stored := &fn
	observer.Store(stored)
	return func() { observer.CompareAndSwap(stored, nil) }
}

// Report passes a release seen for ip to the capture's observer.
func Report(ip string, r Release) {
	if fn := observer.Load(); fn != nil && ip != "" && r.Valid() {
		(*fn)(ip, r)
	}
}

// Ranks order sources by how directly the host states its own release.
const (
	RankBrowser = 0
	// RankClaimed is a client's statement about itself (NTLM NEGOTIATE and
	// AUTHENTICATE, system-component user agents, UPnP server strings). A
	// relayed NTLM message carries another host's version.
	RankClaimed = 1
	// RankAnnounced is a server response or a broadcast announcement (NTLM
	// CHALLENGE, SMB1 server NativeOS, NetBIOS browser announcement).
	RankAnnounced = 2
)

// Release is a Windows NT version observed for a host and how it was seen.
type Release struct {
	Major, Minor, Build int
	Source              string
	Rank                int
}

// Valid reports whether r names a release.
func (r Release) Valid() bool { return r.Major != 0 }

func (r Release) version() [3]int { return [3]int{r.Major, r.Minor, r.Build} }

// Better orders evidence: the stronger source wins, then the newer release, so
// conflicting statements never make a host look older than one says it is.
func (r Release) Better(o Release) bool {
	if r.Rank != o.Rank {
		return r.Rank > o.Rank
	}
	a, b := r.version(), o.version()
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return r.Source < o.Source
}

var names = map[[2]int]string{
	{5, 0}:  "Windows 2000",
	{5, 1}:  "Windows XP",
	{5, 2}:  "Windows XP x64 / Server 2003",
	{6, 0}:  "Windows Vista / Server 2008",
	{6, 1}:  "Windows 7 / Server 2008 R2",
	{6, 2}:  "Windows 8 / Server 2012",
	{6, 3}:  "Windows 8.1 / Server 2012 R2",
	{10, 0}: "Windows 10 or later",
}

// Label renders the release as a device-profile OS, for example
// "Windows 7 / Server 2008 R2 (NT 6.1.7601; SMB1 NativeOS)".
func (r Release) Label() string {
	name := names[[2]int{r.Major, r.Minor}]
	if name == "" {
		name = fmt.Sprintf("Windows NT %d.%d", r.Major, r.Minor)
	}
	version := fmt.Sprintf("NT %d.%d", r.Major, r.Minor)
	if r.Build > 0 {
		version += "." + strconv.Itoa(r.Build)
	}
	return name + " (" + version + "; " + r.Source + ")"
}

func plausible(major, minor int) bool {
	return major == 5 && minor <= 2 || major == 6 && minor <= 3 || major == 10 && minor == 0
}

var browserWindowsNT = regexp.MustCompile(`^Mozilla/5\.0 \(Windows NT ([0-9]{1,2})\.([0-9])(?:;[^()]*)?\) `)

func BrowserWindows(userAgent string) (Release, bool) {
	if len(userAgent) > 1024 || strings.Count(userAgent, "Windows NT ") != 1 {
		return Release{}, false
	}
	m := browserWindowsNT.FindStringSubmatch(userAgent)
	if m == nil || !(strings.Contains(userAgent, " Chrome/") || strings.Contains(userAgent, " Firefox/") || strings.Contains(userAgent, " Trident/") || strings.Contains(userAgent, " Edg/")) {
		return Release{}, false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if !plausible(major, minor) {
		return Release{}, false
	}
	return Release{Major: major, Minor: minor, Source: "browser user agent claim", Rank: RankBrowser}, true
}

var ntlmSignature = []byte("NTLMSSP\x00")

// NTLMVersion reads the Version field of the first NTLMSSP message in data:
// the server's in a CHALLENGE, the client's in a NEGOTIATE or AUTHENTICATE.
// Non-Windows implementations such as Samba send build 0 and are ignored.
func NTLMVersion(data []byte) (Release, bool) {
	i := bytes.Index(data, ntlmSignature)
	if i < 0 || len(data)-i < 12 {
		return Release{}, false
	}
	m := data[i:]
	r := Release{Rank: RankClaimed}
	var flagsAt, versionAt int
	switch binary.LittleEndian.Uint32(m[8:12]) {
	case 1:
		flagsAt, versionAt, r.Source = 12, 32, "NTLM NEGOTIATE"
	case 2:
		flagsAt, versionAt, r.Source, r.Rank = 20, 48, "NTLM CHALLENGE", RankAnnounced
	case 3:
		flagsAt, versionAt, r.Source = 60, 64, "NTLM AUTHENTICATE"
	default:
		return Release{}, false
	}
	const negotiateVersion = 0x02000000
	if len(m) < versionAt+8 || binary.LittleEndian.Uint32(m[flagsAt:])&negotiateVersion == 0 {
		return Release{}, false
	}
	v := m[versionAt : versionAt+8]
	r.Major, r.Minor, r.Build = int(v[0]), int(v[1]), int(binary.LittleEndian.Uint16(v[2:4]))
	if v[7] != 0x0f || r.Build == 0 || !plausible(r.Major, r.Minor) {
		return Release{}, false
	}
	return r, true
}

// builds maps NT build numbers to releases for strings that name no version.
var builds = []struct{ from, major, minor int }{
	{2195, 5, 0}, {2600, 5, 1}, {3790, 5, 2}, {6000, 6, 0}, {7600, 6, 1}, {9200, 6, 2}, {9600, 6, 3}, {10240, 10, 0},
}

var (
	versionPattern = regexp.MustCompile(`\bWindows (?:NT )?(\d+)\.(\d+)\b`)
	buildPattern   = regexp.MustCompile(`\b(\d{4,5})\b`)
)

// productNames recognizes NativeOS strings by product name, newest first.
var productNames = []struct {
	pattern      string
	major, minor int
}{
	{"windows 11", 10, 0}, {"windows 10", 10, 0}, {"server 2025", 10, 0}, {"server 2022", 10, 0}, {"server 2019", 10, 0}, {"server 2016", 10, 0},
	{"windows 8.1", 6, 3}, {"server 2012 r2", 6, 3}, {"windows 8", 6, 2}, {"server 2012", 6, 2},
	{"windows 7", 6, 1}, {"server 2008 r2", 6, 1}, {"vista", 6, 0}, {"server 2008", 6, 0},
	{"server 2003", 5, 2}, {"windows xp", 5, 1}, {"windows 2002", 5, 1}, {"windows 2000", 5, 0},
}

// NativeOS reads an SMB1 SESSION_SETUP_ANDX response's NativeOS. Only the
// server's response counts: a client chooses its own value, and EternalBlue
// tooling sends "Windows 2000 2195" whatever it runs on. Samba is ignored.
func NativeOS(nativeOS, nativeLanMan string) (Release, bool) {
	r := Release{Source: "SMB1 NativeOS", Rank: RankAnnounced}
	lower := strings.ToLower(nativeOS)
	if !strings.Contains(lower, "windows") || strings.Contains(strings.ToLower(nativeLanMan), "samba") || strings.Contains(lower, "samba") {
		return Release{}, false
	}
	// The build is the last number that is not a product year.
	for _, m := range buildPattern.FindAllStringSubmatch(nativeOS, -1) {
		if build, _ := strconv.Atoi(m[1]); build >= builds[0].from {
			r.Build = build
		}
	}
	for _, p := range productNames {
		if strings.Contains(lower, p.pattern) {
			r.Major, r.Minor = p.major, p.minor
			break
		}
	}
	if m := versionPattern.FindStringSubmatch(nativeOS); r.Major == 0 && m != nil {
		r.Major, _ = strconv.Atoi(m[1])
		r.Minor, _ = strconv.Atoi(m[2])
	}
	if r.Major == 0 && r.Build > 0 {
		for _, b := range builds {
			if r.Build >= b.from {
				r.Major, r.Minor = b.major, b.minor
			}
		}
	}
	if !plausible(r.Major, r.Minor) {
		return Release{}, false
	}
	return r, true
}

// CryptoAPI reads the user agent Windows' certificate chain engine sends for
// revocation and root updates: "Microsoft-CryptoAPI/6.1", or crypt32's file
// version on XP and Server 2003 ("5.131.2600.5512").
func CryptoAPI(userAgent string) (Release, bool) {
	version, ok := strings.CutPrefix(userAgent, "Microsoft-CryptoAPI/")
	if !ok {
		return Release{}, false
	}
	version, _, _ = strings.Cut(version, " ")
	parts := strings.Split(version, ".")
	r := Release{Source: "CryptoAPI user agent", Rank: RankClaimed}
	var err error
	if len(parts) < 2 {
		return Release{}, false
	}
	if r.Major, err = strconv.Atoi(parts[0]); err != nil {
		return Release{}, false
	}
	if r.Minor, err = strconv.Atoi(parts[1]); err != nil {
		return Release{}, false
	}
	if r.Major == 5 && r.Minor == 131 && len(parts) >= 3 {
		build, err := strconv.Atoi(parts[2])
		if err != nil {
			return Release{}, false
		}
		r.Minor, r.Build = 1, build
		if build >= 3790 {
			r.Minor = 2
		}
	}
	if !plausible(r.Major, r.Minor) {
		return Release{}, false
	}
	return r, true
}

// Browser reads a NetBIOS browser host announcement. Samba announces itself
// as NT too, but also sets the Unix server type, and is ignored.
func Browser(major, minor byte, serverType uint32) (Release, bool) {
	const typeUnix, typeNT = 0x00000800, 0x00001000
	r := Release{Major: int(major), Minor: int(minor), Source: "NetBIOS browser announcement", Rank: RankAnnounced}
	if serverType&typeNT == 0 || serverType&typeUnix != 0 || !plausible(r.Major, r.Minor) {
		return Release{}, false
	}
	return r, true
}

var upnpPattern = regexp.MustCompile(`^Microsoft-Windows(?:-NT)?/(\d+)\.(\d+)\b`)

// UPnPServer reads the SERVER header Windows sends in SSDP, such as
// "Microsoft-Windows/6.1 UPnP/1.0 UPnP-Device-Host/1.0".
func UPnPServer(server string) (Release, bool) {
	m := upnpPattern.FindStringSubmatch(server)
	if m == nil {
		return Release{}, false
	}
	r := Release{Source: "UPnP server string", Rank: RankClaimed}
	r.Major, _ = strconv.Atoi(m[1])
	r.Minor, _ = strconv.Atoi(m[2])
	if !plausible(r.Major, r.Minor) {
		return Release{}, false
	}
	return r, true
}

// WeakHint reports whether a device-profile OS only names a family of
// releases, so an observed release may replace it: empty, a DHCP vendor class
// such as "MSFT 5.0", or a Windows UPnP server string.
func WeakHint(os string) bool {
	return os == "" || strings.HasPrefix(os, "MSFT ") || strings.HasPrefix(os, "Microsoft-Windows")
}
