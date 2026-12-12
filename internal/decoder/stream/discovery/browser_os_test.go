package discovery

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/osrelease"
)

func hostAnnouncement(major, minor byte, serverType uint32) []byte {
	return sizedAnnouncement(major, minor, serverType, 32)
}

func sizedAnnouncement(major, minor byte, serverType uint32, size int) []byte {
	header := make([]byte, 14)
	header[0], header[1] = 0x11, 2
	header = append(header, encodedName("VICTIM", 0)...)
	header = append(header, encodedName("WORKGROUP", 0x1d)...)
	smb := make([]byte, 67)
	copy(smb, []byte{0xff, 'S', 'M', 'B', 0x25})
	smb[32] = 17
	smb = append(smb, []byte("\\MAILSLOT\\BROWSE\x00")...)
	offset := len(smb)
	body := make([]byte, 32)
	body[0] = 1
	copy(body[6:], "VICTIM")
	body[22], body[23] = major, minor
	binary.LittleEndian.PutUint32(body[24:], serverType)
	body = body[:size]
	binary.LittleEndian.PutUint16(smb[55:], uint16(len(body)))
	binary.LittleEndian.PutUint16(smb[57:], uint16(offset))
	return append(header, append(smb, body...)...)
}

// A host announcement carries the OS version Windows runs; Samba sets the
// Unix server type and is not taken for Windows (V1623-2).
func TestBrowserAnnouncementReportsTheWindowsRelease(t *testing.T) {
	var got []string
	remove := osrelease.SetObserver(func(ip string, r osrelease.Release) { got = append(got, ip+" "+r.Label()) })
	defer remove()
	flow := gopacket.NewFlow(layers.EndpointUDPPort, []byte{0, 138}, []byte{0, 138})
	RunDiscovery(hostAnnouncement(6, 1, 0x00011003), flow, "", time.Time{}, "192.168.0.54")
	RunDiscovery(hostAnnouncement(4, 9, 0x00849a03), flow, "", time.Time{}, "192.168.0.2")
	if len(got) != 1 || got[0] != "192.168.0.54 Windows 7 / Server 2008 R2 (NT 6.1; NetBIOS browser announcement)" {
		t.Fatalf("reported %v", got)
	}
	if r := browserExtract(sizedAnnouncement(5, 1, 0x00001003, 24), "", time.Time{}); r == nil || r.Hostnames[0] != "VICTIM" || r.Release.Valid() {
		t.Fatalf("a short announcement: %+v", r)
	}
}

func TestUPnPServerReportsTheWindowsRelease(t *testing.T) {
	r := upnpExtract([]byte("NOTIFY * HTTP/1.1\r\nSERVER: Microsoft-Windows/6.1 UPnP/1.0 UPnP-Device-Host/1.0\r\nNT: upnp:rootdevice\r\n\r\n"), "", time.Time{})
	if r == nil || r.OS != "Microsoft-Windows/6.1 UPnP/1.0 UPnP-Device-Host/1.0" || r.Release.Major != 6 || r.Release.Minor != 1 {
		t.Fatalf("%+v", r)
	}
}
