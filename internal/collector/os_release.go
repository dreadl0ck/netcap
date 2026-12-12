package collector

import (
	"net/netip"
	"sort"

	"github.com/gogo/protobuf/proto"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/identity"
	"github.com/dreadl0ck/netcap/internal/osrelease"
	"github.com/dreadl0ck/netcap/types"
)

// maxOSReleaseAddresses bounds the addresses with release evidence.
const maxOSReleaseAddresses = 65536

// observeOSRelease keeps the strongest release evidence per address.
func (c *Collector) observeOSRelease(ip string, r osrelease.Release) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() || !r.Valid() {
		return
	}
	ip = addr.Unmap().String()
	c.analysisMu.Lock()
	defer c.analysisMu.Unlock()
	if c.osReleases == nil {
		return
	}
	old, ok := c.osReleases[ip]
	if !ok && len(c.osReleases) >= maxOSReleaseAddresses {
		c.analysisOverflow++
		return
	}
	if !ok || r.Better(old) {
		c.osReleases[ip] = r
	}
}

// observeRecordOSRelease takes release evidence from decoded records: Windows'
// certificate engine names its release in the CryptoAPI user agent.
func (c *Collector) observeRecordOSRelease(m proto.Message) {
	if h, ok := m.(*types.HTTP); ok && h.Method != "" {
		if r, ok := osrelease.CryptoAPI(h.UserAgent); ok {
			c.observeOSRelease(h.SrcIP, r)
		}
	}
}

// applyOSReleases names the strongest release observed for each device
// profile's addresses. An address reaches a profile through the profile's own
// DeviceIPs, or through the identity report's link-source binding when that
// MAC carries no other address of the family; a gateway MAC carries many.
func (c *Collector) applyOSReleases(hosts []identity.Host) {
	c.analysisMu.Lock()
	releases := make(map[string]osrelease.Release, len(c.osReleases))
	for ip, r := range c.osReleases {
		releases[ip] = r
	}
	c.analysisMu.Unlock()
	if len(releases) == 0 {
		return
	}
	bound := map[string]string{}
	carried := map[string]map[string]bool{}
	for _, h := range hosts {
		if h.MAC == "" || h.MACState != "binding-observed" && h.MACState != "dominant-link-source" {
			continue
		}
		addr, err := netip.ParseAddr(h.IP)
		if err != nil {
			continue
		}
		if old, seen := bound[h.IP]; seen && old != h.MAC {
			bound[h.IP] = "" // bound to different MACs in different scopes
		} else if !seen {
			bound[h.IP] = h.MAC
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			continue
		}
		family := h.MAC + "/4"
		if addr.Is6() {
			family = h.MAC + "/6"
		}
		if carried[family] == nil {
			carried[family] = map[string]bool{}
		}
		carried[family][h.IP] = true
	}
	ips := make([]string, 0, len(releases))
	for ip := range releases {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	best := map[string]osrelease.Release{}
	for _, ip := range ips {
		mac := ""
		if dp := packet.DeviceProfiles.FindByIP(ip); dp != nil {
			mac = dp.MacAddr
		} else if m := bound[ip]; m != "" {
			family := m + "/4"
			if addr, _ := netip.ParseAddr(ip); addr.Is6() {
				family = m + "/6"
			}
			if len(carried[family]) <= 1 {
				mac = m
			}
		}
		if mac == "" {
			continue
		}
		if old, ok := best[mac]; !ok || releases[ip].Better(old) {
			best[mac] = releases[ip]
		}
	}
	macs := make([]string, 0, len(best))
	for mac := range best {
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	for _, mac := range macs {
		if dp := packet.DeviceProfiles.FindByMAC(mac); dp != nil {
			dp.ApplyOSRelease(best[mac].Label())
		}
	}
}
