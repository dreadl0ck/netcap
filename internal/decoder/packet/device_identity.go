package packet

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/types"
)

// Causal device facts are appended as packets are admitted. A connection row
// may use a fact only when its ordinal is at or before the row's availability
// ordinal, so a later DHCP, mDNS or ARP binding cannot rewrite earlier rows.
type causalFact struct {
	ordinal  uint64
	kind     string // "arp" or "name"
	mac, ip  string
	hostname string
}

var causalDevices struct {
	sync.Mutex
	facts []causalFact
}

func resetCausalDevices() {
	causalDevices.Lock()
	causalDevices.facts = nil
	causalDevices.Unlock()
}

func observeCausalDevice(p gopacket.Packet) {
	ordinal := causalOrdinal(p)
	if ordinal == 0 {
		return
	}
	if arp, ok := p.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
		observeARP(ordinal, arp)
	}
	if dhcp, ok := p.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
		observeDHCP(ordinal, dhcp)
	}
	if udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP); ok && (udp.SrcPort == 5353 || udp.DstPort == 5353) {
		observeMDNS(ordinal, p, udp.Payload)
	}
}

func causalOrdinal(p gopacket.Packet) uint64 {
	if p == nil {
		return 0
	}
	context := packetview.FromCapture(p.Metadata().CaptureInfo)
	if context == nil {
		return 0
	}
	var ordinal uint64
	for _, ref := range context.Packets {
		if ref != nil && ref.Ordinal > ordinal {
			ordinal = ref.Ordinal
		}
	}
	return ordinal
}

func observeARP(ordinal uint64, arp *layers.ARP) {
	if arp.Protocol != layers.EthernetTypeIPv4 {
		return
	}
	mac := canonicalMAC(net.HardwareAddr(arp.SourceHwAddress).String())
	ip := net.IP(arp.SourceProtAddress).String()
	if mac == "" || ip == "" || ip == "<nil>" {
		return
	}
	addCausalFact(causalFact{ordinal: ordinal, kind: "arp", mac: mac, ip: ip})
}

func observeDHCP(ordinal uint64, dhcp *layers.DHCPv4) {
	mac := canonicalMAC(dhcp.ClientHWAddr.String())
	if mac == "" {
		return
	}
	if host := dhcpHostname(dhcp); host != "" {
		addCausalFact(causalFact{ordinal: ordinal, kind: "name", mac: mac, hostname: host})
	}
	if dhcpACK(dhcp) && dhcp.YourClientIP != nil && !dhcp.YourClientIP.IsUnspecified() {
		addCausalFact(causalFact{ordinal: ordinal, kind: "arp", mac: mac, ip: dhcp.YourClientIP.String()})
	}
}

func observeMDNS(ordinal uint64, p gopacket.Packet, payload []byte) {
	host := mdnsHostname(payload)
	eth, ok := p.LinkLayer().(*layers.Ethernet)
	if host == "" || !ok {
		return
	}
	if mac := canonicalMAC(eth.SrcMAC.String()); mac != "" {
		addCausalFact(causalFact{ordinal: ordinal, kind: "name", mac: mac, hostname: host})
	}
}

func dhcpHostname(dhcp *layers.DHCPv4) string {
	for _, option := range dhcp.Options {
		if option.Type == layers.DHCPOptHostname {
			return strings.Trim(string(option.Data), " \x00")
		}
	}
	return ""
}

func dhcpACK(dhcp *layers.DHCPv4) bool {
	for _, option := range dhcp.Options {
		if option.Type == layers.DHCPOptMessageType && len(option.Data) == 1 && option.Data[0] == byte(layers.DHCPMsgTypeAck) {
			return true
		}
	}
	return false
}

func mdnsHostname(payload []byte) string {
	var dns layers.DNS
	if err := dns.DecodeFromBytes(payload, gopacket.NilDecodeFeedback); err != nil {
		return ""
	}
	for _, answer := range dns.Answers {
		if name := strings.TrimSuffix(string(answer.Name), "."); name != "" {
			return name
		}
	}
	return ""
}

func addCausalFact(fact causalFact) {
	causalDevices.Lock()
	causalDevices.facts = append(causalDevices.facts, fact)
	causalDevices.Unlock()
}

func canonicalMAC(raw string) string {
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
		return ""
	}
	return hw.String()
}

// CausalDeviceID is the device key for an endpoint. A hostname learned for the
// MAC changes the key; without one the key is the link or IP endpoint alone.
func CausalDeviceID(scope, mac, ip, hostname string) string {
	mac = canonicalMAC(mac)
	kind, address := "link-endpoint", mac
	if address == "" {
		kind, address = "ip-endpoint", strings.TrimSpace(ip)
		hostname = ""
	}
	if address == "" || address == "<nil>" {
		return ""
	}
	identity := scope + "\x00" + kind + "\x00" + address
	if hostname != "" {
		identity += "\x00" + hostname
	}
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

// stampConnectionRow sets device keys and packet-time availability for one row.
// packetNS is the capture timestamp of the packet named by the availability
// ordinal; it is zero when that ordinal is not a scheduled checkpoint.
func stampConnectionRow(conn *types.Connection, packetNS int64) {
	if conn == nil {
		return
	}
	ordinal := connectionAvailabilityOrdinal(conn)
	conn.SrcDeviceID = resolveCausalDevice(conn.NetworkScope, conn.SrcMAC, conn.SrcIP, ordinal)
	conn.DstDeviceID = resolveCausalDevice(conn.NetworkScope, conn.DstMAC, conn.DstIP, ordinal)
	conn.AvailablePacketNS = packetNS
}

func connectionAvailabilityOrdinal(conn *types.Connection) uint64 {
	if conn.Checkpoint != nil && conn.Checkpoint.AvailableInputPacketOrdinal != 0 {
		return conn.Checkpoint.AvailableInputPacketOrdinal
	}
	if conn.Activity != nil {
		return conn.Activity.LastPacketOrdinal
	}
	return 0
}

func resolveCausalDevice(scope, mac, ip string, ordinal uint64) string {
	mac = canonicalMAC(mac)
	ip = strings.TrimSpace(ip)
	if ip == "<nil>" {
		ip = ""
	}
	host := ""
	if ordinal > 0 {
		mac, ip, host = causalIdentity(mac, ip, ordinal)
	}
	return CausalDeviceID(scope, mac, ip, host)
}

func causalIdentity(mac, ip string, ordinal uint64) (string, string, string) {
	causalDevices.Lock()
	defer causalDevices.Unlock()
	var arpMAC, arpIP, host string
	var arpMACAt, arpIPAt, hostAt uint64
	for _, fact := range causalDevices.facts {
		if fact.ordinal == 0 || fact.ordinal > ordinal {
			continue
		}
		switch fact.kind {
		case "arp":
			if ip != "" && fact.ip == ip && fact.ordinal >= arpMACAt {
				arpMAC, arpMACAt = fact.mac, fact.ordinal
			}
			if mac != "" && fact.mac == mac && fact.ordinal >= arpIPAt {
				arpIP, arpIPAt = fact.ip, fact.ordinal
			}
		case "name":
			if mac != "" && fact.mac == mac && fact.hostname != "" && fact.ordinal >= hostAt {
				host, hostAt = fact.hostname, fact.ordinal
			}
		}
	}
	if mac == "" {
		mac = arpMAC
	}
	if ip == "" {
		ip = arpIP
	}
	if mac != "" && host == "" {
		for _, fact := range causalDevices.facts {
			if fact.kind == "name" && fact.mac == mac && fact.hostname != "" && fact.ordinal > 0 && fact.ordinal <= ordinal && fact.ordinal >= hostAt {
				host, hostAt = fact.hostname, fact.ordinal
			}
		}
	}
	return mac, ip, host
}
