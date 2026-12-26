package packet

import (
	"math"
	"net"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/dnsquery"
	"github.com/dreadl0ck/netcap/internal/l2context"
	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/internal/peerhistory"
	"github.com/dreadl0ck/netcap/types"
)

var (
	v09Enabled   bool
	l2Tracker    *l2context.Tracker
	dnsHostTrack *dnsquery.HostTracker
	peerTracker  *peerhistory.Tracker
)

// SetV09Context enables or disables opt-in v0.9 Connection ML context.
func SetV09Context(on bool) {
	v09Enabled = on
	if on {
		l2Tracker = l2context.New()
		dnsHostTrack = dnsquery.NewHostTracker()
		peerTracker = peerhistory.New()
		return
	}
	l2Tracker, dnsHostTrack, peerTracker = nil, nil, nil
}

func resetV09Context() {
	if !v09Enabled {
		l2Tracker, dnsHostTrack, peerTracker = nil, nil, nil
		return
	}
	l2Tracker = l2context.New()
	dnsHostTrack = dnsquery.NewHostTracker()
	peerTracker = peerhistory.New()
}

func observeV09Packet(p gopacket.Packet) {
	if !v09Enabled || p == nil {
		return
	}
	at := p.Metadata().Timestamp.UnixNano()
	ordinal := causalOrdinal(p)
	scope := packetview.Scope(p)
	obs := l2context.Observation{At: at, Ordinal: ordinal, Scope: scope}
	if ll := p.LinkLayer(); ll != nil {
		obs.SrcMAC = ll.LinkFlow().Src().String()
		obs.DstMAC = ll.LinkFlow().Dst().String()
	}
	if eth, ok := p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		obs.Broadcast = isBroadcastMAC(eth.DstMAC)
	}
	if nl := p.NetworkLayer(); nl != nil {
		obs.SrcIP = nl.NetworkFlow().Src().String()
		obs.DstIP = nl.NetworkFlow().Dst().String()
	}
	if arp, ok := p.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
		obs.ARPOp = arp.Operation
		obs.ARPSPA = net.IP(arp.SourceProtAddress).String()
		obs.ARPSHA = net.HardwareAddr(arp.SourceHwAddress).String()
		obs.Gratuitous = isGratuitousARP(arp)
		if obs.SrcIP == "" {
			obs.SrcIP = obs.ARPSPA
		}
	}
	l2Tracker.Observe(obs)
}

func isBroadcastMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	for _, b := range mac {
		if b != 0xff {
			return false
		}
	}
	return true
}

func isGratuitousARP(arp *layers.ARP) bool {
	if arp == nil {
		return false
	}
	spa, tpa := net.IP(arp.SourceProtAddress), net.IP(arp.DstProtAddress)
	return spa.Equal(tpa) && !spa.IsUnspecified()
}

func trackV09Connection(conn *connection, p gopacket.Packet) {
	if !v09Enabled || conn == nil || p == nil {
		return
	}
	if dns, ok := p.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
		trackDNSQuery(conn, p, dns)
	}
	if conn.sni != "" {
		peerTracker.NoteSNI(conn.ObservationID, conn.sni)
	}
}

func trackDNSQuery(conn *connection, p gopacket.Packet, dns *layers.DNS) {
	if conn.dnsQuery == nil {
		conn.dnsQuery = &dnsquery.FlowState{}
	}
	size := len(p.Data())
	if !dns.QR {
		for _, q := range dns.Questions {
			name := string(q.Name)
			conn.dnsQuery.ObserveQuery(name, uint16(q.Type), size)
			host := conn.clientIP
			if host == "" {
				host = conn.SrcIP
			}
			dnsHostTrack.Observe(conn.NetworkScope, host, name, p.Metadata().Timestamp.UnixNano(), causalOrdinal(p))
		}
		return
	}
	conn.dnsQuery.ObserveResponse(uint16(dns.ResponseCode), size)
}

func noteV09Start(conn *connection, p gopacket.Packet) {
	if !v09Enabled || conn == nil {
		return
	}
	peerTracker.ObserveStart(peerhistory.Start{
		At: conn.startedAt, Ordinal: causalOrdinal(p), Scope: conn.NetworkScope,
		SrcIP: conn.SrcIP, DstIP: conn.DstIP, DstPort: conn.DstPort, Proto: conn.TransportProto,
		SNI: conn.sni, ObsID: conn.ObservationID,
	})
}

func snapshotClock(record *types.Connection, decoder *Decoder) (int64, uint64) {
	at, ordinal := record.TimestampLast, uint64(0)
	if record.Activity != nil {
		ordinal = record.Activity.LastPacketOrdinal
	}
	if decoder != nil && decoder.Checkpoint != nil {
		if decoder.Checkpoint.SnapshotAtNS > 0 {
			at = decoder.Checkpoint.SnapshotAtNS
		}
		if decoder.Checkpoint.AvailableInputPacketOrdinal > 0 {
			ordinal = decoder.Checkpoint.AvailableInputPacketOrdinal
		}
	}
	if record.Checkpoint != nil {
		if record.Checkpoint.SnapshotAtNS > 0 {
			at = record.Checkpoint.SnapshotAtNS
		}
		if record.Checkpoint.AvailableInputPacketOrdinal > 0 {
			ordinal = record.Checkpoint.AvailableInputPacketOrdinal
		}
	}
	return at, ordinal
}

func activityOrdinal(conn *connection) uint64 {
	if conn != nil && conn.Activity != nil {
		return conn.Activity.FirstPacketOrdinal
	}
	return 0
}

func stampV09Context(record *types.Connection, clientIP string, decoder *Decoder, flow *dnsquery.FlowState) {
	if !v09Enabled || record == nil {
		return
	}
	at, ordinal := snapshotClock(record, decoder)
	stampV09At(record, clientIP, at, ordinal, flow)
}

func stampV09DNS(record *types.Connection, clientIP string, at int64, ordinal uint64, flow *dnsquery.FlowState) {
	if !v09Enabled || record == nil || flow == nil {
		return
	}
	sum := flow.Snapshot()
	if !sum.Present {
		return
	}
	host := clientIP
	if host == "" {
		host = record.SrcIP
	}
	sum.HostUniqueSubdomains300 = dnsHostTrack.UniqueSubdomains(record.NetworkScope, host, sum.BaseDomain, at, ordinal)
	record.DNSQuery = &types.ConnectionDNSQuery{
		Present: true, QNameEntropy: sum.QNameEntropy, SubdomainEntropy: sum.SubdomainEntropy,
		MaxLabelLen: sum.MaxLabelLen, MeanLabelLen: sum.MeanLabelLen, LabelCount: sum.LabelCount,
		DigitRatio: sum.DigitRatio, HexRatio: sum.HexRatio, UpperRatio: sum.UpperRatio, ConsonantRatio: sum.ConsonantRatio,
		UniqueQNames: sum.UniqueQNames, UniqueSubdomains: sum.UniqueSubdomains, SubdomainRatio: sum.SubdomainRatio,
		HostUniqueSubdomains300S: sum.HostUniqueSubdomains300,
		TXT:                      sum.TXT, NULL: sum.NULL, CNAME: sum.CNAME, ANY: sum.ANY,
		NXDomainRate: sum.NXDomainRate, QueryLenMean: sum.QueryLenMean, LenAsymmetry: sum.LenAsymmetry,
		QueryCount: sum.QueryCount, ResponseCount: sum.ResponseCount,
	}
}

func stampV09At(record *types.Connection, clientIP string, at int64, ordinal uint64, flow *dnsquery.FlowState) {
	if !v09Enabled || record == nil {
		return
	}
	l2 := l2Tracker.Lookup(record.NetworkScope, record.SrcIP, record.DstIP, record.SrcMAC, record.DstMAC, at, ordinal)
	record.L2Context = &types.ConnectionL2Context{
		SrcARP300S: l2.SrcARP300s, DstARP300S: l2.DstARP300s,
		SrcGratuitousARP300S: l2.SrcGratuitousARP300s, DstGratuitousARP300S: l2.DstGratuitousARP300s,
		SrcMACsPerIP: l2.SrcMACsPerIP, DstMACsPerIP: l2.DstMACsPerIP,
		SrcIPsPerMAC: l2.SrcIPsPerMAC, DstIPsPerMAC: l2.DstIPsPerMAC,
		SrcMACChurn300S: l2.SrcMACChurn300s, DstMACChurn300S: l2.DstMACChurn300s,
		Broadcast300S: l2.Broadcast300s, BroadcastRate: l2.BroadcastRate,
		ARPReply300S: l2.ARPReply300s, UnsolicitedARP300S: l2.UnsolicitedARP300s,
		SrcMACMismatch: l2.SrcMACMismatch, Incomplete: l2.Incomplete,
	}
	stampV09DNS(record, clientIP, at, ordinal, flow)
	if flow == nil && record.DNSQuery != nil && record.Activity != nil {
		// The first packet was counted while other workers might still have
		// held earlier queries of the host.
		if n, ok := dnsHostTrack.Settle(record.Activity.FirstPacketOrdinal); ok {
			record.DNSQuery.HostUniqueSubdomains300S = n
		}
	}
	peer := peerTracker.Lookup(record.ObservationID, at, ordinal)
	record.PeerHistory = &types.ConnectionPeerHistory{
		SrcUnseen: peer.SrcUnseen, PairUnseen: peer.PairUnseen, ServiceUnseen: peer.ServiceUnseen, SNIUnseen: peer.SNIUnseen,
		BeaconCount: peer.BeaconCount, BeaconIATMeanNS: peer.BeaconIATMeanNS, BeaconIATCV: nanOrZero(peer.BeaconIATCV),
		SNIIATCV:      nanOrZero(peer.SNIIATCV),
		SrcFanout300S: peer.SrcFanout300s, DstFanin300S: peer.DstFanin300s,
		SrcPortDiv300S: peer.SrcPortDiv300s, SrcProtoDiv300S: peer.SrcProtoDiv300s,
		SrcStarts300S: peer.SrcStarts300s, DstStarts300S: peer.DstStarts300s,
		PairStarts300S: peer.PairStarts300s, ServiceStarts300S: peer.ServiceStarts300s,
		SrcNewPeerRatio: peer.SrcNewPeerRatio, Incomplete: peer.Incomplete,
	}
}

func nanOrZero(v float64) float64 {
	if math.IsInf(v, 0) {
		return math.NaN()
	}
	return v
}
