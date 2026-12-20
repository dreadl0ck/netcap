package packet

import (
	"math"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/types"
)

const (
	directionSYN         = "syn"
	directionSYNACK      = "syn-ack"
	directionFirstPacket = "first-packet"

	timingMeasured     = "measured"
	timingPending      = "pending"
	timingMissingPeer  = "missing-peer"
	timingMidstream    = "midstream"
	timingUnobserved   = "unobserved"
	timingNotTCP       = "not-tcp"
	timingApproximate  = "approximate"
	timingInvalidClock = "invalid-clock"

	productiveDefinition = "zeek-closed-v1"
	// Zeek's default tcp_reset_delay: later packets start a new Zeek connection.
	resetLinger = int64(5 * time.Second)
)

func newObservationEvidence(co *types.Connection, at int64) {
	co.Lifecycle = &types.ConnectionLifecycle{DirectionSource: directionFirstPacket}
	co.Timing = &types.ConnectionTiming{}
	co.Activity = &types.ConnectionActivity{LastProductiveNS: at}
}

// fromClient reports whether p was sent by SrcIP:SrcPort.
func fromClient(conn *connection, p gopacket.Packet) bool {
	nl, tl := p.NetworkLayer(), p.TransportLayer()
	return nl != nil && nl.NetworkFlow().Src().String() == conn.clientIP &&
		(tl == nil || connectionPort(tl.TransportFlow().Src()) == conn.clientPort)
}

// reorient swaps the endpoints and every per-side counter, keeping clientIP == SrcIP.
func reorient(conn *connection, source string) {
	co := conn.Connection
	co.SrcIP, co.DstIP = co.DstIP, co.SrcIP
	co.SrcPort, co.DstPort = co.DstPort, co.SrcPort
	co.SrcMAC, co.DstMAC = co.DstMAC, co.SrcMAC
	conn.clientIP, conn.clientPort = co.SrcIP, co.SrcPort
	co.BytesClientToServer, co.BytesServerToClient = co.BytesServerToClient, co.BytesClientToServer
	conn.packetsClientToServer, conn.packetsServerToClient = conn.packetsServerToClient, conn.packetsClientToServer
	conn.finClient, conn.finServer = conn.finServer, conn.finClient
	conn.seqEnd[0], conn.seqEnd[1] = conn.seqEnd[1], conn.seqEnd[0]
	conn.seqSeen[0], conn.seqSeen[1] = conn.seqSeen[1], conn.seqSeen[0]
	l, a := co.Lifecycle, co.Activity
	l.ClientRST, l.ServerRST = l.ServerRST, l.ClientRST
	l.DirectionSource = source
	l.DirectionChanges++
	a.HasClientPayload, a.HasServerPayload = a.HasServerPayload, a.HasClientPayload
	a.FirstClientPayloadNS, a.FirstServerPayloadNS = a.FirstServerPayloadNS, a.FirstClientPayloadNS
	a.LastClientPayloadNS, a.LastServerPayloadNS = a.LastServerPayloadNS, a.LastClientPayloadNS
	if s := co.Statistics; s != nil {
		s.Client, s.Server = s.Server, s.Client
		s.LastFromClient = !s.LastFromClient
	}
	if co.Prefix != nil {
		for i := range co.Prefix.FromClient {
			co.Prefix.FromClient[i] = !co.Prefix.FromClient[i]
		}
	}
	if conn.http != nil {
		conn.http.client, conn.http.server = conn.http.server, conn.http.client
	}
	swapICS(conn)
}

// MaxConnectionPrefix bounds -connection-prefix.
const MaxConnectionPrefix = 64

func trackPrefix(conn *connection, p gopacket.Packet, at int64, horizon int) {
	co := conn.Connection
	if co.Prefix == nil {
		co.Prefix = &types.ConnectionPrefix{Horizon: uint32(horizon)}
	}
	x := co.Prefix
	if int(x.Length) >= horizon {
		return
	}
	var gap int64
	measured := types.SetMeasured(0, types.MeasuredPrefixWireBytes, types.MeasuredPrefixPayloadBytes)
	if x.Length > 0 {
		gap = at - conn.prefixLastNS
		measured = types.SetMeasured(measured, types.MeasuredPrefixGapNS)
		if gap < 0 {
			x.LatePackets++
		}
	}
	conn.prefixLastNS = at
	_, wire, _, _ := packetview.Accounting(p)
	var payload int
	if tl := p.TransportLayer(); tl != nil {
		payload = len(tl.LayerPayload())
	}
	var ordinal uint64
	if context := packetview.FromCapture(p.Metadata().CaptureInfo); context != nil && len(context.Packets) > 0 {
		ordinal = context.Packets[0].Ordinal
	}
	if ordinal != 0 {
		measured = types.SetMeasured(measured, types.MeasuredPrefixOrdinal)
	}
	x.FromClient = append(x.FromClient, fromClient(conn, p))
	x.WireBytes = append(x.WireBytes, uint32(min(wire, math.MaxUint32)))
	x.PayloadBytes = append(x.PayloadBytes, uint32(min(payload, math.MaxUint32)))
	x.GapNS = append(x.GapNS, gap)
	x.Ordinals = append(x.Ordinals, ordinal)
	if tcp, ok := p.TransportLayer().(*layers.TCP); ok && (x.Length == 0 || len(x.TCPFlags) > 0) {
		var flags uint32
		for i, set := range []bool{tcp.FIN, tcp.SYN, tcp.RST, tcp.PSH, tcp.ACK, tcp.URG, tcp.ECE, tcp.CWR, tcp.NS} {
			if set {
				flags |= 1 << i
			}
		}
		x.TCPFlags = append(x.TCPFlags, flags)
		measured = types.SetMeasured(measured, types.MeasuredPrefixTCPFlags)
	}
	x.EntryMeasured = append(x.EntryMeasured, uint32(measured))
	x.Length++
}

// trackObservation records lifecycle, timing and activity evidence for one
// packet. prevLast is the latest capture time before it; first marks the
// packet that created the observation.
func trackObservation(conn *connection, p gopacket.Packet, prevLast int64, first bool) {
	co := conn.Connection
	at := p.Metadata().Timestamp.UnixNano()
	closedBefore := conn.finClient && conn.finServer || conn.resetTimestamp != 0 && at-conn.resetTimestamp > resetLinger
	tcp, isTCP := p.TransportLayer().(*layers.TCP)
	if isTCP {
		trackTCPLifecycle(conn, p, tcp, at)
	}
	trackHelloTiming(conn, p, at)
	trackStreamingHTTP(conn, p)

	a, l := co.Activity, co.Lifecycle
	ci := p.Metadata().CaptureInfo
	if packetview.TimeUnavailable(ci) {
		a.TimestampsUnavailable++
	}
	if context := packetview.FromCapture(ci); context != nil {
		for _, ref := range context.Packets {
			if ref == nil || ref.Ordinal == 0 {
				continue
			}
			if a.FirstPacketOrdinal == 0 || ref.Ordinal < a.FirstPacketOrdinal {
				a.FirstPacketOrdinal = ref.Ordinal
			}
			if ref.Ordinal > a.LastPacketOrdinal {
				a.LastPacketOrdinal = ref.Ordinal
				conn.lastOrdinalNS = ref.Timestamp
			} else if ref.Ordinal == a.LastPacketOrdinal && conn.lastOrdinalNS == 0 {
				conn.lastOrdinalNS = ref.Timestamp
			}
		}
	}
	if conn.tcpClosed && conn.terminalOrdinal == 0 {
		conn.terminalOrdinal = a.LastPacketOrdinal
		conn.terminalPacketNS = conn.lastOrdinalNS
	}
	if tl := p.TransportLayer(); tl != nil && len(tl.LayerPayload()) > 0 {
		has, firstNS, lastNS := &a.HasServerPayload, &a.FirstServerPayloadNS, &a.LastServerPayloadNS
		if fromClient(conn, p) {
			has, firstNS, lastNS = &a.HasClientPayload, &a.FirstClientPayloadNS, &a.LastClientPayloadNS
		}
		if !*has || at < *firstNS {
			*firstNS = at
		}
		if !*has || at > *lastNS {
			*lastNS = at
		}
		*has = true
	}
	if conf != nil && conf.ConnectionPrefixPackets > 0 {
		trackPrefix(conn, p, at, conf.ConnectionPrefixPackets)
	}
	if conf != nil && conf.ConnectionStatistics {
		trackStatistics(conn, p, at, fromClient(conn, p))
	}
	if !closedBefore && at > a.LastProductiveNS {
		a.LastProductiveNS = at
	}
	if first {
		return
	}
	if at < prevLast {
		l.LatePackets++
	} else {
		co.Timing.MaxIdleNS = max(co.Timing.MaxIdleNS, at-prevLast)
	}
}

func trackTCPLifecycle(conn *connection, p gopacket.Packet, tcp *layers.TCP, at int64) {
	l := conn.Lifecycle
	client := fromClient(conn, p)
	switch {
	case tcp.SYN && !tcp.ACK:
		if !l.SYNObserved {
			l.SYNObserved, conn.synTimestamp = true, at
			if ipv4, ok := p.NetworkLayer().(*layers.IPv4); ok {
				conn.synTTL = ipv4.TTL
			} else if ipv6, ok := p.NetworkLayer().(*layers.IPv6); ok {
				conn.synTTL = ipv6.HopLimit
			}
			if !client {
				reorient(conn, directionSYN)
				client = true
			}
			l.DirectionSource = directionSYN
			conn.TCPInitiatorObserved = true
		}
		if !conn.tcpSynSeen {
			conn.tcpSynSeen, conn.tcpSynSequence = true, tcp.Seq
		}
	case tcp.SYN && tcp.ACK:
		if !l.SYNACKObserved && (!client || l.DirectionSource == directionFirstPacket) {
			l.SYNACKObserved, conn.synAckTimestamp, conn.synAckSequence = true, at, tcp.Seq
			if client {
				reorient(conn, directionSYNACK)
				client = false
			}
			if l.DirectionSource == directionFirstPacket {
				l.DirectionSource = directionSYNACK
			}
		}
	case tcp.ACK && client && l.SYNACKObserved && !l.HandshakeACKObserved && tcp.Ack == conn.synAckSequence+1:
		l.HandshakeACKObserved, conn.handshakeACKTimestamp = true, at
	}

	side := 1
	if client {
		side = 0
	}
	if tcp.FIN {
		if client {
			conn.finClient = true
		} else {
			conn.finServer = true
		}
	}
	if tcp.RST {
		if conn.resetTimestamp == 0 {
			conn.resetTimestamp = at
		}
		if client {
			l.ClientRST = true
		} else {
			l.ServerRST = true
		}
	}
	if tcp.RST || (conn.finClient && conn.finServer) {
		conn.tcpClosed = true
	}

	seq := tcp.Seq
	if tcp.SYN {
		seq++
		if !conn.seqSeen[side] {
			conn.seqSeen[side], conn.seqEnd[side] = true, seq
		}
	}
	size := uint32(len(tcp.LayerPayload()))
	if size == 0 {
		return
	}
	end := seq + size
	if !conn.seqSeen[side] {
		conn.seqSeen[side], conn.seqEnd[side] = true, end
		return
	}
	if d := int32(seq - conn.seqEnd[side]); d < 0 {
		l.SequenceRegressions++
	} else if d > 0 {
		l.SequenceGapBytes += uint64(d)
	}
	if int32(end-conn.seqEnd[side]) > 0 {
		conn.seqEnd[side] = end
	}
}

// trackHelloTiming notes the first ClientHello and ServerHello. The ServerHello
// test reads only the record and handshake type bytes of a segment's start.
func trackHelloTiming(conn *connection, p gopacket.Packet, at int64) {
	if started, ok := trackClientHello(conn, p); ok {
		conn.clientHelloTimestamp = started
	}
	if conn.serverHelloTimestamp != 0 {
		return
	}
	if tcp, ok := p.TransportLayer().(*layers.TCP); ok {
		if payload := tcp.LayerPayload(); len(payload) > 5 && payload[0] == 0x16 && payload[1] == 3 && payload[5] == 2 {
			conn.serverHelloTimestamp = at
			noteServerHello(conn, p)
		}
	}
}

// interval derives a timing value and its state from optional start and end
// times. closed means the peer can no longer answer within this observation.
func interval(start, end int64, hasStart, hasEnd, closed, badClock bool) (int64, string) {
	switch {
	case badClock && (hasStart || hasEnd):
		return 0, timingInvalidClock
	case hasStart && hasEnd:
		if end < start {
			return 0, timingInvalidClock
		}
		return end - start, timingMeasured
	case hasStart && closed:
		return 0, timingMissingPeer
	case hasStart:
		return 0, timingPending
	case hasEnd:
		return 0, timingMidstream
	}
	return 0, timingUnobserved
}

// finishObservation derives the exported evidence for a snapshot. final is
// true once no later packet can join this observation.
func finishObservation(conn *connection, final bool) {
	co := conn.Connection
	if co.Lifecycle == nil {
		newObservationEvidence(co, co.TimestampFirst)
	}
	l, t, a := co.Lifecycle, co.Timing, co.Activity
	tcp := co.TransportProto == "TCP"
	closed := final || conn.archived || conn.tcpClosed
	badClock := a.TimestampsUnavailable > 0

	l.ClientFIN, l.ServerFIN = conn.finClient, conn.finServer
	l.Midstream = tcp && !l.SYNObserved && !l.SYNACKObserved
	l.HandshakeComplete = l.SYNObserved && l.SYNACKObserved && l.HandshakeACKObserved &&
		conn.synTimestamp <= conn.synAckTimestamp && conn.synAckTimestamp <= conn.handshakeACKTimestamp

	if tcp {
		t.SYNToSYNACKNS, t.SYNToSYNACK = interval(conn.synTimestamp, conn.synAckTimestamp, l.SYNObserved, l.SYNACKObserved, closed, badClock)
		t.SYNACKToACKNS, t.SYNACKToACK = interval(conn.synAckTimestamp, conn.handshakeACKTimestamp, l.SYNACKObserved, l.HandshakeACKObserved, closed, badClock)
		if l.Midstream {
			t.SYNToSYNACK, t.SYNACKToACK = timingMidstream, timingMidstream
		}
		t.ClientHelloToServerHelloNS, t.ClientHelloToServerHello = interval(conn.clientHelloTimestamp, conn.serverHelloTimestamp, conn.clientHelloTimestamp != 0, conn.serverHelloTimestamp != 0, closed, badClock)
	} else {
		t.SYNToSYNACK, t.SYNACKToACK, t.ClientHelloToServerHello = timingNotTCP, timingNotTCP, timingNotTCP
	}

	start, end := a.FirstClientPayloadNS, a.FirstServerPayloadNS
	hasStart, hasEnd := a.HasClientPayload, a.HasServerPayload
	if hasEnd && (!hasStart || end < start) {
		start, end, hasStart, hasEnd = end, start, hasEnd, hasStart
	}
	t.FirstPayloadToResponseNS, t.FirstPayloadToResponse = interval(start, end, hasStart, hasEnd, closed, badClock)

	t.MaxIdle = timingMeasured
	switch {
	case badClock:
		t.MaxIdle, t.MaxIdleNS = timingInvalidClock, 0
	case co.NumPackets64 < 2:
		t.MaxIdle = timingUnobserved
	case l.LatePackets > 0:
		t.MaxIdle = timingApproximate
	}

	a.ProductiveDurationDefinition = productiveDefinition
	a.ProductiveDurationNS = max(a.LastProductiveNS-co.TimestampFirst, 0)
	switch {
	case l.ClientRST || l.ServerRST:
		a.TerminationReason = "rst"
	case conn.finClient && conn.finServer:
		a.TerminationReason = "fin"
	case conn.finClient || conn.finServer:
		a.TerminationReason = "half-closed"
	case conn.archived:
		a.TerminationReason = "new-syn"
	default:
		a.TerminationReason = "open"
	}
	setObservationQuality(conn, badClock)
}

// setObservationQuality marks an observation incomplete when part of it is
// known to be missing: an unobserved TCP start, skipped sequence space,
// unusable timestamps or an interrupted capture.
func setObservationQuality(conn *connection, badClock bool) {
	co := conn.Connection
	var reasons []string
	if co.Lifecycle != nil && co.Lifecycle.Midstream {
		reasons = append(reasons, "midstream")
	}
	if co.Lifecycle != nil && co.Lifecycle.SequenceGapBytes > 0 {
		reasons = append(reasons, "sequence-gap")
	}
	if badClock {
		reasons = append(reasons, "timestamps-unavailable")
	}
	if co.Checkpoint != nil && co.Checkpoint.Reason == "stopped" {
		reasons = append(reasons, "capture-stopped")
	}
	co.ObservationQuality, co.ObservationQualityReasons = "complete", reasons
	if len(reasons) > 0 {
		co.ObservationQuality = "incomplete"
	}
}
