/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package packet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dreadl0ck/netcap/internal/packetview"

	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/dnsaudit"
	"github.com/dreadl0ck/netcap/internal/dnscontext"
	"github.com/dreadl0ck/netcap/internal/dnsquery"
	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

// isPrivateIP checks if an IP address is RFC1918 private
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	// RFC1918 ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
	private10 := net.IPNet{IP: net.ParseIP("10.0.0.0"), Mask: net.CIDRMask(8, 32)}
	private172 := net.IPNet{IP: net.ParseIP("172.16.0.0"), Mask: net.CIDRMask(12, 32)}
	private192 := net.IPNet{IP: net.ParseIP("192.168.0.0"), Mask: net.CIDRMask(16, 32)}

	return private10.Contains(ip) || private172.Contains(ip) || private192.Contains(ip)
}

// isBroadcastIP checks if an IP address is a broadcast address
func isBroadcastIP(ipStr string) bool {
	return ipStr == "255.255.255.255" || strings.HasSuffix(ipStr, ".255")
}

// isMulticastIP checks if an IP address is multicast
func isMulticastIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsMulticast()
}

// connectionID is a bidirectional connection
// between two devices over the network
// that includes the Link, Network and TransportLayer.
type connectionID struct {
	Tuple           string
	Scope           string
	LinkFlowID      uint64
	NetworkFlowID   uint64
	TransportFlowID uint64
	IPProtocol      uint8
}

func (c connectionID) String() string {
	if c.Tuple != "" {
		return c.Scope + "/" + c.Tuple + "/" + strconv.Itoa(int(c.IPProtocol))
	}
	return c.Scope + "/" + strconv.FormatUint(c.LinkFlowID, 10) + "/" + strconv.FormatUint(c.NetworkFlowID, 10) + "/" + strconv.FormatUint(c.TransportFlowID, 10) + "/" + strconv.Itoa(int(c.IPProtocol))
}

type connection struct {
	sync.Mutex
	*types.Connection
	clientIP   string
	clientPort string

	// track unique applications detected via DPI
	applications map[string]struct{}

	// track packet counts per direction for behavioral analysis
	packetsClientToServer int64
	packetsServerToClient int64
	windowSum             uint64
	windowSamples         uint64
	startedAt             int64
	endedAt               int64
	generation            uint64
	archived              bool
	// flushed is set by a live flush and cleared by every later update.
	flushed bool
	// ident is the Items key used to mark this connection dirty after an update.
	ident string
	// snapshotOrder caches the checkpoint sort key derived from ident.
	snapshotOrder        string
	tcpClosed            bool
	terminalOrdinal      uint64
	terminalPacketNS     int64
	lastOrdinalNS        int64
	tcpSynSeen           bool
	tcpSynSequence       uint32
	finClient, finServer bool
	synAckSequence       uint32
	seqEnd               [2]uint32 // Highest sequence end per side: client, server
	seqSeen              [2]bool

	// Handshake timestamps are published on every build; only ja4plus derives JA4L.
	synTimestamp          int64 // Timestamp when SYN was first seen
	synAckTimestamp       int64 // Timestamp when SYN-ACK was first seen
	synTTL                uint8 // TTL from the SYN packet
	handshakeACKTimestamp int64
	resetTimestamp        int64
	prefixLastNS          int64
	clientHelloTimestamp  int64 // Timestamp when TLS ClientHello was first seen
	serverHelloTimestamp  int64 // Timestamp when TLS ServerHello was first seen

	// TLS SNI (Server Name Indication)
	sni string // SNI hostname from TLS ClientHello

	// The first ClientHello sets Ja4 and sni; hello buffers it while it spans
	// segments, and helloCredit passes a reassembled one on to Host.
	helloDone   bool
	hello       *helloAssembly
	helloCredit *hostHelloCredit

	// http reassembles HTTP/1 headers so snapshots can carry causal counters.
	http *httpAssembly

	// ics holds causal ICS/OT framing and counters for Connection snapshots.
	ics *icsTracker

	// dnsQuery holds causal DNS lexical state for opt-in v0.9 Connection context.
	dnsQuery *dnsquery.FlowState
}

// atomicConnMap contains all connections and provides synchronized access.
type atomicConnMap struct {
	sync.Mutex
	operations sync.RWMutex
	Items      map[string]*connection
	History    map[string][]*connection
	dirty      map[string]struct{}
}

// Size returns the number of elements in the Items map.
func (a *atomicConnMap) Size() int {
	a.operations.RLock()
	defer a.operations.RUnlock()
	if conf != nil && conf.AggregateStore != nil {
		var count int64
		_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error {
			var err error
			count, err = tx.Count("connection/")
			return err
		})
		return int(count)
	}
	a.Lock()
	defer a.Unlock()

	return len(a.Items)
}

var conns = &atomicConnMap{
	Items:   make(map[string]*connection),
	History: make(map[string][]*connection),
}

// ResetConnections clears all connections from memory
// This should be called when resetting state between processing different files
func ResetConnections() {
	conns.operations.Lock()
	defer conns.operations.Unlock()
	if conf != nil && conf.AggregateStore != nil {
		_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error { return tx.Delete("connection/") })
	}
	conns.Lock()
	conns.Items = make(map[string]*connection)
	conns.History = make(map[string][]*connection)
	conns.dirty = nil
	conns.Unlock()
	storedDirty = nil
	resetCausalDevices()
	resetV09Context()
	initialSnapshots.Lock()
	initialSnapshots.pending, initialSnapshots.index = nil, nil
	initialSnapshots.Unlock()
	resetObservationEmissions()
}

// initialSnapshot is a scheduled observation's state after its first packet.
// It is written with Checkpoint.Reason "initial" at the next barrier, before
// that barrier's periodic rows, so a connection's first contribution is not
// merged into the first interval.
type initialSnapshot struct {
	record     *types.Connection
	apps       map[string]struct{}
	clientIP   string
	clientPort string
	sni        string
	pktsC2S    int64
	pktsS2C    int64
	ordinal    uint64
	at         int64
	generation uint64
	timestamps bool
	// changed is set once a later packet updates the live connection.
	changed bool
}

var initialSnapshots struct {
	sync.Mutex
	enabled bool
	pending []initialSnapshot
	index   map[string]int
}

// initialEnabled lets the packet path skip the lock while snapshots are off.
var initialEnabled atomic.Bool

// EnableInitialSnapshots makes each new observation queue an initial snapshot.
// Offline Connection schedules enable it; it also drops pending snapshots.
func EnableInitialSnapshots(on bool) {
	initialSnapshots.Lock()
	initialSnapshots.enabled, initialSnapshots.pending, initialSnapshots.index = on, nil, nil
	initialEnabled.Store(on)
	initialSnapshots.Unlock()
}

// touchConnection records an update to the live state. The first update after
// a written row also marks a pending initial snapshot as superseded, so it does
// not borrow protocol counts read at the later boundary.
func touchConnection(c *connection) {
	if c.flushed && initialEnabled.Load() {
		initialSnapshots.Lock()
		if i, ok := initialSnapshots.index[c.ObservationID]; ok {
			initialSnapshots.pending[i].changed = true
		}
		initialSnapshots.Unlock()
	}
	c.flushed = false
	markConnectionDirty(c)
}

// queueInitialSnapshot freezes the state of a connection created by its first
// packet. The live state continues at SnapshotSequence 1 and counts as written,
// so an unchanged connection gets no periodic row at the next boundary.
func queueInitialSnapshot(c *connection) {
	initialSnapshots.Lock()
	defer initialSnapshots.Unlock()
	if !initialSnapshots.enabled {
		return
	}
	finishObservation(c, false)
	calculateJA4L(c)
	// DNS lexical state is cloned onto the pending initial row here.
	// L2 and peer-history are stamped later in writeInitialSnapshots, which
	// overwrites those fields after any SNI or out-of-order history arrives.
	stampV09DNS(c.Connection, c.clientIP, c.startedAt, activityOrdinal(c), c.dnsQuery)
	s := initialSnapshot{record: proto.Clone(c.Connection).(*types.Connection), clientIP: c.clientIP, clientPort: c.clientPort, sni: c.sni,
		pktsC2S: c.packetsClientToServer, pktsS2C: c.packetsServerToClient, at: c.startedAt, generation: c.generation, timestamps: true}
	if len(c.applications) > 0 {
		s.apps = make(map[string]struct{}, len(c.applications))
		for app := range c.applications {
			s.apps[app] = struct{}{}
		}
	}
	if a := c.Activity; a != nil {
		s.ordinal, s.timestamps = a.FirstPacketOrdinal, a.TimestampsUnavailable == 0
	}
	initialSnapshots.pending = append(initialSnapshots.pending, s)
	if initialSnapshots.index == nil {
		initialSnapshots.index = map[string]int{}
	}
	initialSnapshots.index[s.record.ObservationID] = len(initialSnapshots.pending) - 1
	c.SnapshotSequence = 1
	c.flushed = true
}

// writeInitialSnapshots writes the pending initial snapshots in input order.
func writeInitialSnapshots(decoder *Decoder) (int64, error) {
	if decoder.Checkpoint == nil {
		return 0, nil
	}
	initialSnapshots.Lock()
	pending := initialSnapshots.pending
	initialSnapshots.pending, initialSnapshots.index = nil, nil
	initialSnapshots.Unlock()
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].ordinal != pending[j].ordinal {
			return pending[i].ordinal < pending[j].ordinal
		}
		return pending[i].record.ObservationID < pending[j].record.ObservationID
	})
	var n int64
	for _, s := range pending {
		mark := initialCheckpoint(decoder, s)
		s.record.Checkpoint = mark
		stampConnectionRow(s.record, s.at)
		stampV09At(s.record, s.clientIP, s.at, s.ordinal, nil)
		// Counts read at this boundary describe the first packet only while the
		// connection is unchanged; a superseded initial row carries none.
		if !s.changed && decoder.ReadProtocolCounts != nil {
			counts, err := decoder.ReadProtocolCounts(s.record.ObservationID, false)
			if err != nil {
				return n, err
			}
			s.record.ProtocolCounts = counts
		}
		if err := decoder.writeConn(s.record, s.clientIP, s.clientPort, s.apps, s.pktsC2S, s.pktsS2C, s.sni); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

var connectionDecoder = newAccumulatingPacketDecoder(
	types.Type_NC_Connection,
	"Connection",
	"A connection represents bi-directional network communication between two hosts based on the combined link-, network- and transport layer identifiers",
	nil,
	func(p gopacket.Packet) proto.Message {
		return handlePacket(p)
	},
	func(decoder *Decoder) error {
		conns.operations.Lock()
		defer conns.operations.Unlock()
		if _, err := writeInitialSnapshots(decoder); err != nil {
			return err
		}
		if conf != nil && conf.AggregateStore != nil {
			_, err := flushStoredConnections(decoder, false)
			return err
		}

		conns.Lock()
		defer conns.Unlock()
		// stable output order: Items is a map
		idents := connectionKeysLocked()
		sortConnectionKeys(decoder, idents)

		if conf.TorCertificates.NeedsCorrelation() {
			for _, ident := range idents {
				seedConnectionTor(conns.Items[ident])
			}
		}
		// The writer serializes records anyway; writing in key order keeps the
		// output identical between runs, as the aggregate-store path does.
		for i, ident := range idents {
			if err := writeConnectionRecord(decoder, conns.Items[ident], true); err != nil {
				return err
			}
			if !decoderconfig.Instance.Quiet {
				utils.ClearLine()
				fmt.Print("processing remaining Connection audit records... ", "(", i+1, "/", len(idents), ")")
			}
		}
		return nil
	},
	// FlushState: Write current state without clearing in-memory data
	func(decoder *Decoder) int64 {
		conns.operations.RLock()
		defer conns.operations.RUnlock()
		numInitial, err := writeInitialSnapshots(decoder)
		if err != nil {
			decoder.recordFlushError(err)
			return numInitial
		}
		if conf != nil && conf.AggregateStore != nil {
			count, err := flushStoredConnections(decoder, true)
			decoder.recordFlushError(err)
			return numInitial + count
		}
		numFlushed := numInitial

		// Snapshot only connections dirtied since the previous flush. Clearing
		// the dirty set first lets concurrent updates re-queue themselves.
		conns.Lock()
		idents := takeDirtyConnectionKeysLocked()
		sortConnectionKeys(decoder, idents)

		items := make([]*connection, 0, len(idents))
		for _, ident := range idents {
			if conn := conns.Items[ident]; conn != nil {
				items = append(items, conn)
			}
		}
		conns.Unlock()

		// Write connections changed since the previous flush without clearing
		for i, conn := range items {
			conn.Lock()
			if !conn.flushed {
				// Write the connection record directly without going through the worker pool
				if err := writeConnectionRecord(decoder, conn, false); err != nil {
					conn.Unlock()
					restoreDirtyConnections(items[i:])
					decoder.recordFlushError(err)
					return numFlushed
				}
				conn.flushed = true
				numFlushed++
			}
			conn.Unlock()
		}

		return numFlushed
	},
)

// ObservedPacket carries the assigned generation from the packet decoder to
// reassembly during one worker iteration, without changing shared packet metadata.
type ObservedPacket struct {
	gopacket.Packet
	ObservationID string
}

func handlePacket(p gopacket.Packet) proto.Message {
	// Reset and final flushing must wait for admitted updates to finish.
	conns.operations.RLock()
	defer conns.operations.RUnlock()
	observeCausalDevice(p)
	observeV09Packet(p)

	// assemble connectionID
	connID := connectionID{}
	connID.Scope = packetview.Scope(p)
	ll := p.LinkLayer()
	if ll != nil {
		connID.LinkFlowID = ll.LinkFlow().FastHash()
	}

	nl := p.NetworkLayer()
	if nl != nil {
		connID.NetworkFlowID = nl.NetworkFlow().FastHash()
		switch ip := nl.(type) {
		case *layers.IPv4:
			connID.IPProtocol = uint8(ip.Protocol)
		case *layers.IPv6:
			connID.IPProtocol = uint8(ip.NextHeader)
		}
	}

	tl := p.TransportLayer()
	if tl != nil {
		connID.TransportFlowID = tl.TransportFlow().FastHash()
	}
	if nl != nil && tl != nil {
		_, ipv4 := nl.(*layers.IPv4)
		_, ipv6 := nl.(*layers.IPv6)
		if ipv4 || ipv6 {
			a, b := net.JoinHostPort(nl.NetworkFlow().Src().String(), connectionPort(tl.TransportFlow().Src())), net.JoinHostPort(nl.NetworkFlow().Dst().String(), connectionPort(tl.TransportFlow().Dst()))
			if a > b {
				a, b = b, a
			}
			connID.Tuple = a + "/" + b
			switch tl.(type) {
			case *layers.TCP:
				connID.IPProtocol = 6
			case *layers.UDP:
				connID.IPProtocol = 17
			case *layers.SCTP:
				connID.IPProtocol = 132
			}
		}
	}

	// lookup connection
	key := connID.String()
	if conf != nil && conf.AggregateStore != nil {
		handleStoredConnection(p, connID, ll, nl, tl)
		return nil
	}
retry:
	conns.Lock()

	if conn, ok := conns.Items[key]; ok {
		if history := conns.History[key]; len(history) > 0 && p.Metadata().Timestamp.UnixNano() < conn.startedAt {
			conn = history[0]
			for i := len(history) - 1; i >= 0; i-- {
				if history[i].startedAt <= p.Metadata().Timestamp.UnixNano() {
					conn = history[i]
					break
				}
			}
		}
		conns.Unlock()

		conn.Lock()
		if conn.archived && p.Metadata().Timestamp.UnixNano() >= conn.endedAt {
			conn.Unlock()
			goto retry
		}
		if !conn.archived && connectionNewSYN(conn, p) {
			conns.Lock()
			if conns.Items[key] != conn {
				conns.Unlock()
				conn.Unlock()
				goto retry
			}
			conn.archived, conn.flushed = true, false
			conn.endedAt = p.Metadata().Timestamp.UnixNano()
			conn.snapshotOrder = ""
			noteTerminal(conn, p)
			conns.History[key] = append(conns.History[key], conn)
			archivedKey := key + "/" + strconv.FormatUint(conn.generation, 10)
			conns.Items[archivedKey] = conn
			markConnectionDirtyLocked(archivedKey, conn)
			next := makeConnection(p, connID, ll, nl, tl, conn.generation+1)
			conns.Items[key] = next
			markConnectionDirtyLocked(key, next)
			conns.Unlock()
			conn.Unlock()
			return nil
		}

		updateConnection(conn, p, ll, nl, tl)
		credit := conn.takeHelloCredit()
		conn.Unlock()
		credit.apply()
	} else {
		created := makeConnection(p, connID, ll, nl, tl, 0)
		conns.Items[key] = created
		markConnectionDirtyLocked(key, created)
		conns.Unlock()
	}
	return nil
}

func updateConnection(conn *connection, p gopacket.Packet, ll gopacket.LinkLayer, nl gopacket.NetworkLayer, tl gopacket.TransportLayer) {
	if view, ok := p.(*ObservedPacket); ok {
		view.ObservationID = conn.ObservationID
	}
	touchConnection(conn)
	if conn.Lifecycle == nil {
		newObservationEvidence(conn.Connection, conn.TimestampFirst)
	}
	prevLast := conn.TimestampLast
	// An earlier packet decides the direction only while no handshake has.
	if p.Metadata().Timestamp.Before(time.Unix(0, conn.TimestampFirst).UTC()) {
		conn.TimestampFirst = p.Metadata().Timestamp.UnixNano()
		if conn.Lifecycle.DirectionSource == directionFirstPacket && nl != nil && !fromClient(conn, p) {
			reorient(conn, directionFirstPacket)
		}
	}

	// track amount of transferred bytes (application layer payload)
	// Use transport layer payload to capture all app data, not just decoded application layers
	// ApplicationLayer() only returns decoded protocols (DNS, TLS, etc.), not raw HTTP/other data
	if tl != nil {
		conn.AppPayloadSize64 += int64(len(tl.LayerPayload()))
	}

	packetCount, wireBytes, first, last := packetview.Accounting(p)
	conn.TimestampFirst = min(conn.TimestampFirst, first)
	conn.TimestampLast = max(conn.TimestampLast, last)
	if context := packetview.FromCapture(p.Metadata().CaptureInfo); context != nil && context.Reassembled {
		conn.ReassembledDatagrams++
	}
	trackObservation(conn, p, prevLast, false)
	if nl != nil {
		if fromClient(conn, p) {
			conn.BytesClientToServer += wireBytes
			conn.packetsClientToServer += packetCount
		} else {
			conn.BytesServerToClient += wireBytes
			conn.packetsServerToClient += packetCount
		}
	}
	conn.NumPackets64 += packetCount
	conn.NumPackets = connectionLegacyCounter(conn.NumPackets64, conn.Connection)
	conn.AppPayloadSize = connectionLegacyCounter(conn.AppPayloadSize64, conn.Connection)
	trackTCPStats(conn, p)
	trackICS(conn, p)
	trackV09Connection(conn, p)
	conn.TotalSize64 += wireBytes
	conn.TotalSize = connectionLegacyCounter(conn.TotalSize64, conn.Connection)

	// check if LAST timestamp was before the current packet
	if conn.TimestampLast < p.Metadata().Timestamp.UnixNano() {
		// current packet is newer
		// update last seen timestamp
		conn.TimestampLast = p.Metadata().Timestamp.UnixNano()

		// the duration will be calculated once the connection is written to the audit record writer
		// so there is no need to calculate it in real-time
	} // else: do nothing, timestamp is still the oldest one

	// DPI: detect applications
	dpiStart := time.Now()
	dpiResults := dpi.GetProtocols(p)
	if dpiResults != nil && conf.PerfTracker != nil {
		conf.PerfTracker.RecordDPI(time.Since(dpiStart))
	}
	for protocol := range dpiResults {
		if conn.applications == nil {
			conn.applications = make(map[string]struct{})
		}
		conn.applications[protocol] = struct{}{}
		if protocol == "TOR" {
			seedConnectionTor(conn)
		}
	}

}

func makeConnection(p gopacket.Packet, connID connectionID, ll gopacket.LinkLayer, nl gopacket.NetworkLayer, tl gopacket.TransportLayer, generation uint64) *connection {
	co := &types.Connection{}
	packetCount, wireBytes, first, last := packetview.Accounting(p)
	co.NetworkScope = packetview.Scope(p)
	if context := packetview.FromCapture(p.Metadata().CaptureInfo); context != nil {
		co.Encapsulations = context.Tunnels
		co.Normalization = context.Status
		if context.Reassembled {
			co.ReassembledDatagrams = 1
		}
	}
	for _, context := range p.Metadata().CaptureInfo.AncillaryData {
		if stamp, ok := context.(dnscontext.Snapshot); ok {
			applyDNSSnapshot(co, stamp)
		}
	}
	observationID := sha256.Sum256([]byte(connID.String() + "/" + strconv.FormatInt(p.Metadata().Timestamp.UnixNano(), 10) + "/" + strconv.FormatUint(generation, 10)))
	co.ObservationID = hex.EncodeToString(observationID[:])
	if view, ok := p.(*ObservedPacket); ok {
		view.ObservationID = co.ObservationID
	}
	co.CounterSemantics = "tuple-cumulative"
	co.ObservationBoundary = "first-observed"
	if tcp, ok := tl.(*layers.TCP); ok && tcp.SYN && !tcp.ACK {
		co.ObservationBoundary = "initial-syn"
	}
	if generation > 0 {
		co.ObservationBoundary = "new-syn-observed"
	}
	co.CommunityID = CalcCommunityID(p)
	co.TimestampFirst, co.TimestampLast = first, last
	co.TotalSize64 = wireBytes
	co.TotalSize = connectionLegacyCounter(co.TotalSize64, co)
	co.NumPackets = connectionLegacyCounter(packetCount, co)
	co.NumPackets64 = packetCount

	if ll != nil {
		co.LinkProto = ll.LayerType().String()
		if len(ll.LinkFlow().Src().Raw()) > 0 {
			co.SrcMAC = ll.LinkFlow().Src().String()
		}
		if len(ll.LinkFlow().Dst().Raw()) > 0 {
			co.DstMAC = ll.LinkFlow().Dst().String()
		}
	}
	if nl != nil {
		co.NetworkProto = nl.LayerType().String()
		if len(nl.NetworkFlow().Src().Raw()) > 0 {
			co.SrcIP = nl.NetworkFlow().Src().String()
		}
		if len(nl.NetworkFlow().Dst().Raw()) > 0 {
			co.DstIP = nl.NetworkFlow().Dst().String()
		}
	}
	if tl != nil {
		co.TransportProto = tl.LayerType().String()
		// Check if the endpoint has valid data before converting to string
		co.SrcPort = connectionPort(tl.TransportFlow().Src())
		co.DstPort = connectionPort(tl.TransportFlow().Dst())
	} else if connID.IPProtocol != 0 {
		co.TransportProto = layers.IPProtocol(connID.IPProtocol).String()
	}
	if al := p.ApplicationLayer(); al != nil {
		co.ApplicationProto = al.LayerType().String()
	}
	// Use transport layer payload for app data size - captures all payload data
	// not just decoded application layers (like DNS, TLS)
	if tl != nil {
		co.AppPayloadSize64 = int64(len(tl.LayerPayload()))
		co.AppPayloadSize = connectionLegacyCounter(co.AppPayloadSize64, co)
	}

	// track amount of transferred bytes
	co.BytesClientToServer += wireBytes

	// DPI: detect applications
	var apps map[string]struct{}
	dpiResults := dpi.GetProtocols(p)
	for protocol := range dpiResults {
		if apps == nil {
			apps = make(map[string]struct{})
		}
		apps[protocol] = struct{}{}
	}

	newConn := &connection{
		Connection:            co,
		clientIP:              co.SrcIP,
		clientPort:            co.SrcPort,
		applications:          apps,
		packetsClientToServer: packetCount,
		startedAt:             p.Metadata().Timestamp.UnixNano(),
		generation:            generation,
	}
	newObservationEvidence(co, newConn.startedAt)
	trackTCPStats(newConn, p)
	trackObservation(newConn, p, newConn.startedAt, true)
	trackICS(newConn, p)
	trackV09Connection(newConn, p)
	noteV09Start(newConn, p)
	if _, ok := apps["TOR"]; ok {
		seedConnectionTor(newConn)
	}
	queueInitialSnapshot(newConn)
	return newConn
}

// Truncated decodes can expose a transport layer without complete port endpoints.
func connectionPort(endpoint gopacket.Endpoint) string {
	raw := endpoint.Raw()
	if len(raw) == 0 {
		return ""
	}
	switch endpoint.EndpointType() {
	case layers.EndpointTCPPort, layers.EndpointUDPPort, layers.EndpointSCTPPort, layers.EndpointUDPLitePort:
		if len(raw) != 2 {
			return ""
		}
	case layers.EndpointRUDPPort:
		if len(raw) != 1 {
			return ""
		}
	}
	return endpoint.String()
}

func connectionNewSYN(conn *connection, p gopacket.Packet) bool {
	tcp, ok := p.TransportLayer().(*layers.TCP)
	return ok && tcp.SYN && !tcp.ACK && p.Metadata().Timestamp.UnixNano() >= conn.TimestampLast &&
		(conn.tcpClosed || !conn.tcpSynSeen || tcp.Seq != conn.tcpSynSequence)
}

func trackTCPStats(conn *connection, p gopacket.Packet) {
	co := conn.Connection
	if t, ok := p.TransportLayer().(*layers.TCP); ok {
		if t.ACK {
			incrementConnectionFlag(&co.NumACKFlags, co)
		}
		if t.CWR {
			incrementConnectionFlag(&co.NumCWRFlags, co)
		}
		if t.ECE {
			incrementConnectionFlag(&co.NumECEFlags, co)
		}
		if t.FIN {
			incrementConnectionFlag(&co.NumFINFlags, co)
		}
		if t.RST {
			incrementConnectionFlag(&co.NumRSTFlags, co)
		}
		if t.NS {
			incrementConnectionFlag(&co.NumNSFlags, co)
		}
		if t.PSH {
			incrementConnectionFlag(&co.NumPSHFlags, co)
		}
		if t.URG {
			incrementConnectionFlag(&co.NumURGFlags, co)
		}
		if t.SYN {
			incrementConnectionFlag(&co.NumSYNFlags, co)
		}
		conn.windowSum += uint64(t.Window)
		conn.windowSamples++
		co.MeanWindowSize = int32(conn.windowSum / conn.windowSamples)
	}
}

func connectionLegacyCounter(value int64, record *types.Connection) int32 {
	if value > math.MaxInt32 {
		record.LegacyCountersSaturated = true
		return math.MaxInt32
	}
	return int32(value)
}

func incrementConnectionFlag(counter *int32, record *types.Connection) {
	if *counter == math.MaxInt32 {
		record.LegacyCountersSaturated = true
		return
	}
	*counter++
}

/*func flushConns(p gopacket.Packet) {
	selectConns := make([]*types.Connection, 0)

	for id, entry := range conns.Items {

		// flush entries whose last timestamp is connTimeOut older than current packet
		if p.Metadata().Timestamp.Sub(time.Unix(0, entry.TimestampLast)) > conf.ConnTimeOut {

			selectConns = append(selectConns, entry.Connection)

			// cleanup
			delete(conns.Items, id)
		}
	}

	// flush selection in background
	go func() {
		for _, selectedConn := range selectConns {
			writeConn(selectedConn)
		}
	}()
}*/

// writeConn writes the connection.
func (d *Decoder) writeConn(conn *types.Connection, clientIP, clientPort string, apps map[string]struct{}, pktsC2S, pktsS2C int64, sni string) error {
	state := conn
	// Derive traffic fields on a copy, preserving subsequent packet accounting.
	conn = proto.Clone(conn).(*types.Connection)
	conn.SnapshotSequence++

	// calculate duration
	conn.Duration = time.Unix(0, conn.TimestampLast).Sub(time.Unix(0, conn.TimestampFirst)).Nanoseconds()

	// Set SNI if detected from TLS ClientHello
	if sni != "" {
		conn.Sni = sni
	}

	// Present counters in the earliest observed endpoint direction.
	if clientIP != conn.SrcIP || clientPort != conn.SrcPort {

		// swap num bytes tracked
		conn.BytesClientToServer, conn.BytesServerToClient = conn.BytesServerToClient, conn.BytesClientToServer
		// swap packet counts too
		pktsC2S, pktsS2C = pktsS2C, pktsC2S
	}

	// Populate behavioral analysis fields
	conn.PacketsClientToServer = pktsC2S
	conn.PacketsServerToClient = pktsS2C

	// Calculate byte ratio (client/server) - indicator for beaconing if very consistent
	if conn.BytesServerToClient > 0 {
		conn.ByteRatio = float64(conn.BytesClientToServer) / float64(conn.BytesServerToClient)
	}

	conn.ProducerConsumerRatio = dnsaudit.ProducerConsumerRatio(conn.BytesClientToServer, conn.BytesServerToClient)

	// Calculate packet ratio
	if pktsS2C > 0 {
		conn.PacketRatio = float64(pktsC2S) / float64(pktsS2C)
	}

	// Calculate average packet sizes
	if pktsC2S > 0 {
		conn.AvgPacketSizeClientToServer = int32(conn.BytesClientToServer / pktsC2S)
	}
	if pktsS2C > 0 {
		conn.AvgPacketSizeServerToClient = int32(conn.BytesServerToClient / pktsS2C)
	}

	conn.Established = pktsC2S > 0 && pktsS2C > 0 && conn.AppPayloadSize64 > 0
	conn.TorLikeCertificateSHA256 = conf.TorCertificates.Match(conn)

	// Check if connection is external (either IP is not RFC1918 private)
	conn.IsExternal = (conn.SrcIP != "" && !isPrivateIP(conn.SrcIP)) || (conn.DstIP != "" && !isPrivateIP(conn.DstIP))

	// Check for broadcast/multicast
	conn.IsBroadcast = isBroadcastIP(conn.DstIP)
	conn.IsMulticast = isMulticastIP(conn.DstIP)

	// populate Applications from DPI results
	if len(apps) > 0 {
		conn.Applications = make([]string, 0, len(apps))
		for app := range apps {
			conn.Applications = append(conn.Applications, app)
		}
		// DetectedProtocolName is derived from the first entry below, so the
		// map order would otherwise decide which protocol gets reported.
		sort.Strings(conn.Applications)
	}
	conn.TorEvidence = conf.TorCertificates.Evidence(conn)

	// Lookup service name for the destination (server) port
	if conn.DstPort != "" {
		if dstPort, err := strconv.Atoi(conn.DstPort); err == nil {
			// Use the transport protocol for lookup
			protocol := ""
			if conn.TransportProto == "TCP" {
				protocol = "TCP"
			} else if conn.TransportProto == "UDP" {
				protocol = "UDP"
			}

			if protocol != "" {
				conn.ServerPortName = resolvers.LookupServiceByPort(dstPort, protocol)
			}
		}
	}

	// GeoIP enrichment: attach country/ASN directly to the connection so
	// geographic-anomaly rules (e.g. S7comm from an unexpected country) can run
	// on Connection records. LookupGeolocation self-gates and returns empty
	// strings when the resolver is disabled or the address is unresolvable, so
	// this is a no-op in that case. Only public addresses are looked up.
	if conn.SrcIP != "" && !isPrivateIP(conn.SrcIP) {
		conn.SrcGeoLocation, conn.SrcASN = resolvers.LookupGeolocation(conn.SrcIP)
	}
	if conn.DstIP != "" && !isPrivateIP(conn.DstIP) {
		conn.DstGeoLocation, conn.DstASN = resolvers.LookupGeolocation(conn.DstIP)
	}

	// Set detected protocol name from DPI or transport protocol
	if len(conn.Applications) > 0 {
		// Use the first DPI-detected application as the protocol name
		conn.DetectedProtocolName = decoderutils.CanonicalProtocol(conn.Applications[0])
	} else if conn.ApplicationProto != "" && conn.ApplicationProto != "Payload" && conn.ApplicationProto != "DecodeFailure" {
		// Fallback to application layer protocol if available and meaningful
		conn.DetectedProtocolName = decoderutils.CanonicalProtocol(conn.ApplicationProto)
	} else {
		conn.DetectedProtocolName = ""
	}

	if conf.ExportMetrics {
		conn.Inc()
	}
	// Availability is remembered under the real observation id. A numerical
	// profile rewrites that id on the clone that is written.
	emittedID, emittedNS := conn.ObservationID, conn.AvailablePacketNS
	var emittedOrdinal uint64
	if conn.Checkpoint != nil {
		emittedOrdinal = conn.Checkpoint.AvailableInputPacketOrdinal
	}
	if conf.ObservationProfile == ProfileNumerical {
		sequence := conn.SnapshotSequence
		conn = numericalConnection(conn, conf.PseudonymKey)
		conn.SnapshotSequence = sequence
	}

	var err error
	if conf.ExchangeRun != nil {
		err = conf.ExchangeRun.WriteConnection(conn, d.Writer.Write)
	} else if conf.ConnectionRun != nil {
		err = conf.ConnectionRun.WriteConnectionReplay(conn, d.Writer.Write)
	} else {
		err = d.Writer.Write(conn)
	}
	if err != nil {
		return fmt.Errorf("write Connection snapshot %d: %w", conn.SnapshotSequence, err)
	}
	state.SnapshotSequence = conn.SnapshotSequence
	atomic.AddInt64(&d.NumRecordsWritten, 1)
	d.noteScheduledEmission(conn.Checkpoint)
	noteObservationEmission(emittedID, emittedOrdinal, emittedNS)
	return nil
}

// initialCheckpoint is the first-packet row. Its clock never goes backwards
// relative to a row already emitted in this run, and it is never unmarked.
func initialCheckpoint(decoder *Decoder, s initialSnapshot) *types.ConnectionCheckpoint {
	mark := &types.ConnectionCheckpoint{InputPacketOrdinal: s.ordinal, AvailableInputPacketOrdinal: s.ordinal, ObservationGeneration: s.generation, Reason: "initial"}
	if s.timestamps && s.at > 0 {
		mark.HasWatermark, mark.WatermarkNS, mark.SnapshotAtNS = true, s.at, s.at
	}
	if mark.SnapshotAtNS <= 0 || !mark.HasWatermark {
		mark.HasWatermark = true
		switch {
		case decoder.lastEmittedSnapshotAt > 0:
			mark.WatermarkNS, mark.SnapshotAtNS = decoder.lastEmittedSnapshotAt, decoder.lastEmittedSnapshotAt
		case s.at > 0:
			mark.WatermarkNS, mark.SnapshotAtNS = s.at, s.at
		case decoder.Checkpoint != nil && decoder.Checkpoint.SnapshotAtNS > 0:
			mark.WatermarkNS, mark.SnapshotAtNS = decoder.Checkpoint.WatermarkNS, decoder.Checkpoint.SnapshotAtNS
		default:
			mark.WatermarkNS, mark.SnapshotAtNS = 1, 1
		}
	}
	if decoder.lastEmittedSnapshotAt > mark.SnapshotAtNS {
		mark.HasWatermark = true
		mark.SnapshotAtNS = decoder.lastEmittedSnapshotAt
		if mark.WatermarkNS <= 0 {
			mark.WatermarkNS = mark.SnapshotAtNS
		}
	}
	if mark.AvailableInputPacketOrdinal == 0 {
		switch {
		case decoder.lastEmittedAvailable > 0:
			mark.AvailableInputPacketOrdinal = decoder.lastEmittedAvailable
		case decoder.Checkpoint != nil && decoder.Checkpoint.AvailableInputPacketOrdinal > 0:
			mark.AvailableInputPacketOrdinal = decoder.Checkpoint.AvailableInputPacketOrdinal
		default:
			mark.AvailableInputPacketOrdinal = 1
		}
	}
	if mark.InputPacketOrdinal == 0 {
		mark.InputPacketOrdinal = mark.AvailableInputPacketOrdinal
	}
	return mark
}

func (d *Decoder) noteScheduledEmission(mark *types.ConnectionCheckpoint) {
	if mark == nil {
		return
	}
	if mark.SnapshotAtNS > d.lastEmittedSnapshotAt {
		d.lastEmittedSnapshotAt = mark.SnapshotAtNS
	}
	if mark.AvailableInputPacketOrdinal > d.lastEmittedAvailable {
		d.lastEmittedAvailable = mark.AvailableInputPacketOrdinal
	}
}

func noteTerminal(conn *connection, p gopacket.Packet) {
	if conn.terminalOrdinal != 0 {
		return
	}
	ordinal, at := packetOrdinalTime(p)
	if ordinal == 0 {
		return
	}
	conn.terminalOrdinal = ordinal
	conn.terminalPacketNS = at
}

func packetOrdinalTime(p gopacket.Packet) (uint64, int64) {
	if p == nil {
		return 0, 0
	}
	context := packetview.FromCapture(p.Metadata().CaptureInfo)
	var ordinal uint64
	var at int64
	if context != nil {
		for _, ref := range context.Packets {
			if ref != nil && ref.Ordinal > ordinal {
				ordinal = ref.Ordinal
				at = ref.Timestamp
			}
		}
	}
	if ordinal == 0 {
		return 0, 0
	}
	if at == 0 {
		at = p.Metadata().Timestamp.UnixNano()
	}
	return ordinal, at
}

// ordinalPacketNS is the capture time of the packet named by ordinal.
func (conn *connection) ordinalPacketNS(ordinal uint64) int64 {
	if ordinal == 0 {
		return 0
	}
	if conn.terminalOrdinal == ordinal && conn.terminalPacketNS != 0 {
		return conn.terminalPacketNS
	}
	if conn.Activity != nil && conn.Activity.LastPacketOrdinal == ordinal && conn.lastOrdinalNS != 0 {
		return conn.lastOrdinalNS
	}
	return 0
}

// closingOrdinal is the packet that closed, replaced or timed the observation
// out. Zero leaves the capture-final ordinal in place for a connection that is
// still open at EOF.
func (conn *connection) closingOrdinal(mark *types.ConnectionCheckpoint) uint64 {
	if mark == nil || !mark.Final {
		return 0
	}
	if conn.terminalOrdinal > 0 {
		return conn.terminalOrdinal
	}
	if conn.tcpClosed || conn.archived {
		if conn.Activity != nil {
			return conn.Activity.LastPacketOrdinal
		}
		return 0
	}
	if conf == nil || conf.ConnTimeOut <= 0 || conn.TimestampLast <= 0 || mark.WatermarkNS <= conn.TimestampLast {
		return 0
	}
	if time.Duration(mark.WatermarkNS-conn.TimestampLast) < conf.ConnTimeOut {
		return 0
	}
	if conn.Activity != nil {
		return conn.Activity.LastPacketOrdinal
	}
	return 0
}

// writeConnectionRecord writes a connection's current state.
func writeConnectionRecord(decoder *Decoder, conn *connection, final bool) error {
	if decoder.ReadProtocolCounts != nil {
		counts, err := decoder.ReadProtocolCounts(conn.ObservationID, final)
		if err != nil {
			return err
		}
		conn.ProtocolCounts = counts
		defer func() { conn.ProtocolCounts = nil }()
	}
	var lowered uint64
	if decoder.Checkpoint != nil {
		checkpoint := *decoder.Checkpoint
		checkpoint.ObservationGeneration = conn.generation
		barrier := checkpoint.AvailableInputPacketOrdinal
		if ordinal := conn.closingOrdinal(&checkpoint); ordinal > 0 {
			checkpoint.AvailableInputPacketOrdinal = ordinal
			if ordinal != barrier {
				lowered = ordinal
			}
		}
		conn.Checkpoint = &checkpoint
		defer func() { conn.Checkpoint = nil }()
	}
	finishObservation(conn, final || decoder.Checkpoint != nil && decoder.Checkpoint.Final)
	// Calculate JA4L fingerprints before writing
	calculateJA4L(conn)
	packetNS := int64(0)
	if conn.Checkpoint != nil {
		packetNS = decoder.AvailablePacketNS
		// A lowered EoC ordinal names the closing or timeout packet, not the
		// capture-final barrier packet whose time is still on the decoder.
		if lowered != 0 {
			if ns := conn.ordinalPacketNS(lowered); ns != 0 {
				packetNS = ns
			}
		}
		// An interval row already published for this observation cannot be
		// followed by a final row that names an earlier packet.
		packetNS = clampFinalAvailability(conn.ObservationID, conn.Checkpoint, packetNS)
	}
	stampConnectionRow(conn.Connection, packetNS)
	refreshDNSContext(conn.Connection, conn.clientIP, decoder)
	stampV09Context(conn.Connection, conn.clientIP, decoder, conn.dnsQuery)
	return decoder.writeConn(conn.Connection, conn.clientIP, conn.clientPort, conn.applications, conn.packetsClientToServer, conn.packetsServerToClient, conn.sni)
}
