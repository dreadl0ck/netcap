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
	"log"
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

	// to break the initialization loop when accessing the connectionDecoder variable within the connection processor
	// we simply set a reference to it when passing connections to the workers.
	decoder *Decoder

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
	flushed              bool
	tcpClosed            bool
	tcpSynSeen           bool
	tcpSynSequence       uint32
	finClient, finServer bool

	// JA4L timing fields (tracked at runtime, calculated at flush)
	synTimestamp         int64 // Timestamp when SYN was first seen
	synAckTimestamp      int64 // Timestamp when SYN-ACK was first seen
	synTTL               uint8 // TTL from the SYN packet
	clientHelloTimestamp int64 // Timestamp when TLS ClientHello was first seen
	serverHelloTimestamp int64 // Timestamp when TLS ServerHello was first seen

	// TLS SNI (Server Name Indication)
	sni string // SNI hostname from TLS ClientHello
}

// atomicConnMap contains all connections and provides synchronized access.
type atomicConnMap struct {
	sync.Mutex
	operations sync.RWMutex
	Items      map[string]*connection
	History    map[string][]*connection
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
	conns.Unlock()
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
		if conf != nil && conf.AggregateStore != nil {
			_, err := flushStoredConnections(decoder, false)
			return err
		}

		cp := connectionProcessor{}
		cp.initWorkers(decoderconfig.Instance.StreamBufferSize, decoderconfig.Instance.NumStreamWorkers)

		conns.Lock()
		cp.numTotal = len(conns.Items)

		// stable output order: Items is a map
		idents := make([]string, 0, len(conns.Items))
		for ident := range conns.Items {
			idents = append(idents, ident)
		}
		sort.Strings(idents)

		if conf.TorCertificates.NeedsCorrelation() {
			for _, ident := range idents {
				seedConnectionTor(conns.Items[ident])
			}
		}
		for _, ident := range idents {
			conn := conns.Items[ident]
			conn.decoder = decoder
			cp.handleConnection(conn)
		}
		conns.Unlock()
		cp.wg.Wait()

		// CRITICAL: Stop all workers by sending nil, then close channels
		for i, w := range cp.workers {
			w <- nil            // Signal worker to exit
			close(w)            // Close the channel
			cp.workers[i] = nil // Nil out reference to help GC
		}

		return nil
	},
	// FlushState: Write current state without clearing in-memory data
	func(decoder *Decoder) int64 {
		conns.operations.RLock()
		defer conns.operations.RUnlock()
		if conf != nil && conf.AggregateStore != nil {
			count, _ := flushStoredConnections(decoder, true)
			return count
		}
		var numFlushed int64

		// Take a snapshot of items under lock to avoid race conditions
		conns.Lock()
		idents := make([]string, 0, len(conns.Items))
		for ident := range conns.Items {
			idents = append(idents, ident)
		}
		// stable output order: Items is a map
		sort.Strings(idents)

		items := make([]*connection, 0, len(idents))
		for _, ident := range idents {
			items = append(items, conns.Items[ident])
		}
		conns.Unlock()

		// Write connections changed since the previous flush without clearing
		for _, conn := range items {
			conn.Lock()
			if !conn.flushed {
				// Write the connection record directly without going through the worker pool
				writeConnectionRecord(decoder, conn)
				conn.flushed = true
				numFlushed++
			}
			conn.Unlock()
		}

		return numFlushed
	},
)

func handlePacket(p gopacket.Packet) proto.Message {
	// Reset and final flushing must wait for admitted updates to finish.
	conns.operations.RLock()
	defer conns.operations.RUnlock()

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
			conns.History[key] = append(conns.History[key], conn)
			conns.Items[key+"/"+strconv.FormatUint(conn.generation, 10)] = conn
			conns.Items[key] = makeConnection(p, connID, ll, nl, tl, conn.generation+1)
			conns.Unlock()
			conn.Unlock()
			return nil
		}

		updateConnection(conn, p, ll, nl, tl)
		conn.Unlock()
	} else {
		conns.Items[key] = makeConnection(p, connID, ll, nl, tl, 0)
		conns.Unlock()
	}
	return nil
}

func updateConnection(conn *connection, p gopacket.Packet, ll gopacket.LinkLayer, nl gopacket.NetworkLayer, tl gopacket.TransportLayer) {
	conn.flushed = false
	// check if received packet from the same connection
	// was captured BEFORE the connections FIRST seen timestamp
	if p.Metadata().Timestamp.Before(time.Unix(0, conn.TimestampFirst).UTC()) {

		// rewrite timestamp
		conn.TimestampFirst = p.Metadata().Timestamp.UnixNano()

		// rewrite source and destination parameters
		// since the first packet decides about the connection direction
		if ll != nil {
			if len(ll.LinkFlow().Src().Raw()) > 0 {
				conn.SrcMAC = ll.LinkFlow().Src().String()
			}
			if len(ll.LinkFlow().Dst().Raw()) > 0 {
				conn.DstMAC = ll.LinkFlow().Dst().String()
			}
		}

		if nl != nil {
			if len(nl.NetworkFlow().Src().Raw()) > 0 {
				conn.SrcIP = nl.NetworkFlow().Src().String()
			}
			if len(nl.NetworkFlow().Dst().Raw()) > 0 {
				conn.DstIP = nl.NetworkFlow().Dst().String()
			}
		}

		if tl != nil {
			// TODO: change field type to int and use binary.LittleEndian.Uint16(...Src().Raw())
			// Check if the endpoint has valid data before converting to string
			conn.SrcPort = connectionPort(tl.TransportFlow().Src())
			conn.DstPort = connectionPort(tl.TransportFlow().Dst())
		}
		if conn.clientIP != conn.SrcIP || conn.clientPort != conn.SrcPort {
			conn.clientIP, conn.clientPort = conn.SrcIP, conn.SrcPort
			conn.BytesClientToServer, conn.BytesServerToClient = conn.BytesServerToClient, conn.BytesClientToServer
			conn.packetsClientToServer, conn.packetsServerToClient = conn.packetsServerToClient, conn.packetsClientToServer
			conn.finClient, conn.finServer = conn.finServer, conn.finClient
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
	if nl != nil {
		if conn.clientIP == nl.NetworkFlow().Src().String() && (tl == nil || conn.clientPort == connectionPort(tl.TransportFlow().Src())) {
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
	trackConnectionLifecycle(conn, p)
	trackJA4LTiming(conn, p)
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
			co.DNSResolvedName, co.DNSResolvedAt, co.DNSResolutionState = stamp.Name, stamp.AnsweredAt, stamp.State
		}
	}
	observationID := sha256.Sum256([]byte(connID.String() + "/" + strconv.FormatInt(p.Metadata().Timestamp.UnixNano(), 10) + "/" + strconv.FormatUint(generation, 10)))
	co.ObservationID = hex.EncodeToString(observationID[:])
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
	trackTCPStats(newConn, p)
	trackConnectionLifecycle(newConn, p)
	// Track JA4L timing for the first packet
	trackJA4LTiming(newConn, p)
	if _, ok := apps["TOR"]; ok {
		seedConnectionTor(newConn)
	}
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

func trackConnectionLifecycle(conn *connection, p gopacket.Packet) {
	tcp, ok := p.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	if tcp.SYN && !tcp.ACK && !conn.tcpSynSeen {
		conn.tcpSynSeen = true
		conn.tcpSynSequence = tcp.Seq
		if network := p.NetworkLayer(); network != nil {
			conn.TCPInitiatorObserved = network.NetworkFlow().Src().String() == conn.SrcIP && connectionPort(tcp.TransportFlow().Src()) == conn.SrcPort
		}
	}
	if tcp.FIN {
		client := p.NetworkLayer() != nil && p.NetworkLayer().NetworkFlow().Src().String() == conn.clientIP && connectionPort(p.TransportLayer().TransportFlow().Src()) == conn.clientPort
		if client {
			conn.finClient = true
		} else {
			conn.finServer = true
		}
	}
	if tcp.RST || (conn.finClient && conn.finServer) {
		conn.tcpClosed = true
	}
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
func (d *Decoder) writeConn(conn *types.Connection, clientIP, clientPort string, apps map[string]struct{}, pktsC2S, pktsS2C int64, sni string) {
	conn.SnapshotSequence++
	// Derive traffic fields on a copy, preserving subsequent packet accounting.
	conn = proto.Clone(conn).(*types.Connection)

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

	atomic.AddInt64(&d.NumRecordsWritten, 1)

	err := d.Writer.Write(conn)
	if err != nil {
		log.Fatal("failed to write proto: ", err)
	}
}

// internal data structure to parallelize processing of Connection audit records
// when the core engine is stopped and the stored connections are processed.
type connectionProcessor struct {
	sync.Mutex
	workers    []chan *connection
	numWorkers int
	next       int
	wg         sync.WaitGroup
	numDone    int
	numTotal   int
	bufferSize int
}

// to process the streams in parallel
// they are passed to several worker goroutines in round robin style.
func (cp *connectionProcessor) handleConnection(conn *connection) {
	cp.wg.Add(1)

	// send the packetInfo to the decoder routine
	cp.workers[cp.next] <- conn

	// increment or reset next
	if cp.numWorkers == cp.next+1 {
		// reset
		cp.next = 0
	} else {
		cp.next++
	}
}

// worker spawns a new worker goroutine
// and returns a channel for receiving input connections.
// the wait group has already been incremented for each non-nil connection,
// so wg.Done() must be called before returning for each item.
func (cp *connectionProcessor) connectionWorker(wg *sync.WaitGroup) chan *connection {

	// init channel to receive input connections
	chanInput := make(chan *connection, cp.bufferSize)

	// start worker
	go func() {
		for conn := range chanInput {
			// nil conn is used to exit the loop,
			// the processing logic will never send a streamReader in here that is nil
			if conn == nil {
				return
			}

			// Calculate JA4L fingerprints before writing
			calculateJA4L(conn)
			conn.decoder.writeConn(conn.Connection, conn.clientIP, conn.clientPort, conn.applications, conn.packetsClientToServer, conn.packetsServerToClient, conn.sni)

			cp.Lock()
			cp.numDone++

			if !decoderconfig.Instance.Quiet {
				utils.ClearLine()
				fmt.Print("processing remaining Connection audit records... ", "(", cp.numDone, "/", cp.numTotal, ")")
			}

			cp.Unlock()
			wg.Done()
		}
	}()

	// return input channel
	return chanInput
}

// spawn the configured number of workers.
func (cp *connectionProcessor) initWorkers(bufferSize int, numStreamWorkers int) {
	cp.bufferSize = bufferSize
	// Zero workers would make handleConnection index an empty slice.
	cp.workers = make([]chan *connection, max(numStreamWorkers, 1))

	for i := range cp.workers {
		cp.workers[i] = cp.connectionWorker(&cp.wg)
	}

	cp.numWorkers = len(cp.workers)
}

// writeConnectionRecord writes a connection record during periodic flushing.
// This is a simpler version that doesn't use workers since we're flushing
// existing state, not processing new packets.
func writeConnectionRecord(decoder *Decoder, conn *connection) {
	// Calculate JA4L fingerprints before writing
	calculateJA4L(conn)
	decoder.writeConn(conn.Connection, conn.clientIP, conn.clientPort, conn.applications, conn.packetsClientToServer, conn.packetsServerToClient, conn.sni)
}
