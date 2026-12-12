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
	"log"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/dreadl0ck/tlsx"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder/tlshello"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/devicecatalog"
	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/dreadl0ck/netcap/internal/ja4plusadapter"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

var (
	// LocalDNS controls whether the DNS names shall be resolved locally
	// without contacting a nameserver.
	LocalDNS = true
)

// atomicHostMap contains all connections and provides synchronized access.
type atomicHostMap struct {
	operations sync.RWMutex
	// SrcIP to DeviceProfiles
	Items map[string]*hostEntry
	sync.Mutex
}

// Size returns the number of elements in the Items map.
func (a *atomicHostMap) Size() int {
	a.operations.RLock()
	defer a.operations.RUnlock()
	if conf != nil && conf.AggregateStore != nil {
		var count int64
		_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error { var err error; count, err = tx.Count("host/base/"); return err })
		return int(count)
	}
	a.Lock()
	defer a.Unlock()

	return len(a.Items)
}

// hosts contains a map of IP specific behavior profiles at runtime.
var hosts = &atomicHostMap{
	Items: make(map[string]*hostEntry),
}

// ResetHosts clears all IP profiles from memory
// This should be called when resetting state between processing different files
func ResetHosts() {
	hosts.operations.Lock()
	defer hosts.operations.Unlock()
	if conf != nil && conf.AggregateStore != nil {
		_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error { return tx.Delete("host/") })
	}
	hosts.Lock()
	hosts.Items = make(map[string]*hostEntry)
	hosts.Unlock()
}

// wrapper for the types.Host that can be locked.
type hostEntry struct {
	sync.Mutex
	*types.Host
	srcPortIndex, dstPortIndex, contactedPortIndex map[hostPortKey]*types.Port

	// buffer packets for deferred DPI analysis (keyed by stream)
	// Uses bufferedPacket to store copied data, avoiding gopacket buffer reuse issues
	streamPackets map[streamKey][]bufferedPacket

	// flushedPackets is NumPackets at the last live flush; updateHost bumps NumPackets.
	flushedPackets int64
}

type hostPortKey struct {
	port     int32
	protocol string
}

// updateHost updates or creates an IP profile, buffering packets for deferred DPI
func updateHost(ipAddr string, i *decoderutils.PacketInfo, source bool) {
	if ipAddr == "" {
		return
	}
	hosts.operations.RLock()
	defer hosts.operations.RUnlock()
	if conf != nil && conf.AggregateStore != nil {
		updateStoredHost(ipAddr, i, source)
		return
	}

	hosts.Lock()
	p, exists := hosts.Items[ipAddr]
	if !exists {
		// Create new IP profile
		p = createNewHost(ipAddr, i, source)
		hosts.Items[ipAddr] = p
		hosts.Unlock()
		return
	}
	hosts.Unlock()

	// Update existing profile
	p.Lock()
	defer p.Unlock()

	p.NumPackets++
	if i.Timestamp < p.TimestampFirst {
		p.TimestampFirst = i.Timestamp
	}
	if i.Timestamp > p.TimestampLast {
		p.TimestampLast = i.Timestamp
	}

	dataLen := uint64(len(i.Packet.Data()))
	p.Bytes += dataLen

	// Transport Layer: track ports
	if tl := i.Packet.TransportLayer(); tl != nil {
		if source {
			doSrcPortUpdate(p, utils.DecodePort(tl.TransportFlow().Src().Raw()), tl.LayerType().String(), dataLen)
			doContactedPortUpdate(p, utils.DecodePort(tl.TransportFlow().Dst().Raw()), tl.LayerType().String(), dataLen)
		} else {
			doDstPortUpdate(p, utils.DecodePort(tl.TransportFlow().Dst().Raw()), tl.LayerType().String(), dataLen)
			doContactedPortUpdate(p, utils.DecodePort(tl.TransportFlow().Src().Raw()), tl.LayerType().String(), dataLen)
		}
	}

	// Session Layer: TLS fingerprinting (lightweight, keep immediate)
	handleTLSFingerprinting(p, i, source)

	// Application Layer: DHCP fingerprinting (lightweight, keep immediate)
	handleDHCPFingerprinting(p, i, source)
	if !dpi.IsEnabled() {
		return
	}

	// Ensure streamPackets is initialized (defensive check)
	if p.streamPackets == nil {
		p.streamPackets = make(map[streamKey][]bufferedPacket)
	}

	// Buffer packet for deferred DPI analysis (up to 10 per stream)
	key := getStreamKey(i)
	if packets, exists := p.streamPackets[key]; exists {
		if len(packets) < maxPacketsPerStream {
			p.streamPackets[key] = append(packets, bufferDPIPacket(i.Packet))
		}
	} else {
		// Only create new stream buffer if under stream limit
		if len(p.streamPackets) < maxStreamsPerProfile {
			p.streamPackets[key] = []bufferedPacket{bufferDPIPacket(i.Packet)}
		}
	}
}

// createNewHost creates a new IP profile with initial packet data
func createNewHost(ipAddr string, i *decoderutils.PacketInfo, source bool) *hostEntry {
	var (
		dataLen = uint64(len(i.Packet.Data()))
		sniMap  map[string]int64
	)

	// Network Layer: IP Geolocation
	loc, _ := resolvers.LookupGeolocation(ipAddr)

	// Transport Layer: Port information
	srcPorts, dstPorts, contactedPorts := initPorts(i, source)

	// Session Layer: TLS fingerprinting with JA4
	var ja4Fingerprints, ja4sFingerprints []string

	// JA4 Client Hello fingerprint, credited to the sender only
	var ch *tlsx.ClientHello
	if source {
		ch = packetClientHello(i.Packet)
	}
	if ch != nil {
		if ch.SNI != "" {
			sniMap = make(map[string]int64)
			sniMap[ch.SNI] = 1
		}
		ja4fp := tlshello.JA4(ch)
		ja4Fingerprints = append(ja4Fingerprints, ja4fp)
	}

	// JA4S Server Hello fingerprint
	var sh *tlsx.ServerHello
	if source {
		sh = tlsx.GetServerHello(i.Packet)
	}
	if sh != nil && ja4plusadapter.Enabled {
		ja4sExtensions := make([]uint16, len(sh.Extensions))
		for idx, ext := range sh.Extensions {
			ja4sExtensions[idx] = uint16(ext)
		}
		ja4sfp := ja4plusadapter.ComputeJA4S(&ja4plusadapter.ServerHelloData{
			Version:       uint16(sh.Vers),
			CipherSuite:   uint16(sh.CipherSuite),
			Extensions:    ja4sExtensions,
			SupportedVers: sh.SupportedVersion,
			IsQUIC:        false,
			ALPN:          sh.AlpnProtocol,
		})
		if ja4sfp != "" {
			ja4sFingerprints = append(ja4sFingerprints, ja4sfp)
		}
	}

	// Application Layer: DHCP fingerprinting
	var devices []string
	if dhcpFp := dhcpFingerprintFor(i, source); dhcpFp != "" {
		deviceName := resolvers.LookupDHCPFingerprintLocal(dhcpFp)
		if deviceName != "" {
			devices = append(devices, deviceName)
		}
	}

	var names []string
	if LocalDNS {
		if name := resolvers.LookupDNSNameLocal(ipAddr); len(name) != 0 {
			names = append(names, name)
		}
	} else {
		names = resolvers.LookupDNSNames(ipAddr)
	}

	// Initialize stream packet buffer with first packet (copy data to avoid buffer reuse)
	var streamPackets map[streamKey][]bufferedPacket
	if dpi.IsEnabled() {
		streamPackets = make(map[streamKey][]bufferedPacket)
		key := getStreamKey(i)
		streamPackets[key] = []bufferedPacket{bufferDPIPacket(i.Packet)}
	}

	return &hostEntry{
		Host: &types.Host{
			Addr:             ipAddr,
			NumPackets:       1,
			Geolocation:      loc,
			DNSNames:         names,
			TimestampFirst:   i.Timestamp,
			TimestampLast:    i.Timestamp,
			Bytes:            dataLen,
			SrcPorts:         srcPorts,
			DstPorts:         dstPorts,
			ContactedPorts:   contactedPorts,
			SNIs:             sniMap,
			Ja4Fingerprints:  ja4Fingerprints,
			Ja4SFingerprints: ja4sFingerprints,
			Devices:          devices,
		},
		streamPackets: streamPackets,
	}
}

// handleTLSFingerprinting handles TLS fingerprinting for an IP profile
func handleTLSFingerprinting(p *hostEntry, i *decoderutils.PacketInfo, source bool) {
	// A hello describes the host that sent it, and updateHost also runs for the receiver.
	if !source {
		return
	}
	// Handle JA4 (TLS Client Hello) fingerprinting; Connection credits hellos
	// split across segments (hostHelloCredit.apply).
	ch := packetClientHello(i.Packet)
	if ch != nil {
		if ch.SNI != "" {
			if p.SNIs == nil {
				p.SNIs = make(map[string]int64)
			}
			p.SNIs[ch.SNI]++
		}
		ja4fp := tlshello.JA4(ch)
		p.Ja4Fingerprints = addUniqueString(p.Ja4Fingerprints, ja4fp)
	}

	// Handle JA4S (TLS Server Hello) fingerprinting
	sh := tlsx.GetServerHello(i.Packet)
	if sh != nil && ja4plusadapter.Enabled {
		ja4sExtensions := make([]uint16, len(sh.Extensions))
		for idx, ext := range sh.Extensions {
			ja4sExtensions[idx] = uint16(ext)
		}
		ja4sfp := ja4plusadapter.ComputeJA4S(&ja4plusadapter.ServerHelloData{
			Version:       uint16(sh.Vers),
			CipherSuite:   uint16(sh.CipherSuite),
			Extensions:    ja4sExtensions,
			SupportedVers: sh.SupportedVersion,
			IsQUIC:        false,
			ALPN:          sh.AlpnProtocol,
		})
		if ja4sfp != "" {
			p.Ja4SFingerprints = addUniqueString(p.Ja4SFingerprints, ja4sfp)
		}
	}
}

// apply adds a hello the Connection decoder reassembled to the sender's Host.
// Host saw the hello's first segment, so the sender exists whenever Host runs.
func (c *hostHelloCredit) apply() {
	if c == nil {
		return
	}
	hosts.operations.RLock()
	defer hosts.operations.RUnlock()
	if conf != nil && conf.AggregateStore != nil {
		_ = conf.AggregateStore.Do(func(tx *aggregate.Tx) error {
			if _, found, err := tx.Get("host/base/" + c.addr); err != nil || !found {
				return err
			}
			encoded := storageKey(c.addr)
			delta := &types.Host{Ja4Fingerprints: []string{c.ja4}}
			if c.sni != "" {
				delta.SNIs = map[string]int64{c.sni: 1}
			}
			if err := putHostProperties(tx, "host/fields/"+encoded+"/", delta); err != nil {
				return err
			}
			// A live flush rewrites the host although its packet count is unchanged.
			return tx.DeleteKey("host/flushed/" + encoded)
		})
		return
	}
	hosts.Lock()
	p := hosts.Items[c.addr]
	hosts.Unlock()
	if p == nil {
		return
	}
	p.Lock()
	defer p.Unlock()
	if c.sni != "" {
		if p.SNIs == nil {
			p.SNIs = make(map[string]int64)
		}
		p.SNIs[c.sni]++
	}
	p.Ja4Fingerprints = addUniqueString(p.Ja4Fingerprints, c.ja4)
	p.flushedPackets = -1
}

// handleDHCPFingerprinting handles DHCP fingerprinting for an IP profile
func handleDHCPFingerprinting(p *hostEntry, i *decoderutils.PacketInfo, source bool) {
	if dhcpFp := dhcpFingerprintFor(i, source); dhcpFp != "" {
		deviceName := resolvers.LookupDHCPFingerprintLocal(dhcpFp)
		if deviceName != "" {
			p.Devices = addUniqueString(p.Devices, deviceName)
		}
	}
}

// processHostDeferredDPI runs DPI analysis on buffered packets during flush
func processHostDeferredDPI(p *hostEntry) {
	if p.streamPackets == nil {
		return
	}

	// Process each stream's buffered packets
	for _, packets := range p.streamPackets {
		var replay dpi.Replay
		// Run DPI on each buffered packet in the stream
		for _, pkt := range packets {
			if len(pkt.data) == 0 {
				continue
			}
			packet := pkt.packet()
			dpiResults := replay.Protocols(packet)
			for protocol, res := range dpiResults {
				if prot, ok := p.Protocols[protocol]; ok {
					prot.Packets++
				} else {
					if p.Protocols == nil {
						p.Protocols = make(map[string]*types.Protocol)
					}
					p.Protocols[protocol] = dpi.NewProto(&res)
				}
			}
		}
		replay.Close()
	}

	// Clear stream buffers after processing to free memory
	p.streamPackets = nil
}

// processHostDeferredDPIWithoutClear runs DPI analysis but keeps the buffers for continued tracking
// This is used during live capture periodic flushing
func processHostDeferredDPIWithoutClear(p *hostEntry) {
	if p.streamPackets == nil {
		return
	}

	// Process each stream's buffered packets
	for _, packets := range p.streamPackets {
		var replay dpi.Replay
		// Run DPI on each buffered packet in the stream
		for _, pkt := range packets {
			if len(pkt.data) == 0 {
				continue
			}
			packet := pkt.packet()
			dpiResults := replay.Protocols(packet)
			for protocol, res := range dpiResults {
				if prot, ok := p.Protocols[protocol]; ok {
					prot.Packets++
				} else {
					if p.Protocols == nil {
						p.Protocols = make(map[string]*types.Protocol)
					}
					p.Protocols[protocol] = dpi.NewProto(&res)
				}
			}
		}
		replay.Close()
	}
	// Note: We do NOT clear stream buffers here to allow continued tracking
}

var hostDecoder = newAccumulatingPacketDecoder(
	types.Type_NC_Host,
	"Host",
	"A Host contains information about a single IPv4 or IPv6 address seen on the network and it's behavior",
	func(d *Decoder) error {
		return nil
	},
	func(p gopacket.Packet) proto.Message {
		// Buffer packets for both source and destination IPs
		info := decoderutils.NewPacketInfo(p)
		if info.SrcIP != "" {
			updateHost(info.SrcIP, info, true)
		}
		if info.DstIP != "" {
			updateHost(info.DstIP, info, false)
		}
		return nil
	},
	func(d *Decoder) error {
		// Take a snapshot of items under lock to avoid race conditions
		hosts.operations.Lock()
		defer hosts.operations.Unlock()
		if conf != nil && conf.AggregateStore != nil {
			_, err := flushStoredHosts(d, true)
			return err
		}
		hosts.Lock()
		addrs := make([]string, 0, len(hosts.Items))
		for addr := range hosts.Items {
			addrs = append(addrs, addr)
		}
		// stable output order: Items is a map
		sort.Strings(addrs)

		items := make([]*hostEntry, 0, len(addrs))
		for _, addr := range addrs {
			item := hosts.Items[addr]
			items = append(items, item)
		}
		hosts.Unlock()

		// Process buffered packets and run deferred DPI analysis
		for _, item := range items {
			item.Lock()
			processHostDeferredDPI(item)
			d.writeHost(item.Host)
			item.Unlock()
		}

		return nil
	},
	// FlushState: Write current state without clearing in-memory data
	func(d *Decoder) int64 {
		hosts.operations.RLock()
		defer hosts.operations.RUnlock()
		if conf != nil && conf.AggregateStore != nil {
			count, _ := flushStoredHosts(d, false)
			return count
		}
		var numFlushed int64

		// Take a snapshot of items under lock to avoid race conditions
		hosts.Lock()
		addrs := make([]string, 0, len(hosts.Items))
		for addr := range hosts.Items {
			addrs = append(addrs, addr)
		}
		// stable output order: Items is a map
		sort.Strings(addrs)

		items := make([]*hostEntry, 0, len(addrs))
		for _, addr := range addrs {
			item := hosts.Items[addr]
			items = append(items, item)
		}
		hosts.Unlock()

		// Write hosts changed since the previous flush without clearing
		for _, item := range items {
			item.Lock()
			if item.NumPackets != item.flushedPackets {
				// Process any buffered DPI data before writing (without clearing buffers)
				processHostDeferredDPIWithoutClear(item)
				d.writeHost(item.Host)
				item.flushedPackets = item.NumPackets
				numFlushed++
			}
			item.Unlock()
		}

		return numFlushed
	},
)

// getHost is DEPRECATED. Replaced by updateHost with deferred DPI for performance.
// This function performed immediate DPI analysis which was a major performance bottleneck.
// The new implementation buffers packets per stream and runs DPI during the flush phase.
func getHost(ipAddr string, i *decoderutils.PacketInfo, source bool) *hostEntry {
	// This function is no longer used. Calls should use updateHost instead.
	// Keeping this stub for backward compatibility during migration.
	return nil
}

func doSrcPortUpdate(p *hostEntry, srcPort int32, layerType string, dataLen uint64) {
	updateHostPort(&p.SrcPorts, &p.srcPortIndex, srcPort, layerType, dataLen)
}

func doContactedPortUpdate(p *hostEntry, dstPort int32, layerType string, dataLen uint64) {
	updateHostPort(&p.ContactedPorts, &p.contactedPortIndex, dstPort, layerType, dataLen)
}

func doDstPortUpdate(p *hostEntry, dstPort int32, layerType string, dataLen uint64) {
	updateHostPort(&p.DstPorts, &p.dstPortIndex, dstPort, layerType, dataLen)
}

// Called under the host lock. Small hosts keep only the ordered output slice.
func updateHostPort(ports *[]*types.Port, index *map[hostPortKey]*types.Port, number int32, protocol string, bytes uint64) {
	key := hostPortKey{number, protocol}
	if *index == nil && len(*ports) >= 16 {
		*index = make(map[hostPortKey]*types.Port, len(*ports))
		for _, port := range *ports {
			(*index)[hostPortKey{port.PortNumber, port.Protocol}] = port
		}
	}
	var found *types.Port
	if *index != nil {
		found = (*index)[key]
	} else {
		for _, port := range *ports {
			if port.PortNumber == number && port.Protocol == protocol {
				found = port
				break
			}
		}
	}
	if found != nil {
		atomic.AddUint64(&found.Stats.Bytes, bytes)
		atomic.AddUint64(&found.Stats.Packets, 1)
		return
	}
	port := &types.Port{PortNumber: number, Protocol: protocol, Stats: &types.PortStats{Bytes: bytes, Packets: 1}}
	*ports = append(*ports, port)
	if *index != nil {
		(*index)[key] = port
	}
}

func initPorts(i *decoderutils.PacketInfo, source bool) (
	srcPorts,
	dstPorts,
	contactedPorts []*types.Port,
) {
	if tl := i.Packet.TransportLayer(); tl != nil {
		// get packet size
		dataLen := uint64(len(i.Packet.Data()))

		if source {
			// source port
			srcPorts = append(srcPorts, &types.Port{
				PortNumber: utils.DecodePort(tl.TransportFlow().Src().Raw()),
				Protocol:   tl.LayerType().String(),
				Stats: &types.PortStats{
					Bytes:   dataLen,
					Packets: 1,
				},
			})
			// contacted port
			contactedPorts = append(contactedPorts, &types.Port{
				PortNumber: utils.DecodePort(tl.TransportFlow().Dst().Raw()),
				Protocol:   tl.LayerType().String(),
				Stats: &types.PortStats{
					Bytes:   dataLen,
					Packets: 1,
				},
			})
		} else {
			// destination port
			dstPorts = append(dstPorts, &types.Port{
				PortNumber: utils.DecodePort(tl.TransportFlow().Dst().Raw()),
				Protocol:   tl.LayerType().String(),
				Stats: &types.PortStats{
					Bytes:   dataLen,
					Packets: 1,
				},
			})
			// contacted port
			contactedPorts = append(contactedPorts, &types.Port{
				PortNumber: utils.DecodePort(tl.TransportFlow().Src().Raw()),
				Protocol:   tl.LayerType().String(),
				Stats: &types.PortStats{
					Bytes:   dataLen,
					Packets: 1,
				},
			})
		}
	}

	return
}

// writeHost writes the ip profile.
func (d *Decoder) writeHost(i *types.Host) {
	sort.Strings(i.DNSNames)
	sort.Strings(i.Ja4Fingerprints)
	sort.Strings(i.Ja4SFingerprints)
	sort.Strings(i.Devices)
	sort.Slice(i.SrcPorts, func(a, b int) bool {
		if i.SrcPorts[a].Protocol != i.SrcPorts[b].Protocol {
			return i.SrcPorts[a].Protocol < i.SrcPorts[b].Protocol
		}
		return i.SrcPorts[a].PortNumber < i.SrcPorts[b].PortNumber
	})
	sort.Slice(i.DstPorts, func(a, b int) bool {
		if i.DstPorts[a].Protocol != i.DstPorts[b].Protocol {
			return i.DstPorts[a].Protocol < i.DstPorts[b].Protocol
		}
		return i.DstPorts[a].PortNumber < i.DstPorts[b].PortNumber
	})
	sort.Slice(i.ContactedPorts, func(a, b int) bool {
		if i.ContactedPorts[a].Protocol != i.ContactedPorts[b].Protocol {
			return i.ContactedPorts[a].Protocol < i.ContactedPorts[b].Protocol
		}
		return i.ContactedPorts[a].PortNumber < i.ContactedPorts[b].PortNumber
	})

	// Populate Applications field from Protocols map
	// This ensures the Applications field is correctly populated before writing
	if len(i.Protocols) > 0 {
		i.Applications = make([]string, 0, len(i.Protocols))
		for protocol := range i.Protocols {
			i.Applications = append(i.Applications, protocol)
		}
		// Protocols is a map: sort so the record is reproducible
		sort.Strings(i.Applications)
	}

	if conf.ExportMetrics {
		i.Inc()
	}

	atomic.AddInt64(&d.NumRecordsWritten, 1)

	err := d.Writer.Write(i)
	if err != nil {
		log.Fatal("failed to write proto: ", err)
	}
}

// addUniqueString adds a string to a slice if it's not already present.
func addUniqueString(slice []string, item string) []string {
	if slices.Contains(slice, item) {
		return slice
	}
	return append(slice, item)
}

// dhcpFingerprintFor returns the request fingerprint when the host being updated
// sent the request. Its receiver is a server or broadcast, and a relay agent or an
// unconfigured client (0.0.0.0) is not the device the fingerprint describes.
func dhcpFingerprintFor(i *decoderutils.PacketInfo, source bool) string {
	if !source {
		return ""
	}
	sender, err := netip.ParseAddr(i.SrcIP)
	if err != nil || sender.IsUnspecified() || sender.IsMulticast() || sender == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ""
	}
	if dhcp, ok := i.Packet.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
		if relay, ok := netip.AddrFromSlice(dhcp.RelayAgentIP); ok && relay.Unmap() == sender.Unmap() {
			return ""
		}
	}
	return extractDHCPFingerprint(i.Packet)
}

// extractDHCPFingerprint returns only DHCPv4's ordered option-55 request list.
// The audit record's raw outer-option Fingerprint field is unchanged.
func extractDHCPFingerprint(p gopacket.Packet) string {
	if dhcp4Layer := p.Layer(layers.LayerTypeDHCPv4); dhcp4Layer != nil {
		if dhcp4, ok := dhcp4Layer.(*layers.DHCPv4); ok {
			if dhcp4.Operation != layers.DHCPOpRequest {
				return ""
			}
			options := make([]devicecatalog.Option, 0, len(dhcp4.Options))
			for _, o := range dhcp4.Options {
				options = append(options, devicecatalog.Option{Code: int(o.Type), Length: int(o.Length), Data: o.Data})
			}
			return devicecatalog.ParameterKey(options, dhcp4.File, dhcp4.ServerName)
		}
	}
	return ""
}
