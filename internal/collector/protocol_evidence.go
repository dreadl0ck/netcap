package collector

import (
	"fmt"
	"sort"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func countProtocolRecord(state *aggregate.Store, message proto.Message) {
	r, ok := message.(interface {
		GetEvidence() *types.ProtocolEvidence
		NetcapType() types.Type
	})
	if !ok {
		return
	}
	e := r.GetEvidence()
	if e == nil || e.ParentObservationID == "" {
		return
	}
	typ := r.NetcapType()
	if typ == types.Type_NC_TCP || typ == types.Type_NC_UDP || (e.Availability != "packet" && e.Availability != "stream-packet" && e.Availability != "capture-final") {
		return
	}
	_ = state.Do(func(tx *aggregate.Tx) error {
		counts, err := loadProtocolCounts(tx, e.ParentObservationID)
		if err != nil {
			return err
		}
		bucket := &counts.Packet
		if e.Availability == "capture-final" {
			bucket = &counts.CaptureFinal
		}
		i := sort.Search(len(*bucket), func(i int) bool { return (*bucket)[i].RecordType >= typ })
		if i < len(*bucket) && (*bucket)[i].RecordType == typ {
			if (*bucket)[i].Count == ^uint64(0) {
				return fmt.Errorf("protocol record count overflow")
			}
			(*bucket)[i].Count++
		} else {
			*bucket = append(*bucket, nil)
			copy((*bucket)[i+1:], (*bucket)[i:])
			(*bucket)[i] = &types.ProtocolRecordCount{RecordType: typ, Count: 1}
		}
		if err := countProtocolMetrics((*bucket)[i], message); err != nil {
			return err
		}
		wire, err := proto.Marshal(counts)
		if err != nil {
			return err
		}
		return tx.Put("protocol/"+e.ParentObservationID, wire)
	})
}

func countProtocolMetrics(r *types.ProtocolRecordCount, message proto.Message) error {
	var overflow bool
	add := func(name string, bucket int32, value uint64) {
		i := sort.Search(len(r.Metrics), func(i int) bool {
			m := r.Metrics[i]
			return m.Name > name || (m.Name == name && m.Bucket >= bucket)
		})
		if i == len(r.Metrics) || r.Metrics[i].Name != name || r.Metrics[i].Bucket != bucket {
			r.Metrics = append(r.Metrics, nil)
			copy(r.Metrics[i+1:], r.Metrics[i:])
			r.Metrics[i] = &types.ProtocolMetric{Name: name, Bucket: bucket}
		}
		m := r.Metrics[i]
		if m.Samples == ^uint64(0) || ^uint64(0)-m.Sum < value {
			overflow = true
			return
		}
		m.Samples++
		m.Sum += value
		m.Max = max(m.Max, value)
	}
	flag := func(name string, set bool) {
		if set {
			add(name, 0, 0)
		}
	}
	bounded := func(value, lo, hi int32) int32 {
		if value < lo || value > hi {
			return -1
		}
		return value
	}
	switch m := message.(type) {
	case *types.DNS:
		flag("query", !m.QR)
		flag("response", m.QR)
		flag("nxdomain", m.QR && m.ResponseCode == 3)
		if m.RTT > 0 {
			add("rtt_ns", 0, uint64(m.RTT))
		}
	case *types.HTTP:
		if m.Method != "" {
			add("method", httpMethodBucket(m.Method), 0)
		}
		if m.StatusCode >= 100 && m.StatusCode <= 599 {
			add("status_class", m.StatusCode/100, 0)
		}
		if m.ReqContentLength >= 0 {
			add("request_declared_bytes", 0, uint64(m.ReqContentLength))
		}
		if m.ResContentLength >= 0 {
			add("response_declared_bytes", 0, uint64(m.ResContentLength))
		}
	case *types.TLSClientHello:
		add("legacy_version", bounded(m.HandshakeVersion, 0x300, 0x304), 0)
	case *types.TLSServerHello:
		version := m.SupportedVersion
		if version == 0 {
			version = m.Version
		}
		add("selected_version", bounded(version, 0x300, 0x304), 0)
	case *types.SSH:
		flag("client_banner", m.IsClient)
		flag("server_banner", !m.IsClient)
		flag("weak_kex", m.HasWeakKex)
		flag("weak_cipher", m.HasWeakCipher)
		flag("weak_mac", m.HasWeakMAC)
	case *types.SMB:
		flag("request", !m.IsResponse)
		flag("response", m.IsResponse)
		flag("logon_failure", m.IsResponse && m.Status == 0xc000006d)
		flag("encrypted", m.IsEncrypted)
		flag("signed", m.IsSigned)
		if m.BytesTransferred > 0 {
			add("transfer_bytes", 0, uint64(m.BytesTransferred))
		}
	case *types.Modbus:
		add("function", bounded(m.FunctionCode, 0, 255), 0)
		flag("request", m.MessageRole == "request")
		flag("response", m.MessageRole == "response")
		flag("exception", m.Exception)
	case *types.MQTTSN:
		add("message_type", bounded(m.MessageType, 0, 31), 0)
	}
	if overflow {
		return fmt.Errorf("protocol metric overflow")
	}
	return nil
}

func httpMethodBucket(method string) int32 {
	for i, known := range [...]string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"} {
		if method == known {
			return int32(i + 1)
		}
	}
	return -1
}

func loadProtocolCounts(tx *aggregate.Tx, id string) (*types.ConnectionProtocolCounts, error) {
	counts := &types.ConnectionProtocolCounts{}
	wire, found, err := tx.Get("protocol/" + id)
	if err == nil && found {
		err = proto.Unmarshal(wire, counts)
	}
	return counts, err
}

func (c *Collector) readProtocolCounts(id string, final bool) (counts *types.ConnectionProtocolCounts, err error) {
	err = c.snapshots.protocolCounts.Do(func(tx *aggregate.Tx) error {
		counts, err = loadProtocolCounts(tx, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	counts.CaptureFinalAvailable = final && c.captureComplete && c.config.ReassembleConnections
	if !counts.CaptureFinalAvailable {
		counts.CaptureFinal = nil
	}
	return counts, nil
}

func (c *Collector) observeProtocolPacket(p gopacket.Packet, ctx *types.PacketContext) string {
	observed := &packet.ObservedPacket{Packet: p}
	if err := c.snapshots.decoder.Decode(observed, ctx); err != nil {
		return ""
	}
	var transport uint32
	switch p.TransportLayer().(type) {
	case *layers.TCP:
		transport = uint32(layers.IPProtocolTCP)
	case *layers.UDP:
		transport = uint32(layers.IPProtocolUDP)
	default:
		return ""
	}
	var ordinal uint64
	for _, ref := range ctx.CapturePackets {
		ordinal = max(ordinal, ref.GetOrdinal())
	}
	availability := "packet"
	if ordinal == 0 {
		availability = "unknown"
	}
	ctx.Evidence = &types.ProtocolEvidence{ParentObservationID: observed.ObservationID, NetworkScope: ctx.NetworkScope, InputPacketOrdinal: ordinal, Availability: availability, TransportProtocol: transport}
	return observed.ObservationID
}
