package packet

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func NumericalProjection(key []byte) func(proto.Message) proto.Message {
	return func(m proto.Message) proto.Message { return numericalPacketRecord(m, key) }
}

func numericalPacketRecord(m proto.Message, key []byte) proto.Message {
	anon := func(ip string) string { return pseudonym(key, "ip", ip) }
	cid := func(id string) string { return pseudonym(key, "community", id) }
	evidence := func(e *types.ProtocolEvidence) *types.ProtocolEvidence {
		if e == nil {
			return nil
		}
		return &types.ProtocolEvidence{
			ParentObservationID: pseudonym(key, "observation", e.ParentObservationID),
			NetworkScope:        pseudonym(key, "scope", e.NetworkScope),
			InputPacketOrdinal:  e.InputPacketOrdinal, Availability: e.Availability, TransportProtocol: e.TransportProtocol,
		}
	}
	switch r := m.(type) {
	case *types.HTTP:
		return &types.HTTP{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), ParentObservationID: pseudonym(key, "observation", r.ParentObservationID), ExchangeID: pseudonym(key, "exchange", r.ExchangeID), NetworkScope: pseudonym(key, "scope", r.NetworkScope), CaptureSequence: r.CaptureSequence, CommitSequence: r.CommitSequence, StatusCode: r.StatusCode, ReqContentLength: r.ReqContentLength, ResContentLength: r.ResContentLength, HTTP2StreamID: r.HTTP2StreamID}
	case *types.SSH:
		return &types.SSH{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), IsClient: r.IsClient, HasWeakCipher: r.HasWeakCipher, HasWeakKex: r.HasWeakKex, HasWeakMAC: r.HasWeakMAC}
	case *types.SMB:
		return &types.SMB{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Version: r.Version, Command: r.Command, Status: r.Status, IsResponse: r.IsResponse, IsSigned: r.IsSigned, IsEncrypted: r.IsEncrypted, BytesTransferred: r.BytesTransferred}
	case *types.Modbus:
		return &types.Modbus{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Length: r.Length, FunctionCode: r.FunctionCode, Exception: r.Exception, ExceptionCode: r.ExceptionCode}
	case *types.TLSClientHello:
		return &types.TLSClientHello{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Version: r.Version, HandshakeVersion: r.HandshakeVersion, HandshakeLen: r.HandshakeLen, ExtensionCount: r.ExtensionCount}
	case *types.TLSServerHello:
		return &types.TLSServerHello{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Version: r.Version, SupportedVersion: r.SupportedVersion, CipherSuite: r.CipherSuite, SelectedGroup: r.SelectedGroup}
	case *types.DNS:
		return &types.DNS{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), QR: r.QR, OpCode: r.OpCode, ResponseCode: r.ResponseCode, QDCount: r.QDCount, ANCount: r.ANCount, NSCount: r.NSCount, ARCount: r.ARCount, PacketSize: r.PacketSize, RTT: r.RTT, QueryTransmissions: r.QueryTransmissions}
	case *types.NTP:
		return &types.NTP{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Version: r.Version, Mode: r.Mode, Stratum: r.Stratum, Poll: r.Poll, Precision: r.Precision, RootDelay: r.RootDelay, RootDispersion: r.RootDispersion}
	case *types.ENIP:
		return &types.ENIP{Timestamp: r.Timestamp, SrcIP: anon(r.SrcIP), DstIP: anon(r.DstIP), SrcPort: r.SrcPort, DstPort: r.DstPort, CommunityID: cid(r.CommunityID), Evidence: evidence(r.Evidence), Command: r.Command, Length: r.Length, Status: r.Status, Options: r.Options}
	default:
		return nil
	}
}

// ProfileNumerical exports Connection records with allowlisted numerical
// fields and run-scoped pseudonyms only.
const ProfileNumerical = "numerical"

// pseudonym is stable within one run and unlinkable across runs, whose keys differ.
func pseudonym(key []byte, scope, value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(scope))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return "anon:" + hex.EncodeToString(mac.Sum(nil)[:12])
}

// numericalConnection copies allowlisted fields; a field added later stays
// out until it is classified in connectionFieldClasses.
func numericalConnection(c *types.Connection, key []byte) *types.Connection {
	return &types.Connection{
		TimestampFirst:              c.TimestampFirst,
		LinkProto:                   c.LinkProto,
		NetworkProto:                c.NetworkProto,
		TransportProto:              c.TransportProto,
		ApplicationProto:            c.ApplicationProto,
		SrcIP:                       pseudonym(key, "ip", c.SrcIP),
		SrcPort:                     c.SrcPort,
		DstIP:                       pseudonym(key, "ip", c.DstIP),
		DstPort:                     c.DstPort,
		TotalSize:                   c.TotalSize,
		AppPayloadSize:              c.AppPayloadSize,
		NumPackets:                  c.NumPackets,
		CommunityID:                 pseudonym(key, "community", c.CommunityID),
		NetworkScope:                pseudonym(key, "scope", c.NetworkScope),
		TimestampLast:               c.TimestampLast,
		Duration:                    c.Duration,
		BytesServerToClient:         c.BytesServerToClient,
		BytesClientToServer:         c.BytesClientToServer,
		NumFINFlags:                 c.NumFINFlags,
		NumRSTFlags:                 c.NumRSTFlags,
		NumACKFlags:                 c.NumACKFlags,
		NumSYNFlags:                 c.NumSYNFlags,
		NumURGFlags:                 c.NumURGFlags,
		NumECEFlags:                 c.NumECEFlags,
		NumPSHFlags:                 c.NumPSHFlags,
		NumCWRFlags:                 c.NumCWRFlags,
		NumNSFlags:                  c.NumNSFlags,
		MeanWindowSize:              c.MeanWindowSize,
		Applications:                c.Applications,
		ServerPortName:              c.ServerPortName,
		DetectedProtocolName:        c.DetectedProtocolName,
		PacketsClientToServer:       c.PacketsClientToServer,
		PacketsServerToClient:       c.PacketsServerToClient,
		ByteRatio:                   c.ByteRatio,
		PacketRatio:                 c.PacketRatio,
		AvgPacketSizeClientToServer: c.AvgPacketSizeClientToServer,
		AvgPacketSizeServerToClient: c.AvgPacketSizeServerToClient,
		IsExternal:                  c.IsExternal,
		IsBroadcast:                 c.IsBroadcast,
		IsMulticast:                 c.IsMulticast,
		ObservationID:               pseudonym(key, "observation", c.ObservationID),
		SnapshotSequence:            c.SnapshotSequence,
		CounterSemantics:            c.CounterSemantics,
		TotalSize64:                 c.TotalSize64,
		AppPayloadSize64:            c.AppPayloadSize64,
		NumPackets64:                c.NumPackets64,
		LegacyCountersSaturated:     c.LegacyCountersSaturated,
		ObservationBoundary:         c.ObservationBoundary,
		ProducerConsumerRatio:       c.ProducerConsumerRatio,
		ReassembledDatagrams:        c.ReassembledDatagrams,
		Normalization:               c.Normalization,
		Established:                 c.Established,
		TCPInitiatorObserved:        c.TCPInitiatorObserved,
		RunID:                       c.RunID,
		CaptureSequence:             c.CaptureSequence,
		AvailableAtNS:               c.AvailableAtNS,
		AvailablePacketNS:           c.AvailablePacketNS,
		SrcDeviceID:                 pseudonym(key, "device", c.SrcDeviceID),
		DstDeviceID:                 pseudonym(key, "device", c.DstDeviceID),
		Checkpoint:                  c.Checkpoint,
		Lifecycle:                   c.Lifecycle,
		Timing:                      c.Timing,
		Activity:                    c.Activity,
		Prefix:                      c.Prefix,
		Statistics:                  c.Statistics,
		ProtocolCounts:              c.ProtocolCounts,
		ObservationQuality:          c.ObservationQuality,
		ObservationQualityReasons:   c.ObservationQualityReasons,
		DNSContext:                  c.DNSContext,
		StreamingTLS:                c.StreamingTLS,
		StreamingHTTP:               c.StreamingHTTP,
		ICS:                         c.ICS,
		L2Context:                   c.L2Context,
		DNSQuery:                    c.DNSQuery,
		PeerHistory:                 c.PeerHistory,
	}
}
