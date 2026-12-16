package types

import "github.com/gogo/protobuf/proto"

// AttachProtocolEvidence applies provenance at the producing decoder, never by tuple lookup.
func AttachProtocolEvidence(record proto.Message, evidence *ProtocolEvidence) {
	if evidence == nil {
		return
	}
	switch r := record.(type) {
	case *RDP:
		r.Evidence = evidence
	case *FTP:
		r.Evidence = evidence
	case *SMTP:
		r.Evidence = evidence
	case *Kerberos:
		r.Evidence = evidence
	case *DNP3:
		r.Evidence = evidence
	case *S7Comm:
		r.Evidence = evidence
	case *BACnetIP:
		r.Evidence = evidence
	case *TCP:
		r.Evidence = evidence
	case *UDP:
		r.Evidence = evidence
	case *DNS:
		r.Evidence = evidence
	case *NTP:
		r.Evidence = evidence
	case *ENIP:
		r.Evidence = evidence
	case *CIP:
		r.Evidence = evidence
	case *HTTP:
		r.Evidence = evidence
	case *SSH:
		r.Evidence = evidence
	case *Modbus:
		r.Evidence = evidence
	case *TLSClientHello:
		r.Evidence = evidence
	case *TLSServerHello:
		r.Evidence = evidence
	case *SMB:
		r.Evidence = evidence
	case *MQTTSN:
		r.Evidence = evidence
	case *QUIC:
		r.Evidence = evidence
	case *QUICClientHello:
		r.Evidence = evidence
	}
}
