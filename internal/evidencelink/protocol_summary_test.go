package evidencelink

import (
	"slices"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestIndustrialAndSMBSummaries(t *testing.T) {
	p := &ProtocolSummary{ObservationID: "o"}
	for _, m := range []any{
		&types.SMB{CommandName: "SESSION_SETUP"},
		&types.SMB{CommandName: "SESSION_SETUP", IsResponse: true, Status: 0xC000006D, IsSigned: true},
		&types.SMB{CommandName: "READ", IsResponse: true, BytesTransferred: 512, IsEncrypted: true},
		&types.Modbus{MessageRole: "request", FunctionCode: 16},
		&types.Modbus{MessageRole: "response", FunctionCode: 16},
		&types.Modbus{MessageRole: "unknown", FunctionCode: 3, Exception: true},
		&types.MQTTSN{MessageTypeName: "PUBLISH"},
		&types.MQTTSN{MessageType: 4},
	} {
		addSummary(p, m)
	}
	finishSummary(p)
	s, b, q := p.SMB, p.Modbus, p.MQTTSN
	if s.Requests != 1 || s.Responses != 2 || s.FailedResponses != 1 || s.LogonFailures != 1 || s.Signed != 1 || s.Encrypted != 1 || s.BytesTransferred != 512 || s.Commands["SESSION_SETUP"] != 2 {
		t.Fatalf("SMB %+v", s)
	}
	if b.Roles["request"] != 1 || b.Roles["unknown"] != 1 || b.Writes != 1 || b.Exceptions != 1 || b.FunctionCodes["16"] != 2 {
		t.Fatalf("Modbus %+v", b)
	}
	if q.Messages != 2 || q.Types["PUBLISH"] != 1 || q.Types["4"] != 1 {
		t.Fatalf("MQTT-SN %+v", q)
	}
	if !slices.Equal(p.Available, []string{"smb", "modbus", "mqttsn"}) {
		t.Fatalf("available %v", p.Available)
	}
}
