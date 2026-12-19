/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

package modbus

import "testing"

func TestSummarizeTCPWriteAndException(t *testing.T) {
	write := mbapADU(1, []byte{6, 0, 10, 0, 1})
	sum, n, ok := SummarizeTCP(write, "request")
	if !ok || n != len(write) || !sum.Request || !sum.Write || sum.FunctionCode != 6 || !sum.HasAddress || sum.MinAddress != 10 || sum.MaxAddress != 10 {
		t.Fatalf("write summary: %+v n=%d ok=%t", sum, n, ok)
	}
	exc := mbapADU(1, []byte{0x86, 2})
	sum, n, ok = SummarizeTCP(exc, "response")
	if !ok || n != len(exc) || !sum.Response || !sum.Exception || sum.FunctionCode != 6 || sum.Write {
		t.Fatalf("exception summary: %+v n=%d ok=%t", sum, n, ok)
	}
	if _, _, ok = SummarizeTCP(write[:5], "request"); ok {
		t.Fatal("incomplete ADU counted")
	}
}

func TestRoleFromPortsPrefersModbusServer(t *testing.T) {
	if RoleFromPorts(40000, 502, false) != "request" {
		t.Fatal("request to port 502")
	}
	if RoleFromPorts(502, 40000, true) != "response" {
		t.Fatal("response from port 502")
	}
	if RoleFromPorts(40000, 1502, true) != "request" || RoleFromPorts(1502, 40000, false) != "response" {
		t.Fatal("non-502 ports should follow connection direction")
	}
}

func TestRegisterSpanBoundsWrap(t *testing.T) {
	sum := TCPSummary{}
	observeSummaryAddresses(&sum, true, 65530, 10)
	if !sum.HasAddress || sum.MinAddress != 65530 || sum.MaxAddress != 65535 {
		t.Fatalf("clamped span endpoints: %+v", sum)
	}
}

func mbapADU(tid uint16, pdu []byte) []byte {
	adu := make([]byte, 7+len(pdu))
	adu[0], adu[1] = byte(tid>>8), byte(tid)
	adu[5] = byte(1 + len(pdu))
	adu[6] = 1
	copy(adu[7:], pdu)
	return adu
}
