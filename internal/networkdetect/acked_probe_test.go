package networkdetect

import "testing"

// H-17: a keep-alive probe for the byte just below the peer's ACK carries
// acknowledged data that a receiver discards, so its value cannot conflict
// with what the endpoint accepted.
func TestAcknowledgedKeepAliveProbeIsNotAConflict(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ack      uint32 // 0: the peer never acknowledged in an observed event
		ackFlag  bool
		peerEnd  bool // the acknowledgement rides on the peer's RST instead of data
		seq      uint32
		size     int
		truncate bool
		conflict bool
	}{
		{"probe below the peer's ACK", 108, true, false, 107, 1, false, false},
		{"probe below an ACK on the peer's RST", 108, true, true, 107, 1, false, false},
		{"no acknowledgement observed", 0, true, false, 107, 1, false, true},
		{"ack value without the ACK flag", 108, false, false, 107, 1, false, true},
		{"probe two bytes below the ACK", 108, true, false, 106, 1, false, true},
		{"two-byte segment", 108, true, false, 106, 2, false, true},
		{"older acknowledgement", 104, true, false, 107, 1, false, true},
		{"truncated probe", 108, true, false, 107, 1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			observe := func(ev Event) {
				t.Helper()
				if _, err := e.Observe(ev); err != nil {
					t.Fatal(err)
				}
			}
			client := baseEvent("data", 1)
			client.Seq, client.Payload, client.AckFlag, client.KeepAliveEligible = 100, []byte("abcdefgh"), true, true
			observe(client)
			if tc.ack != 0 {
				server := baseEvent("data", 2)
				server.SrcIP, server.DstIP, server.SrcPort, server.DstPort = client.DstIP, client.SrcIP, client.DstPort, client.SrcPort
				server.Seq, server.Payload, server.Ack, server.AckFlag = 5000, []byte("reply"), tc.ack, tc.ackFlag
				if tc.peerEnd {
					server.Kind, server.Payload = "end", nil
				}
				observe(server)
			}
			client.At += 3e8
			client.Seq, client.Payload = 108, []byte("ijkl")
			observe(client)
			probe := client
			probe.At += 1e8
			probe.Seq, probe.Payload, probe.Truncated = tc.seq, make([]byte, tc.size), tc.truncate
			for i := range probe.Payload {
				probe.Payload[i] = 'X' // differs from the original bytes
			}
			observe(probe)
			conflicts := 0
			for _, alert := range e.Flush() {
				if alert.Name == "tcp.overlap-conflict" {
					conflicts++
				}
			}
			if (conflicts > 0) != tc.conflict || (e.Stats().ConflictingOverlaps > 0) != tc.conflict || (e.Stats().AckedProbeOverlaps > 0) == tc.conflict {
				t.Fatalf("alerts=%d stats=%+v", conflicts, e.Stats())
			}
		})
	}
}
