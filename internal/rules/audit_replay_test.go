package rules

import (
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

// Half way through, most connections look like something they are not.
func TestAuditReplayJudgesFinishedConnections(t *testing.T) {
	evaluate := func(records ...*types.Connection) int {
		t.Helper()
		replay, err := NewAuditReplay(&Config{Rules: []*Rule{{
			Name: "Symmetric", Type: "Connection", Expression: "BytesClientToServer == BytesServerToClient", Severity: "low", Enabled: true,
		}}}, &MockAlertWriter{})
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, c := range records {
			n, err := replay.Evaluate(c)
			if err != nil {
				t.Fatal(err)
			}
			total += n
		}
		return total
	}
	at := func(seq uint64, sent, received int64, mark *types.ConnectionCheckpoint) *types.Connection {
		return &types.Connection{ObservationID: "a", SnapshotSequence: seq, TimestampFirst: 1e9, TimestampLast: int64(seq) * 1e9,
			BytesClientToServer: sent, BytesServerToClient: received, Checkpoint: mark}
	}
	early, final := &types.ConnectionCheckpoint{Reason: "interval"}, &types.ConnectionCheckpoint{Final: true}
	if n := evaluate(at(1, 50, 50, early), at(2, 90, 50, final)); n != 0 {
		t.Errorf("%d alerts on a state the connection left", n)
	}
	if n := evaluate(at(1, 50, 10, early), at(2, 90, 90, final)); n != 1 {
		t.Errorf("%d alerts on the finished connection", n)
	}
	// Audits without a schedule are judged as before.
	if n := evaluate(at(1, 50, 50, nil)); n != 1 {
		t.Errorf("%d alerts without a schedule", n)
	}
}
