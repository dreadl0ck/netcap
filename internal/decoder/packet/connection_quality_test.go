package packet

import (
	"reflect"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestObservationQuality(t *testing.T) {
	c := &connection{Connection: &types.Connection{TransportProto: "TCP", Lifecycle: &types.ConnectionLifecycle{SYNObserved: true, SYNACKObserved: true}}}
	setObservationQuality(c, false)
	if c.ObservationQuality != "complete" || len(c.ObservationQualityReasons) != 0 {
		t.Fatal(c.ObservationQuality, c.ObservationQualityReasons)
	}
	c.Lifecycle.Midstream, c.Lifecycle.SequenceGapBytes = true, 5
	c.Checkpoint = &types.ConnectionCheckpoint{Reason: "stopped"}
	setObservationQuality(c, true)
	want := []string{"midstream", "sequence-gap", "timestamps-unavailable", "capture-stopped"}
	if c.ObservationQuality != "incomplete" || !reflect.DeepEqual(c.ObservationQualityReasons, want) {
		t.Fatal(c.ObservationQuality, c.ObservationQualityReasons)
	}
}
