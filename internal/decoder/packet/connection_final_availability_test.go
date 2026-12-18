package packet

import (
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestClampFinalAvailability(t *testing.T) {
	resetObservationEmissions()
	t.Cleanup(resetObservationEmissions)
	const id = "obs-a"
	noteObservationEmission(id, 3095, 5000)

	// The closing packet is earlier than the interval snapshot already emitted.
	// A later barrier time must not be paired with the snapshot's ordinal.
	mark := &types.ConnectionCheckpoint{Final: true, AvailableInputPacketOrdinal: 3050}
	if ns := clampFinalAvailability(id, mark, 9000); mark.AvailableInputPacketOrdinal != 3095 || ns != 5000 {
		t.Fatalf("clamped ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}

	// Same ordinal, earlier clock: the timestamp stays with the packet already named.
	mark = &types.ConnectionCheckpoint{Final: true, AvailableInputPacketOrdinal: 3095}
	if ns := clampFinalAvailability(id, mark, 4500); mark.AvailableInputPacketOrdinal != 3095 || ns != 5000 {
		t.Fatalf("tie ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}

	// A later closing packet keeps C2's ordinal and its own later timestamp.
	mark = &types.ConnectionCheckpoint{Final: true, AvailableInputPacketOrdinal: 3100}
	if ns := clampFinalAvailability(id, mark, 6000); mark.AvailableInputPacketOrdinal != 3100 || ns != 6000 {
		t.Fatalf("later close ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}

	// The ordinal advanced, but the closing packet's clock is behind the snapshot.
	mark = &types.ConnectionCheckpoint{Final: true, AvailableInputPacketOrdinal: 3100}
	if ns := clampFinalAvailability(id, mark, 1000); mark.AvailableInputPacketOrdinal != 3100 || ns != 5000 {
		t.Fatalf("advanced ordinal time inversion ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}

	// No prior snapshot: the closing ordinal is left alone.
	mark = &types.ConnectionCheckpoint{Final: true, AvailableInputPacketOrdinal: 3}
	if ns := clampFinalAvailability("obs-b", mark, 9); mark.AvailableInputPacketOrdinal != 3 || ns != 9 {
		t.Fatalf("fresh observation ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}

	// Interval rows are not final and are not rewritten.
	mark = &types.ConnectionCheckpoint{AvailableInputPacketOrdinal: 1}
	if ns := clampFinalAvailability(id, mark, 1); mark.AvailableInputPacketOrdinal != 1 || ns != 1 {
		t.Fatalf("interval row changed ordinal %d time %d", mark.AvailableInputPacketOrdinal, ns)
	}
}
