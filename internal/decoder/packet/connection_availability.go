package packet

import (
	"sync"

	"github.com/dreadl0ck/netcap/types"
)

// observationEmission is the latest availability already written for one observation.
type observationEmission struct {
	ordinal  uint64
	packetNS int64
}

// Emissions outlive a spilled connection blob: interval rows are written, the
// observation is marshaled without this clock, and the final row is unmarshaled
// later. The key is the observation id, which the protobuf does keep.
var observationEmissions struct {
	sync.Mutex
	byID map[string]observationEmission
}

func resetObservationEmissions() {
	observationEmissions.Lock()
	observationEmissions.byID = nil
	observationEmissions.Unlock()
}

func noteObservationEmission(id string, ordinal uint64, packetNS int64) {
	if id == "" || ordinal == 0 {
		return
	}
	observationEmissions.Lock()
	defer observationEmissions.Unlock()
	if observationEmissions.byID == nil {
		observationEmissions.byID = map[string]observationEmission{}
	}
	prev := observationEmissions.byID[id]
	switch {
	case ordinal > prev.ordinal:
		prev.ordinal = ordinal
		if packetNS > 0 {
			prev.packetNS = packetNS
		}
	case ordinal == prev.ordinal && packetNS > prev.packetNS:
		prev.packetNS = packetNS
	}
	observationEmissions.byID[id] = prev
}

func lookupObservationEmission(id string) (observationEmission, bool) {
	if id == "" {
		return observationEmission{}, false
	}
	observationEmissions.Lock()
	defer observationEmissions.Unlock()
	emitted, ok := observationEmissions.byID[id]
	return emitted, ok
}

// clampFinalAvailability keeps a final checkpoint from naming an earlier packet
// than a snapshot already emitted for this observation. Raising the ordinal
// selects that snapshot's packet, so the timestamp moves with it. A later
// closing packet keeps its ordinal; its timestamp still cannot move earlier
// than the last snapshot.
func clampFinalAvailability(id string, mark *types.ConnectionCheckpoint, packetNS int64) int64 {
	if mark == nil || !mark.Final {
		return packetNS
	}
	prev, ok := lookupObservationEmission(id)
	if !ok || prev.ordinal == 0 {
		return packetNS
	}
	if mark.AvailableInputPacketOrdinal < prev.ordinal {
		mark.AvailableInputPacketOrdinal = prev.ordinal
		if prev.packetNS > 0 {
			return prev.packetNS
		}
	}
	if prev.packetNS > packetNS {
		return prev.packetNS
	}
	return packetNS
}
