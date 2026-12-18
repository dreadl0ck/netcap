package packet

import (
	"math"
	"time"

	"github.com/gopacket/gopacket"

	"github.com/dreadl0ck/netcap/internal/packetview"
	"github.com/dreadl0ck/netcap/types"
)

const statisticsIdleThreshold = int64(time.Second)

// welford folds x into a running count, mean and sum of squared deviations.
func welford(n uint64, mean, m2 *float64, x float64) {
	delta := x - *mean
	*mean += delta / float64(n)
	*m2 += delta * (x - *mean)
}

// trackStatistics records one sample per wire packet that Accounting counts.
// IP reassembly admits one datagram for several captured fragments, and a
// duplicate fragment stays in that provenance list. NumPackets64 follows the
// list, so each fragment is its own packet, wire-size and gap sample. The
// datagram's transport payload is recorded once.
func trackStatistics(conn *connection, p gopacket.Packet, at int64, client bool) {
	var payload int
	if tl := p.TransportLayer(); tl != nil {
		payload = len(tl.LayerPayload())
	}
	count, wire, _, _ := packetview.Accounting(p)
	if count < 1 {
		count = 1
	}
	if c := packetview.FromCapture(p.Metadata().CaptureInfo); c != nil && int64(len(c.Packets)) == count && count > 1 {
		for i, ref := range c.Packets {
			body := 0
			if i == 0 {
				body = payload
			}
			n := max(int64(ref.WireLength), 0)
			trackStatisticsSample(conn, ref.Timestamp, client, uint32(min(n, int64(math.MaxUint32))), body)
		}
		return
	}
	size := uint32(min(wire, math.MaxUint32))
	for i := int64(0); i < count; i++ {
		body := 0
		if i == 0 {
			body = payload
		}
		trackStatisticsSample(conn, at, client, size, body)
	}
}

func trackStatisticsSample(conn *connection, at int64, client bool, size uint32, payload int) {
	co := conn.Connection
	s := co.Statistics
	if s == nil {
		s = &types.ConnectionStatistics{Client: &types.ConnectionDirectionStatistics{}, Server: &types.ConnectionDirectionStatistics{}, IdleThresholdNS: statisticsIdleThreshold}
		co.Statistics = s
	}
	d := s.Server
	if client {
		d = s.Client
	}
	first := s.Client.Packets+s.Server.Packets == 0
	late := !first && at < s.LastNS
	if late {
		s.LatePackets++
	} else if !first {
		if gap := at - s.LastNS; gap >= s.IdleThresholdNS {
			s.IdlePeriods++
			s.IdleNS += gap
		}
	}
	if !late {
		s.LastNS = at
	}

	switch {
	case first:
		s.Bursts, s.CurrentBurstPackets = 1, 1
	case s.LastFromClient == client:
		s.CurrentBurstPackets++
	default:
		s.DirectionSwitches++
		s.Bursts++
		s.CurrentBurstPackets = 1
	}
	s.LastFromClient = client
	s.MaxBurstPackets = max(s.MaxBurstPackets, s.CurrentBurstPackets)

	d.Packets++
	if payload > 0 {
		d.PayloadPackets++
		if payload < 64 {
			d.SmallPayloadPackets++
		}
	}
	if d.Packets == 1 || size < d.MinWireBytes {
		d.MinWireBytes = size
	}
	d.MaxWireBytes = max(d.MaxWireBytes, size)
	welford(d.Packets, &d.MeanWireBytes, &d.M2WireBytes, float64(size))

	if d.Packets > 1 && at >= d.LastNS {
		gap := at - d.LastNS
		d.Gaps++
		if d.Gaps == 1 || gap < d.MinGapNS {
			d.MinGapNS = gap
		}
		d.MaxGapNS = max(d.MaxGapNS, gap)
		welford(d.Gaps, &d.MeanGapNS, &d.M2GapNS, float64(gap))
	}
	if d.Packets == 1 || at > d.LastNS {
		d.LastNS = at
	}
}
