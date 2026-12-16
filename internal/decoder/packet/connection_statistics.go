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

func trackStatistics(conn *connection, p gopacket.Packet, at int64, client bool) {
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

	_, wire, _, _ := packetview.Accounting(p)
	size := uint32(min(wire, math.MaxUint32))
	var payload int
	if tl := p.TransportLayer(); tl != nil {
		payload = len(tl.LayerPayload())
	}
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
