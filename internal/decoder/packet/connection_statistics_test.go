package packet

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/types"
)

type directionReference struct {
	sizes, gaps    []float64
	payload, small uint64
	last           int64
}

func moments(xs []float64) (minimum, maximum, mean, m2 float64) {
	if len(xs) == 0 {
		return
	}
	minimum, maximum = math.Inf(1), math.Inf(-1)
	for _, x := range xs {
		minimum, maximum = math.Min(minimum, x), math.Max(maximum, x)
		mean += x
	}
	mean /= float64(len(xs))
	for _, x := range xs {
		m2 += (x - mean) * (x - mean)
	}
	return
}

func checkDirection(t *testing.T, name string, got *types.ConnectionDirectionStatistics, want *directionReference) {
	t.Helper()
	minimum, maximum, mean, m2 := moments(want.sizes)
	if got.Packets != uint64(len(want.sizes)) || got.PayloadPackets != want.payload || got.SmallPayloadPackets != want.small ||
		float64(got.MinWireBytes) != minimum || float64(got.MaxWireBytes) != maximum || math.Abs(got.MeanWireBytes-mean) > 1e-6 || math.Abs(got.M2WireBytes-m2) > 1e-3 {
		t.Fatalf("%s sizes %+v want n=%d min=%v max=%v mean=%v m2=%v", name, got, len(want.sizes), minimum, maximum, mean, m2)
	}
	minimum, maximum, mean, m2 = moments(want.gaps)
	if got.Gaps != uint64(len(want.gaps)) || float64(got.MinGapNS) != minimum && len(want.gaps) > 0 || float64(got.MaxGapNS) != maximum && len(want.gaps) > 0 ||
		math.Abs(got.MeanGapNS-mean) > 1e-3*math.Max(1, mean) || math.Abs(got.M2GapNS-m2) > 1e-6*math.Max(1, m2) {
		t.Fatalf("%s gaps %+v want n=%d mean=%v m2=%v", name, got, len(want.gaps), mean, m2)
	}
	wireMeasured := types.HasMeasured(got.Measured, types.MeasuredDirectionMinWireBytes)
	gapMeasured := types.HasMeasured(got.Measured, types.MeasuredDirectionMinGapNS)
	if wireMeasured != (len(want.sizes) > 0) || gapMeasured != (len(want.gaps) > 0) {
		t.Fatalf("%s presence wire=%v gaps=%v bits=%x sizes=%d gaps=%d", name, wireMeasured, gapMeasured, got.Measured, len(want.sizes), len(want.gaps))
	}
}

// The streaming statistics must equal a recomputation over the same packets.
func TestConnectionStatisticsMatchOfflineRecomputation(t *testing.T) {
	connectionConcurrencySetup(t)
	conf.ConnectionStatistics = true
	rng := rand.New(rand.NewPCG(7, 11))
	var segments []helloSegment
	var client bool
	cseq, sseq := uint32(1000), uint32(5000)
	for i := 0; i < 400; i++ {
		if i == 0 || rng.IntN(3) == 0 {
			client = !client
		}
		payload := make([]byte, []int{0, 1, 40, 63, 64, 900, 1400}[rng.IntN(7)])
		if client {
			segments = append(segments, obsC2S(cseq, sseq, payload))
			cseq += uint32(len(payload))
		} else {
			segments = append(segments, obsS2C(sseq, cseq, payload))
			sseq += uint32(len(payload))
		}
	}
	packets := helloSegmentPackets(t, segments)
	at := helloEpoch
	for _, p := range packets {
		at = at.Add(time.Duration(rng.Int64N(int64(1500 * time.Millisecond))))
		p.Metadata().Timestamp = at
	}

	refs := map[bool]*directionReference{true: {}, false: {}}
	var switches, bursts, maxBurst, run, idle uint64
	var idleNS, last int64
	for i, p := range packets {
		ts := p.Metadata().Timestamp.UnixNano()
		from := p.NetworkLayer().NetworkFlow().Src().String() == obsClient
		r := refs[from]
		if len(r.sizes) > 0 {
			r.gaps = append(r.gaps, float64(ts-r.last))
		}
		r.last = ts
		r.sizes = append(r.sizes, float64(len(p.Data())))
		if n := len(p.TransportLayer().LayerPayload()); n > 0 {
			r.payload++
			if n < 64 {
				r.small++
			}
		}
		prev := i > 0 && packets[i-1].NetworkLayer().NetworkFlow().Src().String() == obsClient
		switch {
		case i == 0:
			bursts, run = 1, 1
		case prev == from:
			run++
		default:
			switches++
			bursts++
			run = 1
		}
		maxBurst = max(maxBurst, run)
		if i > 0 && ts-last >= int64(time.Second) {
			idle++
			idleNS += ts - last
		}
		last = ts
	}
	storeModes(t, func(t *testing.T, store *aggregate.Store) {
		c := onlyRecord(t, runConnections(t, packets, store))
		s := c.Statistics
		if s == nil || s.DirectionSwitches != switches || s.Bursts != bursts || s.MaxBurstPackets != maxBurst || s.IdlePeriods != idle || s.IdleNS != idleNS || s.LatePackets != 0 || !types.HasMeasured(s.Measured, types.MeasuredStatisticsIdleNS) {
			t.Fatalf("statistics %+v want switches %d bursts %d max %d idle %d/%d", s, switches, bursts, maxBurst, idle, idleNS)
		}
		checkDirection(t, "client", s.Client, refs[c.SrcIP == obsClient])
		checkDirection(t, "server", s.Server, refs[c.SrcIP != obsClient])
	})
}
