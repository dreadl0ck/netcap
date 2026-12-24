package collector

import (
	"sync/atomic"
	"testing"

	"github.com/dreadl0ck/netcap/internal/utils"
)

func TestFileProgressUsesByteOffset(t *testing.T) {
	var read atomic.Int64
	read.Store(50)
	c := &Collector{inputSize: 100, inputFileBytes: &read}
	curr, total := c.progressCounts(3, 0)
	if curr != 50 || total != 100 {
		t.Fatalf("file progress %d/%d", curr, total)
	}
	if got := utils.Progress(curr, total); got != "50%" {
		t.Fatalf("progress %s", got)
	}
}

func TestLiveProgressUsesPacketCounts(t *testing.T) {
	c := &Collector{}
	curr, total := c.progressCounts(3, 10)
	if curr != 3 || total != 10 {
		t.Fatalf("live progress %d/%d", curr, total)
	}
}
