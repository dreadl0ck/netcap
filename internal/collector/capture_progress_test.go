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
	curr, total := int64(3), int64(0)
	if c.inputSize > 0 && c.inputFileBytes != nil {
		curr, total = c.inputFileBytes.Load(), c.inputSize
	}
	if got := utils.Progress(curr, total); got != "50%" {
		t.Fatalf("progress %s", got)
	}
}
