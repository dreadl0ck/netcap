package exchange

import (
	"errors"
	"sync"
	"testing"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func TestCaptureOrder(t *testing.T) {
	r := New("capture-http")
	var seq, httpSeq uint64
	write := func(m proto.Message) error {
		seq++
		var id string
		var n uint64
		switch v := m.(type) {
		case *types.HTTP:
			httpSeq++
			if v.CommitSequence != httpSeq {
				t.Error("invalid HTTP order")
			}
			id, n = v.RunID, v.CaptureSequence
		case *types.Connection:
			id, n = v.RunID, v.CaptureSequence
		}
		if n != seq || id == "" || id != r.id {
			t.Error("inconsistent capture clock")
		}
		return nil
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() { _ = r.Write(&types.HTTP{}, write) })
		wg.Go(func() { _ = r.WriteConnection(&types.Connection{}, write) })
	}
	wg.Wait()
	failure := errors.New("failed")
	if r.WriteConnection(&types.Connection{}, func(proto.Message) error { return failure }) != failure {
		t.Fatal("lost writer error")
	}
	h := &types.HTTP{}
	_ = r.Write(h, func(proto.Message) error { return nil })
	if seq != 200 || h.CaptureSequence != 202 || h.CommitSequence != 101 || New("capture-http").id == r.id {
		t.Fatal("failed admission or restart not visible")
	}
}
