package webui

import (
	"bytes"
	"container/heap"
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// Orders of the audit record stream. Storage order is the order parallel
// capture workers happened to write, so it differs between runs.
const (
	auditOrderStorage = "storage"
	auditOrderAsc     = "asc"
	auditOrderDesc    = "desc"
)

const (
	// maxAuditWindowBytes bounds the frames an ordered page holds. The scan
	// itself stops at maxFullAuditScanBytes, so this adds no new failure.
	maxAuditWindowBytes = maxFullAuditScanBytes
	auditItemOverhead   = 128
)

var errAuditWindowFull = errors.New("ordered page exceeds the memory budget; use sort=storage or a narrower filter")

func parseAuditSort(value string) (string, error) {
	switch value {
	case "", auditOrderStorage:
		return auditOrderStorage, nil
	case auditOrderAsc, auditOrderDesc:
		return value, nil
	}
	return "", errors.New("sort must be asc, desc or storage")
}

// auditDigest hashes the canonical wire form, so records with equal times
// order the same in every run.
func auditDigest(message proto.Message) ([sha256.Size]byte, error) {
	if file, ok := message.(*types.File); ok && file.Location != "" {
		// Location is the capture's own output path and differs between runs.
		projected := *file
		projected.Location = ""
		message = &projected
	}
	wire, err := rules.MarshalReplayRecord(message)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(wire), nil
}

func auditRecordTime(message proto.Message) int64 {
	if record, ok := message.(types.AuditRecord); ok {
		return record.Time()
	}
	return 0
}

type auditItem struct {
	time    int64
	digest  [sha256.Size]byte
	ordinal int
	frame   []byte
}

// auditWindow keeps the first n records of the requested order while the audit
// streams past, instead of holding and sorting the whole file.
type auditWindow struct {
	items  []auditItem
	n      int
	desc   bool
	bytes  int
	budget int
}

func newAuditWindow(n int, order string) *auditWindow {
	return &auditWindow{n: n, desc: order == auditOrderDesc, budget: maxAuditWindowBytes}
}

// compare orders by time, then content; the scan ordinal only separates records
// that are identical. A descending page is the exact reverse.
func (w *auditWindow) compare(a, b *auditItem) int {
	c := 0
	switch {
	case a.time != b.time:
		c = 1
		if a.time < b.time {
			c = -1
		}
	default:
		if c = bytes.Compare(a.digest[:], b.digest[:]); c == 0 {
			c = a.ordinal - b.ordinal
		}
	}
	if w.desc {
		return -c
	}
	return c
}

// The heap's root is the retained record that sorts last, the first to leave.
func (w *auditWindow) Len() int           { return len(w.items) }
func (w *auditWindow) Less(i, j int) bool { return w.compare(&w.items[i], &w.items[j]) > 0 }
func (w *auditWindow) Swap(i, j int)      { w.items[i], w.items[j] = w.items[j], w.items[i] }
func (w *auditWindow) Push(x any)         { w.items = append(w.items, x.(auditItem)) }
func (w *auditWindow) Pop() any {
	last := w.items[len(w.items)-1]
	w.items = w.items[:len(w.items)-1]
	return last
}

// offer considers one matching record. The digest is only computed when the
// record's time does not already place it after the whole window.
func (w *auditWindow) offer(time int64, ordinal int, frame []byte, digest func() ([sha256.Size]byte, error)) error {
	if w.n <= 0 {
		return nil
	}
	full := len(w.items) == w.n
	if full {
		if last := w.items[0].time; time != last && (time > last) != w.desc {
			return nil
		}
	}
	sum, err := digest()
	if err != nil {
		return err
	}
	item := auditItem{time: time, digest: sum, ordinal: ordinal}
	if full && w.compare(&item, &w.items[0]) >= 0 {
		return nil
	}
	item.frame = bytes.Clone(frame)
	cost := len(item.frame) + auditItemOverhead
	if full {
		cost -= len(w.items[0].frame) + auditItemOverhead
	}
	if w.bytes+cost > w.budget {
		return errAuditWindowFull
	}
	w.bytes += cost
	if full {
		w.items[0] = item
		heap.Fix(w, 0)
	} else {
		heap.Push(w, item)
	}
	return nil
}

func (w *auditWindow) offerRecord(record proto.Message, ordinal int, frame []byte) error {
	return w.offer(auditRecordTime(record), ordinal, frame, func() ([sha256.Size]byte, error) { return auditDigest(record) })
}

// sorted returns the retained records in the requested order.
func (w *auditWindow) sorted() []auditItem {
	out := append([]auditItem(nil), w.items...)
	sort.Slice(out, func(i, j int) bool { return w.compare(&out[i], &out[j]) < 0 })
	return out
}
