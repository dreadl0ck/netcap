package webui

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"errors"
	"io"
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
	// maxAuditWindowBytes bounds the keys an ordered page holds: 64 bytes per
	// record, about a million records. Frames are read again once the order is
	// known, so they do not count twice against maxFullAuditScanBytes.
	maxAuditWindowBytes = maxFullAuditScanBytes
	auditItemOverhead   = 64 // an auditItem plus slice growth
)

// auditWindowBudget is maxAuditWindowBytes; tests lower it.
var auditWindowBudget = maxAuditWindowBytes

var (
	errAuditWindowFull = errors.New("ordered page exceeds the memory budget; use sort=storage or a narrower filter")
	errAuditChanged    = errors.New("audit file changed during the ordered query; retry")
)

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

// auditItem identifies a record by its sort key and its position in the file.
type auditItem struct {
	time    int64
	digest  [sha256.Size]byte
	ordinal int
}

// auditWindow keeps the keys of the first n records of the requested order
// while the audit streams past, instead of holding and sorting the whole file.
type auditWindow struct {
	items  []auditItem
	n      int
	desc   bool
	budget int
}

func newAuditWindow(n int, order string) *auditWindow {
	return &auditWindow{n: n, desc: order == auditOrderDesc, budget: auditWindowBudget}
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
func (w *auditWindow) offer(time int64, ordinal int, digest func() ([sha256.Size]byte, error)) error {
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
	if full {
		if w.compare(&item, &w.items[0]) < 0 {
			w.items[0] = item
			heap.Fix(w, 0)
		}
		return nil
	}
	if (len(w.items)+1)*auditItemOverhead > w.budget {
		return errAuditWindowFull
	}
	heap.Push(w, item)
	return nil
}

func (w *auditWindow) offerRecord(record proto.Message, ordinal int) error {
	return w.offer(auditRecordTime(record), ordinal, func() ([sha256.Size]byte, error) { return auditDigest(record) })
}

// sorted returns the retained records in the requested order. It sorts in
// place, so the window takes no further offers.
func (w *auditWindow) sorted() []auditItem {
	sort.Slice(w.items, func(i, j int) bool { return w.compare(&w.items[i], &w.items[j]) < 0 })
	return w.items
}

// auditPageRecords reads an ordered page's records in a second pass over the
// same file, so the window never holds frames. Each record must still have its
// first-pass time and digest.
func auditPageRecords(ctx context.Context, r *AuditRecordReader, page []auditItem, wrap func(io.Reader) io.Reader) ([]proto.Message, error) {
	if len(page) == 0 {
		return nil, nil
	}
	second, err := r.rewind(wrap)
	if err != nil {
		return nil, err
	}
	defer second.Close()
	if _, err = second.ReadHeader(); err != nil {
		return nil, err
	}
	slots := make(map[int]int, len(page))
	last := 0
	for i, item := range page {
		slots[item.ordinal] = i
		last = max(last, item.ordinal)
	}
	records := make([]proto.Message, len(page))
	for ordinal := 1; ordinal <= last; ordinal++ {
		i, wanted := slots[ordinal]
		if !wanted {
			if err = second.delimitedReader.Skip(ctx); err != nil {
				return nil, auditPassError(err)
			}
			continue
		}
		raw, err := second.delimitedReader.NextWithLimit(maxFullAuditFrameBytes)
		if err != nil {
			return nil, auditPassError(err)
		}
		record, err := second.DecodeRecord(raw)
		if err != nil {
			return nil, err
		}
		sum, err := auditDigest(record)
		if err != nil {
			return nil, err
		}
		if auditRecordTime(record) != page[i].time || sum != page[i].digest {
			return nil, errAuditChanged
		}
		records[i] = record
	}
	return records, nil
}

func auditPassError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errAuditChanged
	}
	return err
}
