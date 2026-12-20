package webui

import (
	"bufio"
	"bytes"
	"cmp"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

const ruleOrderRunRows = 64 << 10
const ruleOrderIndexBytes = 56

func compareRuleRows(a, b ruleOrderRow) int {
	if n := cmp.Compare(a.time, b.time); n != 0 {
		return n
	}
	if n := bytes.Compare(a.digest[:], b.digest[:]); n != 0 {
		return n
	}
	return cmp.Compare(a.offset, b.offset)
}

type ruleOrderRun struct{ offset, size int64 }
type ruleOrderRuns struct {
	file           *os.File
	runs           []ruleOrderRun
	size, reserved int64
	scratch        *ruleOrderScratch
}

func (r *ruleOrderRuns) spill(rows []ruleOrderRow) error {
	if len(r.runs) == 1024 {
		return fmt.Errorf("rule replay index run budget exceeded")
	}
	n := int64(len(rows)) * ruleOrderIndexBytes
	if !r.scratch.reserve(n) {
		return errRuleOrderScratchFull
	}
	r.reserved += n
	if r.file == nil {
		var err error
		r.file, err = os.CreateTemp("", "netcap-rule-index-*")
		if err != nil {
			return err
		}
	}
	slices.SortFunc(rows, compareRuleRows)
	w := bufio.NewWriter(r.file)
	var wire [ruleOrderIndexBytes]byte
	for _, row := range rows {
		binary.LittleEndian.PutUint64(wire[:8], uint64(row.time))
		binary.LittleEndian.PutUint64(wire[8:16], uint64(row.offset))
		binary.LittleEndian.PutUint64(wire[16:24], uint64(row.size))
		copy(wire[24:], row.digest[:])
		if _, err := w.Write(wire[:]); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	r.runs = append(r.runs, ruleOrderRun{r.size, n})
	r.size += n
	return nil
}

func (r *ruleOrderRuns) close() error {
	var err error
	if r.file != nil {
		err = errors.Join(r.file.Close(), os.Remove(r.file.Name()))
	}
	r.scratch.used.Add(-r.reserved)
	return err
}

type ruleRunCursor struct {
	row   ruleOrderRow
	input *bufio.Reader
}

func (c *ruleRunCursor) next() error {
	var wire [ruleOrderIndexBytes]byte
	if _, err := io.ReadFull(c.input, wire[:]); err != nil {
		return err
	}
	c.row.time = int64(binary.LittleEndian.Uint64(wire[:8]))
	c.row.offset = int64(binary.LittleEndian.Uint64(wire[8:16]))
	c.row.size = int(binary.LittleEndian.Uint64(wire[16:24]))
	copy(c.row.digest[:], wire[24:])
	return nil
}

type ruleRunHeap []*ruleRunCursor

func (h ruleRunHeap) Len() int           { return len(h) }
func (h ruleRunHeap) Less(a, b int) bool { return compareRuleRows(h[a].row, h[b].row) < 0 }
func (h ruleRunHeap) Swap(a, b int)      { h[a], h[b] = h[b], h[a] }
func (h *ruleRunHeap) Push(v any)        { *h = append(*h, v.(*ruleRunCursor)) }
func (h *ruleRunHeap) Pop() any          { a := *h; v := a[len(a)-1]; *h = a[:len(a)-1]; return v }

func (r *ruleOrderRuns) walk(visit func(ruleOrderRow) error) error {
	var h ruleRunHeap
	for _, run := range r.runs {
		c := &ruleRunCursor{input: bufio.NewReader(io.NewSectionReader(r.file, run.offset, run.size))}
		if err := c.next(); err != nil {
			return err
		}
		heap.Push(&h, c)
	}
	for len(h) > 0 {
		c := h[0]
		if err := visit(c.row); err != nil {
			return err
		}
		if err := c.next(); err == io.EOF {
			heap.Pop(&h)
		} else if err != nil {
			return err
		} else {
			heap.Fix(&h, 0)
		}
	}
	return nil
}
