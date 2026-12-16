// Package exchange assigns audit identities without using network identifiers.
package exchange

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

// Run belongs to one producer. Retain it across file rotation only.
type Run struct {
	producer string
	id       string
	next     atomic.Uint64
	mu       sync.Mutex
	sequence uint64
	capture  uint64
}

func New(producer string) *Run {
	var id [16]byte
	rand.Read(id[:])
	return &Run{producer: producer, id: hex.EncodeToString(id[:])}
}

func (r *Run) Next() string {
	return strconv.FormatUint(r.next.Add(1), 36)
}

// Write serializes admission to the HTTP writer. Failed writes leave a gap.
func (r *Run) Write(h *types.HTTP, write func(proto.Message) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sequence++
	if r.producer == "capture-http" {
		r.capture++
		h.CaptureSequence = r.capture
	}
	h.RunID, h.ProducerID = r.id, r.producer
	h.CommitSequence, h.AvailableAtNS = r.sequence, time.Now().UnixNano()
	return write(h)
}

// WriteConnection orders snapshots against HTTP admissions, not durable disk flushes.
func (r *Run) WriteConnection(c *types.Connection, write func(proto.Message) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capture++
	c.RunID, c.CaptureSequence, c.AvailableAtNS = r.id, r.capture, time.Now().UnixNano()
	return write(c)
}

// WriteConnectionReplay numbers Connection rows of a run without HTTP
// exchanges. It sets no wall-clock AvailableAtNS, so replays of the same input
// differ only in RunID; Checkpoint.AvailableInputPacketOrdinal gives availability.
func (r *Run) WriteConnectionReplay(c *types.Connection, write func(proto.Message) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capture++
	c.RunID, c.CaptureSequence = r.id, r.capture
	return write(c)
}
