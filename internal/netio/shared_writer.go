/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package netio

import (
	"sync"
	"sync/atomic"

	"github.com/gogo/protobuf/proto"
	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap/types"
)

// writerRegistry manages shared writers for the same output file.
// This prevents race conditions when the same decoder is registered on multiple ports.
type writerRegistry struct {
	nextGeneration uint64
	mu             sync.Mutex
	writers        map[string]*sharedWriterEntry
}

type sharedWriterEntry struct {
	generation    uint64
	closing       bool
	closed        chan struct{}
	writer        AuditRecordWriter
	refCount      int
	totalRecords  int64
	headerWritten bool
}

var globalWriterRegistry = &writerRegistry{
	writers: make(map[string]*sharedWriterEntry),
}

// sharedWriter wraps an AuditRecordWriter to support shared access from multiple callers.
// Each caller gets their own sharedWriter instance, but they all share the same underlying writer.
// localRecords is updated atomically because the same *sharedWriter pointer is
// reached from multiple decoder worker goroutines (e.g. connection writers).
type sharedWriter struct {
	entry        *sharedWriterEntry
	generation   uint64
	closed       atomic.Bool
	key          string // registry key (file path)
	localRecords int64  // records written by this instance (atomic)
	attempted    atomic.Int64
	failed       atomic.Int64
	dropped      atomic.Int64 // Writes after close; silently discarded before accounting existed.
}

// WriteAccounting counts one writer reference's record writes.
type WriteAccounting struct {
	Attempted int64 `json:"attempted,string"`
	Accepted  int64 `json:"accepted,string"`
	Failed    int64 `json:"failed,string"`
	Dropped   int64 `json:"dropped,string"`
}

func (sw *sharedWriter) WriteAccounting() (WriteAccounting, bool) {
	return WriteAccounting{Attempted: sw.attempted.Load(), Accepted: atomic.LoadInt64(&sw.localRecords), Failed: sw.failed.Load(), Dropped: sw.dropped.Load()}, true
}

// WriterAccounting reports write counts when w or a wrapper tracks them.
func WriterAccounting(w AuditRecordWriter) (WriteAccounting, bool) {
	if reporter, ok := w.(interface {
		WriteAccounting() (WriteAccounting, bool)
	}); ok {
		return reporter.WriteAccounting()
	}
	return WriteAccounting{}, false
}

// getOrCreateWriter returns a shared writer for the given key.
// If a writer already exists for this key, increments its reference count.
// Otherwise creates a new writer using the provided factory function.
func (r *writerRegistry) getOrCreateWriter(key string, factory func() AuditRecordWriter) *sharedWriter {
	r.mu.Lock()
	for entry := r.writers[key]; entry != nil && entry.closing; entry = r.writers[key] {
		done := entry.closed
		r.mu.Unlock()
		<-done
		r.mu.Lock()
	}
	defer r.mu.Unlock()

	entry, exists := r.writers[key]
	if exists {
		entry.refCount++
		ioLog.Info("reusing existing writer",
			zap.String("key", key),
			zap.Int("refCount", entry.refCount))
		return &sharedWriter{key: key, generation: entry.generation, entry: entry}
	}

	// Create new writer
	writer := factory()
	r.nextGeneration++
	entry = &sharedWriterEntry{
		generation: r.nextGeneration,
		writer:     writer,
		refCount:   1,
		closed:     make(chan struct{}),
	}
	r.writers[key] = entry
	ioLog.Info("created new shared writer",
		zap.String("key", key))

	return &sharedWriter{key: key, generation: entry.generation, entry: entry}
}

func (sw *sharedWriter) Error() error {
	if sw.entry == nil {
		return nil
	}
	return WriterError(sw.entry.writer)
}

// Write writes a record through the shared writer.
func (sw *sharedWriter) Write(msg proto.Message) error {
	sw.attempted.Add(1)
	if sw.closed.Load() {
		sw.dropped.Add(1)
		return nil
	}
	globalWriterRegistry.mu.Lock()
	entry := globalWriterRegistry.writers[sw.key]
	if entry != nil && (entry.closing || sw.generation != entry.generation) {
		entry = nil
	}
	globalWriterRegistry.mu.Unlock()

	if entry == nil {
		sw.dropped.Add(1)
		return nil // Writer already closed
	}

	err := entry.writer.Write(msg)
	if err == nil {
		atomic.AddInt64(&sw.localRecords, 1)
	} else {
		sw.failed.Add(1)
	}
	return err
}

// WriteHeader writes the header (only once per shared writer).
func (sw *sharedWriter) WriteHeader(t types.Type) error {
	if sw.closed.Load() {
		return nil
	}
	globalWriterRegistry.mu.Lock()
	defer globalWriterRegistry.mu.Unlock()

	entry := globalWriterRegistry.writers[sw.key]
	if entry == nil || entry.closing || sw.generation != entry.generation {
		return nil // Writer already closed
	}

	// Only write header once
	if entry.headerWritten {
		return nil
	}

	err := entry.writer.WriteHeader(t)
	if err == nil {
		entry.headerWritten = true
	}
	return err
}

// Flush flushes any buffered data.
func (sw *sharedWriter) Flush() error {
	if sw.closed.Load() {
		return nil
	}
	globalWriterRegistry.mu.Lock()
	entry := globalWriterRegistry.writers[sw.key]
	if entry != nil && (entry.closing || sw.generation != entry.generation) {
		entry = nil
	}
	globalWriterRegistry.mu.Unlock()

	if entry == nil {
		return nil
	}

	return entry.writer.Flush()
}

// Close decrements the reference count and closes the underlying writer when it reaches zero.
// The numRecords parameter is the count from THIS caller, not the total.
func (sw *sharedWriter) Close(numRecords int64) (name string, size int64) {
	if sw.closed.Swap(true) {
		return "", 0
	}
	globalWriterRegistry.mu.Lock()

	entry := globalWriterRegistry.writers[sw.key]
	if entry == nil || entry.closing || sw.generation != entry.generation {
		globalWriterRegistry.mu.Unlock()
		return "", 0
	}

	// Add this caller's records to total
	entry.totalRecords += numRecords
	entry.refCount--

	ioLog.Info("closing shared writer reference",
		zap.String("key", sw.key),
		zap.Int64("localRecords", numRecords),
		zap.Int64("totalRecords", entry.totalRecords),
		zap.Int("remainingRefs", entry.refCount))

	// Only close the actual writer when all references are done
	if entry.refCount <= 0 {
		entry.closing = true
		globalWriterRegistry.mu.Unlock()
		name, size = entry.writer.Close(entry.totalRecords)
		globalWriterRegistry.mu.Lock()
		if globalWriterRegistry.writers[sw.key] == entry {
			delete(globalWriterRegistry.writers, sw.key)
		}
		close(entry.closed)
		globalWriterRegistry.mu.Unlock()
		return name, size
	}

	// More references exist, don't close yet
	globalWriterRegistry.mu.Unlock()
	return "", 0
}

// GetChan returns the underlying writer's record channel, or nil if it is not a channel writer.
// Every sharedWriter for one key returns the same channel.
func (sw *sharedWriter) GetChan() <-chan []byte {
	if sw.closed.Load() {
		return nil
	}
	globalWriterRegistry.mu.Lock()
	entry := globalWriterRegistry.writers[sw.key]
	if entry != nil && (entry.closing || sw.generation != entry.generation) {
		entry = nil
	}
	globalWriterRegistry.mu.Unlock()

	if entry == nil {
		return nil
	}
	if cw, ok := entry.writer.(ChannelAuditRecordWriter); ok {
		return cw.GetChan()
	}

	return nil
}

// ResetWriterRegistry clears the global writer registry (useful for testing).
func ResetWriterRegistry() {
	globalWriterRegistry.mu.Lock()
	defer globalWriterRegistry.mu.Unlock()
	globalWriterRegistry.writers = make(map[string]*sharedWriterEntry)
}

// GetSharedAuditRecordWriter returns a shared writer for the given config.
// Multiple callers requesting the same output file will share the same underlying writer.
func GetSharedAuditRecordWriter(wc *WriterConfig) AuditRecordWriter {
	// Generate a unique key for this writer based on output path and name
	key := wc.Out + "/" + wc.Name

	return globalWriterRegistry.getOrCreateWriter(key, func() AuditRecordWriter {
		return NewAuditRecordWriter(wc)
	})
}
