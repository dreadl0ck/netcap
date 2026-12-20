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
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/gogo/protobuf/proto"
	"github.com/klauspost/pgzip"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/types"
)

// protoWriter is a structure that supports writing protobuf audit records to disk.
type protoWriter struct {
	writerStatus
	initialized   bool
	pendingHeader *types.Header
	mu            sync.Mutex

	bWriter *bufio.Writer
	gWriter *pgzip.Writer
	dWriter *delimited.Writer
	pWriter *delimitedProtoWriter

	file    *os.File
	wc      *WriterConfig
	closed  bool
	records int64
	dirty   bool
	commit  *AuditCommit
	// lastDurable is the wall-clock time of the last intermediate sync and publish.
	lastDurable time.Time
}

// newProtoWriter initializes and configures a new protoWriter instance.
func newProtoWriter(wc *WriterConfig) *protoWriter {
	w := &protoWriter{}
	w.wc = wc

	if wc.MemBufferSize <= 0 {
		wc.MemBufferSize = defaults.BufferSize
	}

	if wc.Compress {
		w.file = createFile(filepath.Join(wc.Out, wc.Name), defaults.FileExtensionCompressed)
	} else {
		w.file = createFile(filepath.Join(wc.Out, wc.Name), defaults.FileExtension)
	}
	ioLog.Info("create protoWriter", zap.String("base", filepath.Join(wc.Out, wc.Name)), zap.String("type", wc.Type.String()))
	if wc.Compress && (wc.CompressionLevel < -2 || wc.CompressionLevel > 9) {
		panic(fmt.Errorf("gzip: invalid compression level: %d", wc.CompressionLevel))
	}
	return w
}

// Compression and large buffers are needed only for protocols that write data.
// Files are still opened at construction so output-path failures remain immediate.
func (w *protoWriter) initialize() {
	if w.initialized {
		return
	}
	wc := w.wc

	// buffer data?
	if wc.Buffer {
		if wc.Compress {
			// experiment: pgzip -> file
			var errGzipWriter error
			w.gWriter, errGzipWriter = pgzip.NewWriterLevel(w.file, wc.CompressionLevel)

			if errGzipWriter != nil {
				panic(errGzipWriter)
			}
			// experiment: buffer -> pgzip
			w.bWriter = bufio.NewWriterSize(w.gWriter, wc.MemBufferSize)
			// experiment: delimited -> buffer
			w.dWriter = delimited.NewWriter(w.bWriter)
		} else {
			w.bWriter = bufio.NewWriterSize(w.file, wc.MemBufferSize)
			w.dWriter = delimited.NewWriter(w.bWriter)
		}
	} else {
		if w.wc.Compress {
			var errGzipWriter error
			w.gWriter, errGzipWriter = pgzip.NewWriterLevel(w.file, wc.CompressionLevel)
			if errGzipWriter != nil {
				panic(errGzipWriter)
			}
			w.dWriter = delimited.NewWriter(w.gWriter)
		} else {
			w.dWriter = delimited.NewWriter(w.file)
		}
	}

	w.pWriter = newDelimitedProtoWriter(w.dWriter)

	if w.gWriter != nil {
		// To get any performance gains, you should at least be compressing more than 1 megabyte of data at the time.
		// You should at least have a block size of 100k and at least a number of blocks that match the number of cores
		// you would like to utilize, but about twice the number of blocks would be the best.
		if err := w.gWriter.SetConcurrency(wc.CompressionBlockSize, runtime.GOMAXPROCS(0)*2); err != nil {
			log.Fatal("failed to configure compression package: ", err)
		}
	}

	w.initialized = true
}

func (w *protoWriter) writePendingHeader() error {
	if w.pendingHeader == nil {
		return nil
	}
	_, err := w.pWriter.putProto(w.pendingHeader)
	if err == nil {
		w.pendingHeader = nil
	}
	return err
}

// WriteProto writes a protobuf message.
func (w *protoWriter) Write(msg proto.Message) (resultErr error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.record(resultErr) }()
	if err := w.Error(); err != nil {
		return err
	}

	// Check if writer has been closed
	if w.closed {
		return nil // Silently ignore writes to closed writer
	}
	w.initialize()
	if err := w.writePendingHeader(); err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			w.records++
			w.dirty = true
		}
	}()

	// Track disk I/O performance
	if w.wc.PerfTracker != nil {
		start := time.Now()
		size, err := w.pWriter.putProto(msg)
		duration := time.Since(start)

		if err == nil {
			w.wc.PerfTracker.RecordDiskWrite(w.wc.Name, duration, int64(size))
		}

		return err
	}

	_, err := w.pWriter.putProto(msg)
	return err
}

// WriteHeader writes a netcap file header for protobuf encoded audit record files.
func (w *protoWriter) WriteHeader(t types.Type) (resultErr error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.record(resultErr) }()
	if err := w.Error(); err != nil {
		return err
	}

	// Check if writer has been closed
	if w.closed {
		return nil // Silently ignore writes to closed writer
	}

	w.pendingHeader = NewHeader(t, w.wc.Source, w.wc.Version, w.wc.IncludesPayloads, w.wc.StartTime)
	if !w.initialized {
		return nil
	}
	return w.writePendingHeader()
}

// Flush flushes any buffered data to disk without closing the writer.
// This is used during live capture to make audit records visible periodically.
func (w *protoWriter) Flush() (resultErr error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.record(resultErr) }()
	if err := w.Error(); err != nil {
		return err
	}

	// Check if writer has been closed
	if w.closed {
		return nil
	}
	if !w.dirty && w.pendingHeader == nil {
		return nil
	}
	w.initialize()
	if err := w.writePendingHeader(); err != nil {
		return err
	}
	// Between commit intervals keep records buffered and the gzip member open: closing a
	// member, syncing and publishing per capture-time snapshot dominates offline reads.
	// dirty stays set, so the next due Flush or Close commits everything written so far.
	now := time.Now()
	if !durableDue(w.lastDurable, now) {
		return nil
	}

	// Flush the buffered writer
	if w.wc.Buffer && w.bWriter != nil {
		if err := w.bWriter.Flush(); err != nil {
			return err
		}
	}

	// Each published prefix ends at a complete gzip member, including its CRC.
	if w.wc.Compress && w.gWriter != nil {
		if err := w.gWriter.Close(); err != nil {
			return err
		}
		w.gWriter.Reset(w.file)
		if err := w.gWriter.SetConcurrency(w.wc.CompressionBlockSize, runtime.GOMAXPROCS(0)*2); err != nil {
			return err
		}
	}

	// Sync file to disk and publish the prefix.
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			return err
		}
		if w.commit == nil {
			w.commit = newAuditCommit()
		}
		if err := w.commit.publish(w.file, w.records, false); err != nil {
			return err
		}
		w.lastDurable = now
	}
	w.dirty = false

	return nil
}

// Close flushes and closes the writer and the associated file handles.
func (w *protoWriter) Close(numRecords int64) (name string, size int64) {
	w.mu.Lock()
	defer w.mu.Unlock()

	// Check if already closed
	if w.closed {
		return "", 0
	}

	// Mark as closed to prevent further writes
	w.closed = true
	if numRecords == 0 {
		// Header-only files are discarded. Do not flush buffered headers or
		// fsync an output that will immediately be unlinked.
		if w.gWriter != nil {
			w.record(closeGzipWriters(w.gWriter))
		}
		if w.file != nil {
			path := w.file.Name()
			if err := w.file.Close(); err != nil {
				w.record(err)
				ioLog.Error("close empty audit file", zap.Error(err))
			}
			if err := os.Remove(path); err != nil {
				w.record(err)
				ioLog.Error("remove empty audit file", zap.Error(err))
			}
			if w.commit != nil {
				w.record(os.Remove(path + auditCommitSuffix))
			}
			return filepath.Base(path), 0
		}
		return "", 0
	}
	w.initialize()
	if err := w.writePendingHeader(); err != nil {
		w.record(err)
		ioLog.Error("write final audit header", zap.Error(err))
	}

	if w.wc.Buffer {
		w.record(flushWriters(w.bWriter))
	}

	if w.wc.Compress {
		w.record(closeGzipWriters(w.gWriter))
	}
	if w.commit != nil && w.file != nil && w.Error() == nil {
		w.record(w.file.Sync())
		w.record(w.commit.publish(w.file, w.records, true))
	}

	name, size, err := closeFileChecked(w.wc.Out, w.file, w.wc.Name, numRecords)
	w.record(err)
	return name, size
}
