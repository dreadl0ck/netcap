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

package webui

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"reflect"
	"strings"

	"github.com/gogo/protobuf/proto"

	"github.com/dreadl0ck/netcap/internal/delimited"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// AuditRecordReader reads audit records from .ncap files
type AuditRecordReader struct {
	file            *os.File
	reader          io.Reader
	gzReader        *gzip.Reader
	delimitedReader *delimited.Reader
	recordType      types.Type
	commit          *netio.AuditCommit
}

// NewAuditRecordReader creates a new audit record reader
func NewAuditRecordReader(filePath string) (*AuditRecordReader, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	return auditRecordReaderFromFile(file, strings.HasSuffix(filePath, ".gz"))
}

func auditRecordReaderFromFile(file *os.File, compressed bool) (*AuditRecordReader, error) {
	return auditRecordReaderFromInput(file, file, compressed, nil)
}

type auditContextReader struct {
	ctx   context.Context
	input io.Reader
}

func (r auditContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(p[:min(len(p), 64<<10)])
}

func auditRecordReaderFromInput(file *os.File, reader io.Reader, compressed bool, wrap func(io.Reader) io.Reader) (*AuditRecordReader, error) {
	commit, err := netio.ReadAuditCommit(file)
	if err != nil {
		file.Close()
		return nil, err
	}
	if commit != nil {
		// Keep any stricter bound already supplied by an inventory or sealed reader.
		reader = io.LimitReader(reader, commit.Bytes)
	}
	var gzReader *gzip.Reader
	if wrap != nil {
		reader = wrap(reader)
	}

	// Check if file is gzipped
	if compressed {
		var err error
		gzReader, err = gzip.NewReader(reader)
		if err != nil {
			file.Close()
			return nil, err
		}
		reader = gzReader
		if wrap != nil {
			reader = wrap(reader)
		}
	}

	return &AuditRecordReader{
		file:            file,
		reader:          reader,
		gzReader:        gzReader,
		delimitedReader: delimited.NewReader(reader),
		commit:          commit,
	}, nil
}

// rewind returns a reader over r's open file from its start, bounded by the
// same commit. Closing it leaves the file open for r.
func (r *AuditRecordReader) rewind(wrap func(io.Reader) io.Reader) (*AuditRecordReader, error) {
	var input io.Reader = io.NewSectionReader(r.file, 0, math.MaxInt64)
	if r.commit != nil {
		input = io.LimitReader(input, r.commit.Bytes)
	}
	if wrap != nil {
		input = wrap(input)
	}
	var gz *gzip.Reader
	if r.gzReader != nil {
		var err error
		if gz, err = gzip.NewReader(input); err != nil {
			return nil, err
		}
		input = gz
		if wrap != nil {
			input = wrap(input)
		}
	}
	return &AuditRecordReader{reader: input, gzReader: gz, delimitedReader: delimited.NewReader(input), recordType: r.recordType, commit: r.commit}, nil
}

const maxAuditHeaderBytes = 1 << 20

// ReadHeader reads the audit record file header.
func (r *AuditRecordReader) ReadHeader() (*types.Header, error) {
	header := &types.Header{}
	err := r.delimitedReader.NextProtoWithLimit(header, maxAuditHeaderBytes)
	if err != nil {
		return nil, err
	}
	r.recordType = header.Type
	return header, nil
}

// NextRecord reads the next audit record as a proto.Message
// The caller needs to type assert to the appropriate type
func (r *AuditRecordReader) NextRecord() (proto.Message, error) {
	msg := netio.InitRecord(r.recordType)
	if msg == nil {
		return &types.Connection{}, io.EOF
	}
	raw, err := r.NextRaw()
	if err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func (r *AuditRecordReader) NextRaw() ([]byte, error) {
	return r.delimitedReader.Next()
}

// DecodeRecord must run before the next NextRaw call reuses the input buffer.
func (r *AuditRecordReader) DecodeRecord(raw []byte) (proto.Message, error) {
	// Create appropriate message type based on header
	msg := netio.InitRecord(r.recordType)
	if msg == nil {
		// If header not read yet or unknown type, return a placeholder
		return &types.Connection{}, io.EOF
	}

	err := proto.Unmarshal(raw, msg)
	if err != nil {
		return nil, err
	}

	return msg, nil
}

// ErrAuditRecordTypeMismatch indicates that a decoded record is not the requested type.
var ErrAuditRecordTypeMismatch = errors.New("audit record type mismatch")

// NextAs reads a header-selected record and asserts its type, consuming it even on mismatch.
func (r *AuditRecordReader) NextAs[T proto.Message]() (T, error) {
	var zero T
	msg, err := r.NextRecord()
	if err != nil {
		return zero, err
	}
	record, ok := msg.(T)
	if !ok {
		return zero, fmt.Errorf("%w: got %T, want %v", ErrAuditRecordTypeMismatch, msg, reflect.TypeFor[T]())
	}
	return record, nil
}

func visitAuditRecords[T proto.Message](path, label string, visit func(T)) error {
	return visitAuditRecordsChecked(path, label, func(record T) error {
		visit(record)
		return nil
	})
}

func visitAuditRecordsChecked[T proto.Message](path, label string, visit func(T) error) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		log.Printf("[WebUI] %s file not found: %s", label, path)
		return nil
	}

	reader, err := NewAuditRecordReader(path)
	if err != nil {
		return err
	}
	defer reader.Close()
	if _, err := reader.ReadHeader(); err != nil {
		return err
	}
	return visitAuditReader(reader, nil, label, visit)
}

func visitAuditReader[T proto.Message](reader *AuditRecordReader, budget *inventoryAuditBudget, label string, visit func(T) error) error {
	for {
		raw, err := budget.nextRaw(reader)
		if err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("read %s record: %w", label, err)
		}
		// A complete frame can be skipped without losing the next frame boundary.
		msg, err := reader.DecodeRecord(raw)
		if err != nil {
			log.Printf("[WebUI] Error decoding %s record: %v", label, err)
			continue
		}
		if record, ok := msg.(T); ok {
			if err := visit(record); err != nil {
				return err
			}
		}
	}
	return nil
}

// NextAsJSON reads the next audit record and returns it as JSON
func (r *AuditRecordReader) NextAsJSON() (string, error) {
	msg, err := r.NextRecord()
	if err != nil {
		return "", err
	}

	// Convert proto message to JSON
	data, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// Skip skips n records from the current position
func (r *AuditRecordReader) Skip(n int) error {
	return r.SkipContext(context.Background(), n)
}

func (r *AuditRecordReader) SkipContext(ctx context.Context, n int) error {
	for range n {
		if err := r.delimitedReader.Skip(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Close closes the reader and underlying file
func (r *AuditRecordReader) Close() error {
	if r.gzReader != nil {
		r.gzReader.Close()
	}
	if r.file != nil {
		return r.file.Close()
	}
	return nil
}
