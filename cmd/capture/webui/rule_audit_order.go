package webui

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/rules"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

const (
	ruleOrderMemoryBytes = 4 << 20
	ruleOrderMaxBytes    = 2 << 30
)

type ruleOrderRow struct {
	time, offset int64
	size         int
	digest       [sha256.Size]byte
}

var errRuleOrderScratchFull = errors.New("shared rule replay scratch budget exhausted")

type ruleOrderScratch struct {
	limit int64
	used  atomic.Int64
}

func (b *ruleOrderScratch) reserve(n int64) bool {
	for {
		used := b.used.Load()
		if n > b.limit-used {
			return false
		}
		if b.used.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

var sharedRuleOrderScratch = ruleOrderScratch{limit: ruleOrderMaxBytes}

func scanOrderedRuleAudit(dir, auditType string, stop, shutdown <-chan struct{}, visit func(types.AuditRecord) error) (int, error) {
	return scanOrderedRuleAuditWithScratch(dir, auditType, stop, shutdown, visit, &sharedRuleOrderScratch)
}

func scanOrderedRuleAuditWithScratch(dir, auditType string, stop, shutdown <-chan struct{}, visit func(types.AuditRecord) error, scratch *ruleOrderScratch) (_ int, resultErr error) {
	var rows []ruleOrderRow
	var memory []byte
	var file *os.File
	var size, reserved int64
	runs := ruleOrderRuns{scratch: scratch}
	defer func() { resultErr = errors.Join(resultErr, runs.close()) }()
	defer func() {
		if file != nil {
			resultErr = errors.Join(resultErr, file.Close())
			if err := os.Remove(file.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove rule replay scratch: %w", err))
				return
			}
		}
		scratch.used.Add(-reserved)
	}()
	_, err := scanRuleAudit(dir, auditType, stop, shutdown, func(record types.AuditRecord) error {
		message, ok := record.(proto.Message)
		if !ok {
			return fmt.Errorf("audit record is not a protobuf message")
		}
		if int64(proto.Size(message)) > scratch.limit-size {
			return fmt.Errorf("rule replay ordering budget exceeded")
		}
		wire, err := rules.MarshalReplayRecord(message)
		if err != nil {
			return err
		}
		if int64(len(wire)) > scratch.limit-size {
			return fmt.Errorf("rule replay ordering budget exceeded")
		}
		orderWire := wire
		if fileRecord, ok := message.(*types.File); ok && fileRecord.Location != "" {
			// Keep the original wire bytes for rule evaluation.
			projected := *fileRecord
			projected.Location = ""
			orderWire, err = rules.MarshalReplayRecord(&projected)
			if err != nil {
				return err
			}
		}
		if file != nil || size+int64(len(wire)) > ruleOrderMemoryBytes {
			charge := int64(len(wire))
			if file == nil {
				charge += size
			}
			if !scratch.reserve(charge) {
				return errRuleOrderScratchFull
			}
			reserved += charge
		}
		if file == nil && size+int64(len(wire)) > ruleOrderMemoryBytes {
			file, err = os.CreateTemp("", "netcap-rule-order-*")
			if err != nil {
				return err
			}
			if _, err := file.Write(memory); err != nil {
				return err
			}
			memory = nil
		}
		if file != nil {
			if _, err := file.Write(wire); err != nil {
				return err
			}
		} else {
			memory = append(memory, wire...)
		}
		rows = append(rows, ruleOrderRow{record.Time(), size, len(wire), sha256.Sum256(orderWire)})
		size += int64(len(wire))
		if len(rows) == ruleOrderRunRows {
			if err := runs.spill(rows); err != nil {
				return err
			}
			rows = rows[:0]
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(runs.runs) > 0 && len(rows) > 0 {
		if err := runs.spill(rows); err != nil {
			return 0, err
		}
		rows = nil
	}
	slices.SortFunc(rows, compareRuleRows)
	var input io.ReaderAt = bytes.NewReader(memory)
	if file != nil {
		input = file
	}
	typ := types.Type(types.Type_value["NC_"+strings.TrimPrefix(auditType, "NC_")])
	var wire []byte
	i := 0
	visitRow := func(row ruleOrderRow) error {
		if ruleReplayCanceled(stop, shutdown) {
			return errAnalysisStopping
		}
		wire = slices.Grow(wire[:0], row.size)[:row.size]
		if len(wire) != 0 {
			if _, err := input.ReadAt(wire, row.offset); err != nil {
				return err
			}
		}
		message := netio.InitRecord(typ)
		record, ok := message.(types.AuditRecord)
		if !ok {
			return fmt.Errorf("unsupported audit type %s", typ)
		}
		if err := proto.Unmarshal(wire, message); err != nil {
			return err
		}
		if err := visit(record); err != nil {
			i++
			return err
		}
		i++
		return nil
	}
	if len(runs.runs) > 0 {
		err := runs.walk(visitRow)
		return i, err
	}
	for _, row := range rows {
		if err := visitRow(row); err != nil {
			return i, err
		}
	}
	return i, nil
}
