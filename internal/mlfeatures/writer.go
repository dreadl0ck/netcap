package mlfeatures

import (
	"sync"

	"github.com/gogo/protobuf/proto"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// connectionWriter streams ML feature rows after each successful Connection write.
// The mutex keeps JSONL order aligned with serialized audit writes.
type connectionWriter struct {
	netio.AuditRecordWriter
	exporter *Exporter
	mu       sync.Mutex
}

// WrapConnectionWriter returns w unchanged when exporter is nil.
func WrapConnectionWriter(w netio.AuditRecordWriter, exporter *Exporter) netio.AuditRecordWriter {
	if w == nil || exporter == nil {
		return w
	}
	return &connectionWriter{AuditRecordWriter: w, exporter: exporter}
}

func (w *connectionWriter) Error() error { return netio.WriterError(w.AuditRecordWriter) }

func (w *connectionWriter) GetChan() <-chan []byte {
	if ch, ok := w.AuditRecordWriter.(netio.ChannelAuditRecordWriter); ok {
		return ch.GetChan()
	}
	return nil
}

func (w *connectionWriter) WriteAccounting() (netio.WriteAccounting, bool) {
	return netio.WriterAccounting(w.AuditRecordWriter)
}

func (w *connectionWriter) Write(msg proto.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.AuditRecordWriter.Write(msg); err != nil {
		return err
	}
	rec, ok := msg.(*types.Connection)
	if !ok {
		return nil
	}
	return w.exporter.Write(rec)
}

func (w *connectionWriter) WriteScoped(msg proto.Message, scope string) error {
	scoped, ok := w.AuditRecordWriter.(interface {
		WriteScoped(proto.Message, string) error
	})
	if !ok {
		return w.Write(msg)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := scoped.WriteScoped(msg, scope); err != nil {
		return err
	}
	rec, ok := msg.(*types.Connection)
	if !ok {
		return nil
	}
	return w.exporter.Write(rec)
}

func (w *connectionWriter) Flush() error {
	return w.AuditRecordWriter.Flush()
}

func (w *connectionWriter) Close(numRecords int64) (string, int64) {
	name, size := w.AuditRecordWriter.Close(numRecords)
	_ = w.exporter.Close()
	return name, size
}
