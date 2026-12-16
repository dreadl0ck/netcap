package decoder

import (
	"fmt"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/gogo/protobuf/proto"
)

type projectedStreamWriter struct {
	netio.AuditRecordWriter
	cfg *config.Config
}

func (w *projectedStreamWriter) Write(m proto.Message) error {
	row := w.cfg.StreamProjection(m)
	if row == nil {
		return fmt.Errorf("unsupported numerical record %T", m)
	}
	if err := w.AuditRecordWriter.Write(row); err != nil {
		return err
	}
	if w.cfg.ProtocolRecordAccepted != nil {
		w.cfg.ProtocolRecordAccepted(m)
	}
	if w.cfg.RecordObserver != nil {
		w.cfg.RecordObserver(row)
	}
	return nil
}

func (w *projectedStreamWriter) Error() error { return netio.WriterError(w.AuditRecordWriter) }
func (w *projectedStreamWriter) WriteAccounting() (netio.WriteAccounting, bool) {
	return netio.WriterAccounting(w.AuditRecordWriter)
}
