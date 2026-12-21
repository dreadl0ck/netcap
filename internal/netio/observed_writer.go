package netio

import "github.com/gogo/protobuf/proto"

type observedWriter struct {
	AuditRecordWriter
	observe  func(proto.Message)
	accepted func(proto.Message)
}

func (w *observedWriter) Error() error { return WriterError(w.AuditRecordWriter) }

func (w *observedWriter) GetChan() <-chan []byte {
	if ch, ok := w.AuditRecordWriter.(ChannelAuditRecordWriter); ok {
		return ch.GetChan()
	}
	return nil
}

func (w *observedWriter) WriteAccounting() (WriteAccounting, bool) {
	return WriterAccounting(w.AuditRecordWriter)
}

func (w *observedWriter) Write(m proto.Message) error {
	return w.write(m, w.AuditRecordWriter.Write)
}

func (w *observedWriter) WriteScoped(m proto.Message, scope string) error {
	if scoped, ok := w.AuditRecordWriter.(interface {
		WriteScoped(proto.Message, string) error
	}); ok {
		return w.write(m, func(m proto.Message) error { return scoped.WriteScoped(m, scope) })
	}
	return w.Write(m)
}

func (w *observedWriter) write(m proto.Message, write func(proto.Message) error) error {
	if w.observe != nil {
		w.observe(m)
	}
	err := write(m)
	if err == nil && w.accepted != nil {
		w.accepted(m)
	}
	return err
}
func ObserveWriter(w AuditRecordWriter, observe func(proto.Message), accepted ...func(proto.Message)) AuditRecordWriter {
	var after func(proto.Message)
	if len(accepted) > 0 {
		after = accepted[0]
	}
	if (observe == nil && after == nil) || w == nil {
		return w
	}
	return &observedWriter{AuditRecordWriter: w, observe: observe, accepted: after}
}
