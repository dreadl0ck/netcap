package mlfeatures

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"sync"

	"github.com/dreadl0ck/netcap/types"
)

// JSONFloat marshals NaN and Inf as JSON null so feature rows stay valid JSON.
type JSONFloat float64

func (v JSONFloat) MarshalJSON() ([]byte, error) {
	f := float64(v)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return []byte("null"), nil
	}
	return []byte(strconv.FormatFloat(f, 'g', -1, 64)), nil
}

// Row is one JSONL observation emitted for a Connection snapshot.
type Row struct {
	Schema string               `json:"schema"`
	ID     string               `json:"ID"`
	Seq    uint64               `json:"Seq"`
	Names  []string             `json:"names,omitempty"`
	Vals   []JSONFloat          `json:"vals"`
	Feat   map[string]JSONFloat `json:"features,omitempty"`
}

// ValidSchema reports whether schema is a supported feature layout.
func ValidSchema(schema string) bool {
	return schema == SchemaV08 || schema == SchemaV09
}

// NormalizeSchema returns schema, defaulting empty input to v0.8.
func NormalizeSchema(schema string) (string, error) {
	if schema == "" {
		return SchemaV08, nil
	}
	if !ValidSchema(schema) {
		return "", fmt.Errorf("unknown ML feature schema %q (want %s or %s)", schema, SchemaV08, SchemaV09)
	}
	return schema, nil
}

// MakeRow packs rec with schema. named includes the feature name list and map.
func MakeRow(rec *types.Connection, schema string, named bool) Row {
	raw := Vector(rec, schema)
	vals := make([]JSONFloat, len(raw))
	for i, v := range raw {
		vals[i] = JSONFloat(v)
	}
	out := Row{Schema: schema, ID: rec.ObservationID, Seq: rec.SnapshotSequence, Vals: vals}
	if !named {
		return out
	}
	names := Names(schema)
	out.Names = names
	out.Feat = make(map[string]JSONFloat, len(names))
	for i, name := range names {
		out.Feat[name] = vals[i]
	}
	return out
}

// Exporter writes Connection feature rows as JSONL.
type Exporter struct {
	mu     sync.Mutex
	enc    *json.Encoder
	schema string
	named  bool
	names  []string
	closer io.Closer
	closed bool
}

// NewExporter writes JSONL rows to w. closer is closed by Close when non-nil.
func NewExporter(w io.Writer, schema string, named bool, closer io.Closer) (*Exporter, error) {
	schema, err := NormalizeSchema(schema)
	if err != nil {
		return nil, err
	}
	if w == nil {
		return nil, fmt.Errorf("ML feature exporter requires a writer")
	}
	return &Exporter{
		enc:    json.NewEncoder(w),
		schema: schema,
		named:  named,
		names:  Names(schema),
		closer: closer,
	}, nil
}

// Write encodes one Connection snapshot.
func (e *Exporter) Write(rec *types.Connection) error {
	if e == nil || rec == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("ML feature exporter is closed")
	}
	raw := Vector(rec, e.schema)
	vals := make([]JSONFloat, len(raw))
	for i, v := range raw {
		vals[i] = JSONFloat(v)
	}
	out := Row{Schema: e.schema, ID: rec.ObservationID, Seq: rec.SnapshotSequence, Vals: vals}
	if e.named {
		out.Names = e.names
		out.Feat = make(map[string]JSONFloat, len(e.names))
		for i, name := range e.names {
			out.Feat[name] = vals[i]
		}
	}
	return e.enc.Encode(out)
}

// Close closes the underlying file or gzip writer.
func (e *Exporter) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.closer != nil {
		return e.closer.Close()
	}
	return nil
}
