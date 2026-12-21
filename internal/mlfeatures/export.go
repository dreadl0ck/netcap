package mlfeatures

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

const defaultFeaturesName = "ml-features.jsonl"

// DefaultCapturePath is the JSONL file written into a capture output directory.
func DefaultCapturePath(outDir string) string {
	if outDir == "" {
		outDir = "."
	}
	return filepath.Join(outDir, defaultFeaturesName)
}

// ResolveConnectionAudit finds Connection.ncap.gz or Connection.ncap in a
// capture directory, or returns path when it already names an audit file.
func ResolveConnectionAudit(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("missing Connection audit path")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return path, nil
	}
	gz := filepath.Join(path, "Connection.ncap.gz")
	if _, err := os.Stat(gz); err == nil {
		return gz, nil
	}
	plain := filepath.Join(path, "Connection.ncap")
	if _, err := os.Stat(plain); err == nil {
		return plain, nil
	}
	return "", fmt.Errorf("no Connection.ncap.gz or Connection.ncap in %s", path)
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

type gzipFile struct {
	gz *gzip.Writer
	f  *os.File
}

func (g gzipFile) Close() error {
	err := g.gz.Close()
	if cerr := g.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// OpenOutput opens a JSONL destination. Empty path or "-" writes stdout.
// Paths ending in .gz are gzip-compressed.
func OpenOutput(path string) (io.Writer, io.Closer, error) {
	if path == "" || path == "-" {
		return os.Stdout, nopCloser{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil && filepath.Dir(path) != "." {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasSuffix(path, ".gz") {
		gz := gzip.NewWriter(f)
		return gz, gzipFile{gz: gz, f: f}, nil
	}
	return f, f, nil
}

// OpenCaptureExporter creates the capture-time JSONL exporter.
func OpenCaptureExporter(outDir, path, schema string, named bool) (*Exporter, error) {
	if path == "" {
		path = DefaultCapturePath(outDir)
	}
	w, closer, err := OpenOutput(path)
	if err != nil {
		return nil, err
	}
	exp, err := NewExporter(w, schema, named, closer)
	if err != nil {
		_ = closer.Close()
		return nil, err
	}
	return exp, nil
}

// ExportAudit writes JSONL feature rows for every Connection record in path.
func ExportAudit(path, schema string, named bool, w io.Writer) error {
	schema, err := NormalizeSchema(schema)
	if err != nil {
		return err
	}
	audit, err := ResolveConnectionAudit(path)
	if err != nil {
		return err
	}
	r, err := netio.Open(audit, 0)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer r.Close()
	header, err := r.ReadHeader()
	if err != nil {
		return fmt.Errorf("header: %w", err)
	}
	if header.Type != types.Type_NC_Connection {
		return fmt.Errorf("%s is %s, want Connection", audit, header.Type)
	}
	exp, err := NewExporter(w, schema, named, nil)
	if err != nil {
		return err
	}
	rec := new(types.Connection)
	for {
		rec.Reset()
		if err := r.Next(rec); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("read: %w", err)
		}
		if err := exp.Write(rec); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
}

// Export writes JSONL for path to outPath (stdout when empty or "-").
func Export(path, schema string, named bool, outPath string) error {
	w, closer, err := OpenOutput(outPath)
	if err != nil {
		return err
	}
	defer closer.Close()
	return ExportAudit(path, schema, named, w)
}
