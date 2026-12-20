package netio

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dreadl0ck/netcap/internal/artifactio"
)

// AuditCommit identifies the complete, checksummed prefix of a growing audit file.
type AuditCommit struct {
	Version    int    `json:"version"`
	Generation string `json:"generation"`
	Bytes      int64  `json:"bytes"`
	Records    int64  `json:"records"`
	Closed     bool   `json:"closed"`
}

const auditCommitSuffix = ".commit.json"

func newAuditCommit() *AuditCommit {
	return &AuditCommit{Version: 1, Generation: rand.Text()}
}

func (c *AuditCommit) publish(file *os.File, records int64, closed bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	c.Bytes, c.Records, c.Closed = info.Size(), records, closed
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(file.Name())
	tmp, err := os.CreateTemp(dir, ".audit-commit-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	err = errors.Join(err, tmp.Close())
	if err != nil {
		return err
	}
	return replaceAuditCommit(tmp.Name(), file.Name()+auditCommitSuffix)
}

// ReadAuditCommit returns nil for a file that has never published a live prefix.
// Readers must retain their opened file descriptor and stop at Bytes.
func ReadAuditCommit(file *os.File) (*AuditCommit, error) {
	root, err := artifactio.PinRoot(filepath.Dir(file.Name()))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return ReadAuditCommitInRoot(file, root)
}

// ReadAuditCommitInRoot reads a fresh checkpoint inside the audit's pinned directory.
func ReadAuditCommitInRoot(file *os.File, root *os.Root) (*AuditCommit, error) {
	data, err := artifactio.ReadInRoot(context.Background(), root, filepath.Base(file.Name())+auditCommitSuffix, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var commit AuditCommit
	if err := json.Unmarshal(data, &commit); err != nil {
		return nil, fmt.Errorf("invalid live audit checkpoint: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if commit.Version != 1 || commit.Generation == "" || commit.Bytes <= 0 || commit.Bytes > info.Size() || commit.Records < 0 {
		return nil, fmt.Errorf("invalid live audit checkpoint bounds")
	}
	return &commit, nil
}

// CommittedAuditInput excludes an in-progress gzip member from an opened file.
func CommittedAuditInput(file *os.File) (io.Reader, *AuditCommit, error) {
	commit, err := ReadAuditCommit(file)
	if err != nil {
		return nil, nil, err
	}
	if commit == nil {
		return file, nil, nil
	}
	return io.NewSectionReader(file, 0, commit.Bytes), commit, nil
}
