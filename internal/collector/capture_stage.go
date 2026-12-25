package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const stageCopyBuffer = 8 << 20

// stageCaptureInput copies a capture onto a local scratch filesystem so the
// subsequent read does not stream from a high-latency mount such as WSL 9p.
// The returned cleanup removes the staged copy.
func stageCaptureInput(src, scratchDir string) (string, func(), error) {
	if src == "" {
		return "", nil, fmt.Errorf("stage input: empty path")
	}
	info, err := os.Stat(src)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("stage input: %s is not a regular file", src)
	}
	dir := scratchDir
	if dir == "" {
		dir = os.TempDir()
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", nil, fmt.Errorf("stage input scratch directory: %w", err)
	}
	if err = os.MkdirAll(absolute, 0o700); err != nil {
		return "", nil, fmt.Errorf("create input scratch directory: %w", err)
	}
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return "", nil, err
	}
	if stagedAlreadyLocal(srcAbs, absolute) {
		return src, func() {}, nil
	}
	in, err := os.Open(srcAbs)
	if err != nil {
		return "", nil, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(absolute, "netcap-input-*"+filepath.Ext(srcAbs))
	if err != nil {
		return "", nil, err
	}
	staged := tmp.Name()
	cleanup := func() { _ = os.Remove(staged) }
	buf := make([]byte, stageCopyBuffer)
	written, copyErr := io.CopyBuffer(tmp, in, buf)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		cleanup()
		return "", nil, fmt.Errorf("stage input copy: %w", errors.Join(copyErr, syncErr, closeErr))
	}
	if written != info.Size() {
		cleanup()
		return "", nil, fmt.Errorf("stage input copy: wrote %d bytes, source is %d", written, info.Size())
	}
	return staged, cleanup, nil
}

func stagedAlreadyLocal(src, scratch string) bool {
	rel, err := filepath.Rel(scratch, src)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
