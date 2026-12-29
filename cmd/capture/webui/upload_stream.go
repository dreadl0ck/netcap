package webui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const localUploadLimit = int64(10 << 30)
const uploadFormOverhead = int64(64 << 10)
const maxConcurrentCaptureUploads = 2

// A slow upload holds its slot until the body has arrived, so one address may
// only hold a share of the hosted slots.
const (
	maxHostedUploads           = 16
	maxHostedUploadsPerAddress = 2
)

func (s *Server) admitCaptureUpload(w http.ResponseWriter, address string, total int) func() {
	s.mu.Lock()
	if s.processingStopping || s.activeUploads >= total || s.addressUploads[address] >= maxHostedUploadsPerAddress {
		s.mu.Unlock()
		respondJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Capture upload temporarily unavailable", "success": false})
		return nil
	}
	s.activeUploads++
	if s.addressUploads == nil {
		s.addressUploads = make(map[string]int)
	}
	s.addressUploads[address]++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.activeUploads--
		if s.addressUploads[address]--; s.addressUploads[address] == 0 {
			delete(s.addressUploads, address)
		}
		s.mu.Unlock()
	}
}

type uploadContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r uploadContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func copyCaptureUpload(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	n, err := io.Copy(dst, uploadContextReader{ctx, src})
	if err == nil {
		err = ctx.Err()
	}
	return n, err
}

// captureUpload describes a received capture. Filename is safe to store and show;
// OriginalFilename is what the client sent.
type captureUpload struct {
	Filename, OriginalFilename string
	Size                       int64
}

// receiveCaptureUpload spools one bounded file into dir (default: the system's temporary
// directory) without ParseMultipartForm's RAM budget. The caller owns closing and
// removing the returned private temporary file.
func receiveCaptureUpload(w http.ResponseWriter, r *http.Request, dir string, limit int64) (file *os.File, header *captureUpload, err error) {
	if limit <= 0 || limit > localUploadLimit {
		limit = localUploadLimit
	}
	if r.ContentLength > limit+uploadFormOverhead {
		return nil, nil, fmt.Errorf("upload request exceeds %d bytes", limit+uploadFormOverhead)
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit+uploadFormOverhead)
	defer r.Body.Close()
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil && file != nil {
			file.Close()
			os.Remove(file.Name())
			file = nil
		}
	}()
	for {
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return file, nil, nextErr
		}
		if part.FormName() != "file" || file != nil {
			return file, nil, fmt.Errorf("expected exactly one file part")
		}
		filename := sanitizePcapFilename(part.FileName())
		ext := strings.ToLower(filepath.Ext(filename))
		if ext != ".pcap" && ext != ".pcapng" {
			return file, nil, fmt.Errorf("only .pcap and .pcapng files are allowed")
		}
		file, err = os.CreateTemp(dir, "netcap-upload-*")
		if err != nil {
			return file, nil, err
		}
		written, copyErr := copyCaptureUpload(r.Context(), file, io.LimitReader(part, limit+1))
		if copyErr != nil {
			return file, nil, copyErr
		}
		if written == 0 || written > limit {
			return file, nil, fmt.Errorf("capture must contain 1 to %d bytes", limit)
		}
		header = &captureUpload{Filename: filename, OriginalFilename: part.FileName(), Size: written}
	}
	if file == nil {
		return nil, nil, fmt.Errorf("no file provided")
	}
	if _, err = copyCaptureUpload(r.Context(), io.Discard, r.Body); err != nil {
		return file, nil, err
	}
	_, err = file.Seek(0, io.SeekStart)
	return file, header, err
}
