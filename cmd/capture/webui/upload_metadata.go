package webui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// uploadMetadataFile lists the uploads of a hosted instance, one JSON object per
// line. It outlives the captures, so it holds nothing from their content and no
// visitor address.
const uploadMetadataFile = "upload-metadata.jsonl"

const (
	maxUploadMetadataBytes = 64 << 20
	maxOriginalFilename    = 255 // characters
)

type uploadMetadata struct {
	UploadedAt       time.Time `json:"uploadedAt"`
	SessionID        string    `json:"sessionId"` // names the capture's folder while it exists
	OriginalFilename string    `json:"originalFilename"`
	Size             int64     `json:"size"`
}

var uploadMetadataMu sync.Mutex

func recordUpload(dataDir string, m uploadMetadata) error {
	name := []rune(strings.ToValidUTF8(m.OriginalFilename, "\uFFFD"))
	m.OriginalFilename = string(name[:min(len(name), maxOriginalFilename)])
	line, err := json.Marshal(m) // escapes control characters
	if err != nil {
		return err
	}
	uploadMetadataMu.Lock()
	defer uploadMetadataMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dataDir, uploadMetadataFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return err
	} else if info.Size() > maxUploadMetadataBytes {
		return errors.New(uploadMetadataFile + " is full")
	}
	if _, err = f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Close()
}
