package webui

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	"github.com/dreadl0ck/netcap/internal/delimited"
	netfilter "github.com/dreadl0ck/netcap/internal/filter"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

var (
	errAuditNotReady = errors.New("no committed audit records available")
	errAuditCursor   = errors.New("audit cursor no longer matches this capture")
	auditFollowSlots = make(chan struct{}, 4)
)

// auditTail resumes within a committed gzip member without rescanning old members.
type auditTail struct {
	file         *os.File
	identity     os.FileInfo
	typ          types.Type
	generation   string
	memberOffset int64
	memberIndex  uint64
	section      *io.SectionReader
	compressed   *bufio.Reader
	gz           *gzip.Reader
	reader       *delimited.Reader
	closed       bool
}

func openAuditTail(path, cursor, auditType string, fromNow bool) (*auditTail, error) {
	f, info, err := artifactio.Open(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	t := &auditTail{file: f, identity: info}
	ok := false
	defer func() {
		if !ok {
			t.Close()
		}
	}()
	commit, err := netio.ReadAuditCommit(f)
	if err != nil {
		return nil, err
	}
	if commit == nil {
		return nil, errAuditNotReady
	}
	t.generation = commit.Generation
	t.typ = types.Type(types.Type_value["NC_"+auditType])
	headerReader, err := auditRecordReaderFromInput(f, io.NewSectionReader(f, 0, commit.Bytes), true, nil)
	if err != nil {
		return nil, err
	}
	header, headerErr := headerReader.ReadHeader()
	if headerReader.gzReader != nil {
		_ = headerReader.gzReader.Close()
	}
	if headerErr != nil {
		return nil, headerErr
	}
	if header.Type != t.typ {
		return nil, errors.New("audit header type mismatch")
	}
	if cursor != "" {
		parts := strings.Split(cursor, ":")
		if len(parts) != 3 || len(cursor) > 160 || parts[0] != commit.Generation {
			return nil, errAuditCursor
		}
		t.memberOffset, err = strconv.ParseInt(parts[1], 10, 64)
		if err != nil || t.memberOffset < 0 || t.memberOffset > commit.Bytes {
			return nil, errAuditCursor
		}
		t.memberIndex, err = strconv.ParseUint(parts[2], 10, 64)
		if err != nil || t.memberIndex > uint64(commit.Records) {
			return nil, errAuditCursor
		}
	} else if fromNow {
		t.memberOffset = commit.Bytes
	}
	ok = true
	return t, nil
}

func (t *auditTail) cursor() string {
	return fmt.Sprintf("%s:%d:%d", t.generation, t.memberOffset, t.memberIndex)
}

func (t *auditTail) Close() error {
	if t.gz != nil {
		_ = t.gz.Close()
	}
	return t.file.Close()
}

func (t *auditTail) Next() (proto.Message, string, error) {
	for {
		info, err := os.Lstat(t.file.Name())
		if err != nil || !os.SameFile(info, t.identity) {
			return nil, "", errAuditCursor
		}
		commit, err := netio.ReadAuditCommit(t.file)
		if err != nil {
			return nil, "", err
		}
		if commit == nil || commit.Generation != t.generation || commit.Bytes < t.memberOffset {
			return nil, "", errAuditCursor
		}
		t.closed = commit.Closed
		if t.reader == nil {
			if commit.Bytes == t.memberOffset {
				return nil, t.cursor(), errAuditNotReady
			}
			t.section = io.NewSectionReader(t.file, t.memberOffset, commit.Bytes-t.memberOffset)
			t.compressed = bufio.NewReader(t.section)
			t.gz, err = gzip.NewReader(t.compressed)
			if err != nil {
				return nil, "", err
			}
			t.gz.Multistream(false)
			t.reader = delimited.NewReader(io.LimitReader(t.gz, 64<<20))
			if t.memberOffset == 0 {
				var header types.Header
				if err := t.reader.NextProtoWithLimit(&header, maxAuditHeaderBytes); err != nil {
					return nil, "", err
				}
				if header.Type != t.typ {
					return nil, "", errors.New("audit header type mismatch")
				}
			}
			for range t.memberIndex {
				if _, err := t.reader.NextWithLimit(16 << 20); err != nil {
					return nil, "", errAuditCursor
				}
			}
		}
		raw, err := t.reader.NextWithLimit(16 << 20)
		if err == io.EOF {
			// A limited reader may stop before validating a large member's trailer.
			if _, err := t.gz.Read(make([]byte, 1)); err != io.EOF {
				return nil, "", errors.New("live audit member exceeds 64 MiB or is incomplete")
			}
			pos, err := t.section.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, "", err
			}
			consumed := pos - int64(t.compressed.Buffered())
			if consumed <= 0 {
				return nil, "", errAuditCursor
			}
			t.memberOffset += consumed
			t.memberIndex = 0
			_ = t.gz.Close()
			t.gz, t.reader = nil, nil
			continue
		}
		if err != nil {
			return nil, "", err
		}
		record := netio.InitRecord(t.typ)
		if record == nil {
			return nil, "", errors.New("unsupported audit type")
		}
		if err := proto.Unmarshal(raw, record); err != nil {
			return nil, "", err
		}
		t.memberIndex++
		return record, t.cursor(), nil
	}
}

func HandleAuditFollow(w http.ResponseWriter, r *http.Request, path, auditType string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := types.Type_value["NC_"+auditType]; !ok {
		http.Error(w, "unknown audit type", http.StatusBadRequest)
		return
	}
	var match func(proto.Message) (bool, error)
	communityIDs := make(map[string]bool)
	for _, id := range r.URL.Query()["communityId"] {
		if id = strings.TrimSpace(id); id != "" {
			communityIDs[id] = true
		}
	}
	if expression := r.URL.Query().Get("filter"); expression != "" {
		program, err := netfilter.CompileExpression(expression, types.Type(types.Type_value["NC_"+auditType]))
		if err != nil {
			http.Error(w, "invalid filter: "+err.Error(), http.StatusBadRequest)
			return
		}
		match = func(record proto.Message) (bool, error) {
			audit, ok := record.(types.AuditRecord)
			if !ok {
				return false, nil
			}
			return netfilter.EvaluateExpression(program, audit)
		}
	}
	cursor := r.Header.Get("Last-Event-ID")
	if cursor == "" {
		cursor = r.URL.Query().Get("cursor")
	}
	if len(cursor) > 160 {
		http.Error(w, "invalid cursor", http.StatusBadRequest)
		return
	}
	select {
	case auditFollowSlots <- struct{}{}:
		defer func() { <-auditFollowSlots }()
	default:
		http.Error(w, "audit followers busy", http.StatusTooManyRequests)
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	controller := http.NewResponseController(w)
	send := func(event, id string, value any) error {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if id != "" {
			if _, err := fmt.Fprintf(w, "id: %s\n", id); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return err
		}
		return controller.Flush()
	}
	if err := send("connected", "", map[string]any{"type": auditType}); err != nil {
		return
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	readyDeadline := time.Now().Add(30 * time.Second)
	var tail *auditTail
	defer func() {
		if tail != nil {
			_ = tail.Close()
		}
	}()
	for {
		if r.Context().Err() != nil {
			return
		}
		if tail == nil {
			if time.Now().After(readyDeadline) {
				_ = send("error", "", map[string]string{"error": "live audit checkpoints are not available"})
				return
			}
			var err error
			tail, err = openAuditTail(path, cursor, auditType, r.URL.Query().Get("from") == "now")
			if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errAuditNotReady) {
				event := "error"
				if errors.Is(err, errAuditCursor) {
					event = "gap"
				}
				_ = send(event, "", map[string]string{"error": err.Error()})
				return
			}
		}
		if tail != nil {
			for range 128 {
				record, next, err := tail.Next()
				if errors.Is(err, errAuditNotReady) {
					if tail.closed {
						_ = send("complete", next, map[string]bool{"closed": true})
						return
					}
					break
				}
				if err != nil {
					event := "error"
					if errors.Is(err, errAuditCursor) {
						event = "gap"
					}
					_ = send(event, "", map[string]string{"error": err.Error()})
					return
				}
				cursor = next
				if len(communityIDs) > 0 && !auditRecordMatchesCommunityID(record, communityIDs) {
					continue
				}
				if match != nil {
					matched, err := match(record)
					if err != nil {
						_ = send("error", "", map[string]string{"error": err.Error()})
						return
					}
					if !matched {
						continue
					}
				}
				if err := send("record", next, record); err != nil {
					return
				}
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		case <-heartbeat.C:
			if err := send("heartbeat", cursor, map[string]bool{"live": true}); err != nil {
				return
			}
		}
	}
}
