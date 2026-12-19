package webui

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dreadl0ck/netcap/internal/artifactio"
	streamutils "github.com/dreadl0ck/netcap/internal/decoder/stream/utils"
	"github.com/dreadl0ck/netcap/internal/utils"
)

// Runs cover the returned page in order, starting at its first byte.
type conversationRun struct {
	Direction string `json:"direction"`
	Length    int64  `json:"length"`
}

func conversationDirections(ctx context.Context, out string, page ConversationDataResponse) []conversationRun {
	key := utils.CreateFlowIdent(page.SrcIP, page.SrcPort, page.DstIP, page.DstPort)
	reversed := filepath.Base(page.FilePath) != utils.CleanIdent(key)+".bin"
	if reversed {
		key = utils.ReverseFlowIdent(key)
	}
	// Match the stream inventory's bounds. A partial search can't rule out tuple reuse.
	dir, err := os.Open(filepath.Join(out, "stream-evidence"))
	if err != nil {
		return nil
	}
	defer dir.Close()
	entries, err := dir.ReadDir(1001)
	if (err != nil && err != io.EOF) || len(entries) > 1000 {
		return nil
	}
	remaining := int64(32 << 20)
	var match []byte
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "stream-") {
			continue
		}
		data, err := artifactio.Read(ctx, out, filepath.Join("stream-evidence", entry.Name(), "manifest.json"), min(16<<20, remaining))
		var header struct{ Protocol, ConnectionKey string }
		if err != nil || json.Unmarshal(data, &header) != nil {
			return nil
		}
		remaining -= int64(len(data))
		if header.ConnectionKey == key && strings.EqualFold(header.Protocol, page.Protocol) {
			if match != nil {
				return nil
			}
			match = data
		}
	}
	var m streamutils.StreamEvidenceManifest
	if match == nil || json.Unmarshal(match, &m) != nil || m.Version != 1 {
		return nil
	}
	return pageDirections(m, page.Offset, page.Offset+int64(page.ChunkSize), page.TotalSize, reversed)
}

func pageDirections(m streamutils.StreamEvidenceManifest, start, end, size int64, reversed bool) []conversationRun {
	// Manifest offsets are per side; the raw export interleaves both in span order.
	var client, server, pos int64
	var runs []conversationRun
	for _, span := range m.Spans {
		side := &client
		if span.Direction == "server" {
			side = &server
		} else if span.Direction != "client" {
			return nil
		}
		if span.Offset != *side || span.Length < 0 || int64(span.Length) > size-pos {
			return nil
		}
		*side += int64(span.Length)
		next := pos + int64(span.Length)
		n := min(end, next) - max(start, pos)
		pos = next
		if n <= 0 {
			continue
		}
		direction := "client"
		if (span.Direction == "server") != reversed {
			direction = "server"
		}
		if last := len(runs) - 1; last >= 0 && runs[last].Direction == direction {
			runs[last].Length += n
		} else {
			runs = append(runs, conversationRun{direction, n})
		}
	}
	if pos != size || client != m.Client.Length || server != m.Server.Length {
		return nil
	}
	return runs
}
