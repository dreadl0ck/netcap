package webui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder/core"
	streamutils "github.com/dreadl0ck/netcap/internal/decoder/stream/utils"
	"github.com/dreadl0ck/netcap/internal/reassembly"
)

func TestConversationDirections(t *testing.T) {
	out := t.TempDir()
	s := &Server{outDir: out}
	const forward = "srcIP=192.168.0.54&srcPort=49412&dstIP=8.20.213.71&dstPort=80"
	const reverse = "dstIP=192.168.0.54&dstPort=49412&srcIP=8.20.213.71&srcPort=80"
	// httptest.pcap: 460-byte GET, 15 full segments and a final 787 bytes.
	raw := make([]byte, 22247)
	copy(raw, "GET /static/")
	copy(raw[460:], "HTTP/1.1 200 OK")
	dir := filepath.Join(out, "tcp", "http")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "192.168.0.54-49412--8.20.213.71-80.bin"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	check := func(query string, start int, want ...conversationRun) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleConnectionConversation(w, httptest.NewRequest("GET", "/?protocol=TCP&limit=16384&"+query, nil))
		var page ConversationDataResponse
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		data, err := base64.StdEncoding.DecodeString(page.ConversationData)
		if err != nil || !bytes.Equal(data, raw[start:min(start+16384, len(raw))]) || page.ChunkSize != len(data) || !slices.Equal(page.Directions, want) {
			t.Fatalf("%s: %d bytes, directions %v, error %s", query, len(data), page.Directions, page.ErrorMessage)
		}
	}
	check(forward, 0)
	fragments := core.DataFragments{&core.StreamData{RawData: raw[:460], Dir: reassembly.TCPDirClientToServer}}
	for segment := range slices.Chunk(raw[460:], 1400) {
		fragments = append(fragments, &core.StreamData{RawData: segment, Dir: reassembly.TCPDirServerToClient})
	}
	save := func() {
		if _, err := streamutils.SaveStreamEvidence(out, "TCP", fragments, "192.168.0.54:49412->8.20.213.71:80", time.Unix(1, 0), ""); err != nil {
			t.Fatal(err)
		}
	}
	save()
	check(forward, 0, conversationRun{"client", 460}, conversationRun{"server", 15924})
	check(forward+"&offset=16384", 16384, conversationRun{"server", 5863})
	check(reverse, 0, conversationRun{"server", 460}, conversationRun{"client", 15924})
	save()
	check(forward, 0)
}
