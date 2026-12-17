package mail

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
)

// Mythic beacon (TUC) rc=2: MIME parsing held doubled wire and decoded copies
// of large base64 attachments and exhausted the shared in-flight budget.
func TestMIMELargeAttachmentsFitInflightBudget(t *testing.T) {
	old := file.GetGlobalConfig()
	defer file.SetGlobalConfig(old)
	cfg := file.GetDefaultConfig()
	cfg.FileExtraction.SizeLimits.MaxInflightBytes = 20 << 20
	file.SetGlobalConfig(cfg)
	if err := file.StartAnalysis(t.TempDir(), "mime-inflight"); err != nil {
		t.Fatal(err)
	}
	defer file.FinishAnalysis()
	var b strings.Builder
	b.WriteString("From: a@example.test\r\nTo: b@example.test\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n")
	payloads := [][]byte{bytes.Repeat([]byte{1, 2, 3}, 1_100_000), bytes.Repeat([]byte{4, 5, 6}, 1_100_000)}
	for i, p := range payloads {
		enc := base64.StdEncoding.EncodeToString(p)
		b.WriteString("--outer\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a" + string(rune('0'+i)) + ".bin\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	b.WriteString("--outer--\r\n")
	_, _, attachments, release, err := parseMIMEMessage([]byte(b.String()))
	defer release()
	if err != nil {
		t.Fatal(err)
	}
	if len(attachments) != 2 {
		t.Fatalf("attachments %d", len(attachments))
	}
	for i, a := range attachments {
		if !bytes.Equal(a.data, payloads[i]) {
			t.Fatalf("attachment %d changed", i)
		}
	}
}
