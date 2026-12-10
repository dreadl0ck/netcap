package rules

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/dreadl0ck/netcap/types"
)

func TestShowcaseCheckInEvidence(t *testing.T) {
	group := exampleRules(t, "showcase_findings.yml")
	gate := group["Repeated PHP Form Check-In"]
	r, err := NewAuditReplay(&Config{Rules: []*Rule{gate}}, alertWriterFunc(func(*types.Alert) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		rec := &types.HTTP{Method: "POST", SrcIP: "10.0.0.2", DstIP: "93.184.216.34", Host: "example.org", URL: "/demo/forum.php", Timestamp: at(time.Duration(i) * time.Second)}
		if i >= 2 {
			rec.Parameters = map[string]string{"GUID": "fixture", "BUILD": "test", "INFO": "machine", "WIN": "os"}
		}
		want := 0
		if i == 6 {
			want = 1
		}
		if got, err := r.Evaluate(rec); got != want || err != nil {
			t.Fatalf("record %d: emitted %d, want %d: %v", i, got, want, err)
		}
	}
	link := &types.HTTP{Method: "GET", DstIP: "93.184.216.34", URL: "/viewdoc/file.php?document=fixture"}
	for _, val := range []struct {
		input string
		want  bool
	}{{"", false}, {"invalid!!!", false}, {base64.StdEncoding.EncodeToString([]byte("fixture@example.org")), true}} {
		link.Parameters = map[string]string{"document": val.input}
		if got := matches(t, group["Encoded Email In Document Link"], link); got != val.want {
			t.Errorf("document test: %t, want %t", got, val.want)
		}
	}
	link.UserAgent = "Indy Library"
	if matches(t, group["Indy HTTP Check-In With Host Identity"], link) {
		t.Fatal("an Indy request alone is not a high-severity check-in")
	}
	link.URL = "/checkin?mac=02-00-00-00-00-01"
	if !matches(t, group["Indy HTTP Check-In With Host Identity"], link) {
		t.Fatal("missed combined Indy and host identity evidence")
	}
}
