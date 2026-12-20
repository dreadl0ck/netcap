package webui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

func TestAlertJSONCarriesFlowAndResponse(t *testing.T) {
	alert := &types.Alert{Name: "Block SSH", RuleName: "Block SSH", SrcIP: "192.0.2.1", SrcPort: "1000", DstIP: "192.0.2.22", DstPort: "22", Protocol: "TCP", CommunityID: "1:abc",
		Response: &types.AlertResponse{Kind: "block", Target: "src", IP: "192.0.2.1", DurationSeconds: 600, Rule: "Block SSH"}}
	data, err := json.Marshal(alertResponse(alert))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"protocol":"TCP"`, `"communityId":"1:abc"`, `"srcPort":"1000"`, `"dstPort":"22"`, `"response":{"kind":"block","target":"src","ip":"192.0.2.1","durationSeconds":600,"rule":"Block SSH"}`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %s in %s", want, data)
		}
	}
	if data, _ := json.Marshal(alertResponse(&types.Alert{Name: "plain"})); strings.Contains(string(data), "response") || strings.Contains(string(data), "protocol") {
		t.Fatalf("empty flow fields serialized: %s", data)
	}
}
