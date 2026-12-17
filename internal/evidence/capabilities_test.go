package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCaptureCapabilities(t *testing.T) {
	got := map[string]ProducerCapability{}
	for _, c := range CaptureCapabilities(CaptureConfig{ConnectionSnapshotNS: int64(2 * time.Second), HTTPExchangeIDs: true}) {
		got[c.Name] = c
	}
	if c := got["connection-snapshot-interval"]; !c.Enabled || c.Value != "2s" {
		t.Fatal(c)
	}
	for name, want := range map[string]bool{"connection-snapshot-initial": true, "connection-chronology": true, "http-transaction-links": true, "protocol-evidence": false, "connection-snapshot-packets": false} {
		if c, ok := got[name]; !ok || c.Enabled != want || !want && c.Value != "" {
			t.Fatalf("%s: %v", name, c)
		}
	}
	legacy := CaptureCapabilities(CaptureConfig{})
	for _, c := range legacy {
		if c.Enabled != (c.Name == "connection-observation-quality") {
			t.Fatalf("legacy run: %v", c)
		}
	}
	data, err := json.Marshal(CaptureManifest{Capabilities: legacy})
	if err != nil || !strings.Contains(string(data), `"capabilities":[{"name":"connection-snapshot-interval","enabled":false}`) {
		t.Fatal(string(data), err)
	}
}
