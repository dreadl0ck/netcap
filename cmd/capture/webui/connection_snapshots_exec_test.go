//go:build !appstore

package webui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRecordConnectionSnapshotsRunsTheHelper(t *testing.T) {
	t.Setenv("NETCAP_TEST_MCP_HELPER", "1")
	dir := t.TempDir()
	rc := modelInputs
	s := NewServer("127.0.0.1:0", dir, nil, "", false, false, false, nil, &rc, true)
	input, out := filepath.Join(dir, "in.pcap"), filepath.Join(dir, "out")
	s.fileBPFFilters[input] = "udp"
	if err := s.RecordConnectionSnapshots(t.Context(), input, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "helper-invocation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Args []string }
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		input, out, "-bpf=udp", "-include=Connection", "-connection-snapshot-interval=2s", "-connection-v09-context=true", "-dns-resolution-context=true",
	} {
		if !slices.Contains(got.Args, want) {
			t.Errorf("missing %s in %v", want, got.Args)
		}
	}
	if s.captureProcesses[captureSnapshots] != nil {
		t.Error("the lane stays taken")
	}
}
