package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

var modelInputs = RuntimeConfig{ConnectionSnapshotInterval: 2 * time.Second, ConnectionV09Context: true}

// Charts, graphs and rules add up the records of a file analysis.
func TestFileAnalysisKeepsOneRecordPerConnection(t *testing.T) {
	args := (&jobSettings{Runtime: modelInputs}).helperArgs()
	if slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "-connection-") }) {
		t.Fatalf("model inputs requested for the analysis: %v", args)
	}
}

func TestLiveModelInputsNeedTheConnectionDecoder(t *testing.T) {
	for _, v := range []struct {
		rc               RuntimeConfig
		include, exclude string
		want             bool
	}{
		{RuntimeConfig{}, "", "", false},
		{modelInputs, "", "", true},
		{modelInputs, "DNS, Connection", "HTTP", true},
		{modelInputs, "DNS,HTTP", "", false},
		{modelInputs, "", "HTTP,Connection", false},
	} {
		args := (&jobSettings{Runtime: v.rc, IncludeDecoders: v.include, ExcludeDecoders: v.exclude}).liveConnectionArgs()
		if got := slices.Contains(args, "-connection-snapshot-interval=2s") && slices.Contains(args, "-connection-v09-context=true"); got != v.want || !v.want && len(args) > 0 {
			t.Errorf("include %q exclude %q: %v", v.include, v.exclude, args)
		}
	}
}

func TestLiveCaptureKeepsScheduledBoundaries(t *testing.T) {
	interfaces, err := liveInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Skip("no interface discovery available")
	}
	nic := interfaces[0].Name
	t.Setenv("NC_LIVE_INTERFACES", nic)
	for _, rc := range []RuntimeConfig{{}, modelInputs} {
		s := NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, &rc, false)
		var args []string
		s.liveRunner = func(_ context.Context, a []string, _ string) (func() error, error) {
			args = a
			return nil, errors.New("not started")
		}
		body := fmt.Sprintf(`{"interface":%q,"durationSeconds":30,"retentionMB":2}`, nic)
		s.handleOwnedLiveCapture(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/live-capture", strings.NewReader(body)))
		scheduled := rc.ConnectionSnapshotInterval > 0
		if len(args) == 0 || slices.Contains(args, "-connection-snapshot-strict=true") != scheduled || slices.Contains(args, "-connection-snapshot-interval=2s") != scheduled || slices.Contains(args, "-dns-resolution-context=true") != scheduled {
			t.Errorf("scheduled %v: %v", scheduled, args)
		}
	}
}

func TestRecordConnectionSnapshotsNeedsASchedule(t *testing.T) {
	s := NewServer("127.0.0.1:0", t.TempDir(), nil, "", false, false, false, nil, &RuntimeConfig{}, false)
	if err := s.RecordConnectionSnapshots(t.Context(), "in.pcap", t.TempDir()); err == nil {
		t.Fatal("recorded snapshots without an interval")
	}
}
