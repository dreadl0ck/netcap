package software

import (
	"fmt"
	"slices"
	"testing"

	"github.com/dreadl0ck/netcap/internal/aggregate"
	"github.com/dreadl0ck/netcap/internal/decoder"
	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/db"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/vulnerability"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/vulndb"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type softwareCapture struct {
	netio.AuditRecordWriter
	records []*types.Software
}

func (w *softwareCapture) Write(msg proto.Message) error {
	w.records = append(w.records, proto.Clone(msg).(*types.Software))
	return nil
}

type observation struct {
	write func(*types.Software)
	s     *types.Software
}

func identityObservations() []observation {
	base := func(ts int64, source, os string, flows ...string) *types.Software {
		return &types.Software{Timestamp: ts, Product: "Edge", Vendor: "Microsoft", Version: "18", ObservedHost: "10.0.0.2", ObservationRole: "client", SourceName: "HTTP User Agent", SourceData: source, OS: os, Flows: flows, CommunityIDs: []string{"cid-" + flows[0]}}
	}
	http := func(s *types.Software) {
		WriteHTTPSoftware([]*AtomicSoftware{{Software: s}}, s.Flows[0], s.CommunityIDs[0])
	}
	plain := func(s *types.Software) { WriteSoftware([]*AtomicSoftware{{Software: s}}, nil) }
	passive := func(s *types.Software) { StorePassiveSoftware([]*types.Software{s}) }
	return []observation{
		{http, base(30, "ua-c", "Windows 10", "flow-c")},
		{http, base(10, "ua-b", "Windows 10", "flow-b")},
		{plain, base(10, "ua-a", "Windows 8", "flow-a")}, // ties with ua-b; content decides
		{plain, base(50, "ua-d", "Windows 10", "flow-d", "flow-e")},
		{passive, base(20, "ua-e", "Windows 7", "flow-f")},
	}
}

func permutations(n int) [][]int {
	if n == 1 {
		return [][]int{{0}}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for i := 0; i <= len(p); i++ {
			out = append(out, slices.Insert(slices.Clone(p), i, n-1))
		}
	}
	return out
}

// Stream workers report observations of one identity in arbitrary order. The
// Software record and its Vulnerability records must not depend on that order.
func TestSoftwareRecordIndependentOfObservationOrder(t *testing.T) {
	softwareStorageConfig(t)
	oldWriter, oldCount := vulnerability.Decoder.Writer, vulnerability.Decoder.NumRecordsWritten
	t.Cleanup(func() {
		vulnerability.Decoder.Writer, vulnerability.Decoder.NumRecordsWritten = oldWriter, oldCount
		vulnerability.ResetVulnStore()
	})
	run := func(order []int, limit int64) (*types.Software, []*types.Vulnerability) {
		t.Helper()
		Store.Items = map[string]*AtomicSoftware{}
		decoderconfig.Instance.AggregateStore = nil
		if limit >= 0 {
			state, err := aggregate.Open(t.TempDir(), limit, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			decoderconfig.Instance.AggregateStore = state
		}
		db.VulnerabilitiesIndex = snapshotIndex{}
		vulnerability.ResetVulnStore()
		var vulns []*types.Vulnerability
		vulnerability.Decoder.Writer = snapshotWriter{write: func(v *types.Vulnerability) { vulns = append(vulns, proto.Clone(v).(*types.Vulnerability)) }}
		obs := identityObservations()
		for _, i := range order {
			obs[i].write(obs[i].s)
		}
		if len(vulns) != 0 {
			t.Fatal("a CVE lookup ran before the record was final")
		}
		w := &softwareCapture{}
		if err := Decoder.DeInit(&decoder.AbstractDecoder{Writer: w}); err != nil {
			t.Fatal(err)
		}
		if len(w.records) != 1 {
			t.Fatalf("%d Software records", len(w.records))
		}
		return w.records[0], vulns
	}
	want, wantVulns := run([]int{0, 1, 2, 3, 4}, -1)
	if want.Timestamp != 10 || want.SourceData != "ua-a" || want.OS != "Windows 8" {
		t.Fatalf("representative is not the earliest observation: %+v", want)
	}
	if !slices.Equal(want.Flows, []string{"flow-a", "flow-b", "flow-c", "flow-d", "flow-e", "flow-f"}) || want.InstanceCount != 6 || !want.HasKnownVulnerabilities {
		t.Fatalf("flows %v count %d known %v", want.Flows, want.InstanceCount, want.HasKnownVulnerabilities)
	}
	if len(wantVulns) != 1 || wantVulns[0].Timestamp != 10 || !slices.Equal(wantVulns[0].Software.Flows, want.Flows) {
		t.Fatalf("vulnerability not derived from the final record: %+v", wantVulns)
	}
	for _, limit := range []int64{-1, 1, 2048, 1 << 20} {
		for _, order := range permutations(5) {
			got, vulns := run(order, limit)
			if !proto.Equal(got, want) {
				t.Fatalf("limit %d order %v:\ngot  %v\nwant %v", limit, order, got, want)
			}
			if len(vulns) != len(wantVulns) || !proto.Equal(vulns[0], wantVulns[0]) {
				t.Fatalf("limit %d order %v: vulnerability differs\ngot  %v\nwant %v", limit, order, vulns, wantVulns)
			}
		}
	}
}

// A passive observation alone never authorizes lookups; any active one does.
func TestSoftwareLookupNeedsAnActiveObservation(t *testing.T) {
	softwareStorageConfig(t)
	oldWriter := vulnerability.Decoder.Writer
	t.Cleanup(func() { vulnerability.Decoder.Writer = oldWriter; vulnerability.ResetVulnStore() })
	for _, active := range []bool{false, true} {
		for _, limit := range []int64{-1, 2048} {
			t.Run(fmt.Sprintf("active=%v/limit=%d", active, limit), func(t *testing.T) {
				Store.Items = map[string]*AtomicSoftware{}
				decoderconfig.Instance.AggregateStore = nil
				if limit >= 0 {
					state, err := aggregate.Open(t.TempDir(), limit, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer state.Close()
					decoderconfig.Instance.AggregateStore = state
				}
				db.VulnerabilitiesIndex = snapshotIndex{}
				vulnerability.ResetVulnStore()
				calls := 0
				vulnerability.Decoder.Writer = snapshotWriter{write: func(*types.Vulnerability) { calls++ }}
				s := func() *types.Software {
					return &types.Software{Timestamp: 1, Product: "OpenSSH", Version: "8.9", ObservedHost: "10.0.0.9", Flows: []string{"f"}}
				}
				StorePassiveSoftware([]*types.Software{s()})
				if active {
					WriteSoftware([]*AtomicSoftware{{Software: s()}}, nil)
				}
				if err := Decoder.DeInit(&decoder.AbstractDecoder{Writer: &softwareCapture{}}); err != nil {
					t.Fatal(err)
				}
				if (calls > 0) != active {
					t.Fatalf("lookups=%d, active=%v", calls, active)
				}
			})
		}
	}
}

type reenteringIndex struct{ called *bool }

func (r reenteringIndex) Vulnerabilities(_, _, _ string) ([]vulndb.Vulnerability, error) {
	*r.called = true
	state := decoderconfig.Instance.AggregateStore
	return nil, state.Do(func(tx *aggregate.Tx) error { return tx.Put("lookup/callback", []byte("observed")) })
}
func (reenteringIndex) Exploits(_, _, _ string) ([]vulndb.Exploit, error) { return nil, nil }
func (reenteringIndex) Close() error                                      { return nil }

// Lookups run at flush outside any store transaction, so an index backed by
// the aggregate store can use it.
func TestStoredSoftwareLookupCanReenterBackingStoreAtFlush(t *testing.T) {
	softwareStorageConfig(t)
	state, err := aggregate.Open(t.TempDir(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	decoderconfig.Instance.AggregateStore = state
	called := false
	db.VulnerabilitiesIndex = reenteringIndex{&called}
	WriteSoftware([]*AtomicSoftware{{Software: &types.Software{Product: "snapshot", Version: "1", ObservedHost: "10.0.0.2", Flows: []string{"first"}}}}, nil)
	if called {
		t.Fatal("lookup ran before flush")
	}
	if err := Decoder.DeInit(&decoder.AbstractDecoder{Writer: &softwareCapture{}}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("flush did not look up the record")
	}
}

// An HTTP response yields the header match and the service signature; the
// signature is stamped at flow start. The stronger detector must describe the
// record, and the record keeps the earliest time.
func TestObservationsPreferHigherConfidence(t *testing.T) {
	// Confidence is derived from the source at flush; observations carry none.
	header := &types.Software{Timestamp: 5, SourceName: "ServerName"}
	signature := &types.Software{Timestamp: 4, SourceName: "Service Signature: netcap.http.response.v1"}
	for _, pair := range [][2]*types.Software{{header, signature}, {signature, header}} {
		current := proto.Clone(pair[0]).(*types.Software)
		adoptObservation(current, pair[1])
		if current.SourceName != "ServerName" || current.Timestamp != 4 {
			t.Fatalf("kept %q at %d, want ServerName at 4", current.SourceName, current.Timestamp)
		}
	}
}
