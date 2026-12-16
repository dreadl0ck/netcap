package http

import (
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
	"github.com/dreadl0ck/netcap/internal/exchange"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

func TestExchangeIdentity(t *testing.T) {
	old, cfg, count := Decoder.Writer, config.Instance, Decoder.NumRecordsWritten
	t.Cleanup(func() { Decoder.Writer, config.Instance, Decoder.NumRecordsWritten = old, cfg, count })
	config.Instance = &config.Config{HTTPExchangeIDs: true, ExchangeRun: exchange.New("capture-http")}
	w := &httpEvidenceWriter{}
	Decoder.Writer = w
	c := &core.ConversationInfo{NetworkScope: "if:1", ParentObservationID: strings.Repeat("a", 64)}
	c.Data = core.DataFragments{
		wireFragment(0, []byte(strings.Repeat("GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n", 2)), 10),
		wireFragment(1, []byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"), 11),
	}
	(&httpReader{conversation: c}).Decode()
	if len(w.records) != 3 || w.records[0].ExchangeID != w.records[1].ExchangeID || w.records[1].ExchangeID == w.records[2].ExchangeID {
		t.Fatalf("interim and pipelined exchanges: %v", w.records)
	}
	f := newH2Fixture(t)
	f.headers(0, 1, true, requestFields("/")...)
	f.headers(0, 3, true, requestFields("/")...)
	f.headers(1, 3, true, ":status", "204")
	f.headers(1, 1, false, ":status", "103")
	f.headers(1, 1, true, ":status", "204")
	h2 := &core.ConversationInfo{NetworkScope: c.NetworkScope, ParentObservationID: c.ParentObservationID, Data: f.data}
	(&httpReader{conversation: h2}).Decode()
	if len(w.records) != 6 {
		t.Fatalf("expected three H2 records, got %d", len(w.records)-3)
	}
	ids := map[uint32]string{}
	for _, r := range w.records[3:] {
		if prev := ids[r.HTTP2StreamID]; prev != "" && prev != r.ExchangeID {
			t.Fatalf("stream %d split: %s vs %s", r.HTTP2StreamID, prev, r.ExchangeID)
		}
		ids[r.HTTP2StreamID] = r.ExchangeID
	}
	if ids[1] == "" || ids[3] == "" || ids[1] == ids[3] {
		t.Fatalf("multiplexed stream identities: %v", ids)
	}
	for i, r := range w.records {
		if r.ExchangeID == "" || r.RunID == "" || r.RunID != w.records[0].RunID || r.CommitSequence != w.records[0].CommitSequence+uint64(i) ||
			r.ParentObservationID != c.ParentObservationID || r.NetworkScope != c.NetworkScope || r.AvailableAtNS <= 0 || r.ForwardedFrom != "" {
			t.Fatalf("bad identity: %+v", r)
		}
		data, err := proto.Marshal(r)
		var decoded types.HTTP
		if err != nil || proto.Unmarshal(data, &decoded) != nil || !proto.Equal(r, &decoded) {
			t.Fatalf("protobuf round trip: %v", err)
		}
		text, err := decoded.JSON()
		if err != nil || !strings.Contains(text, r.RunID) || !strings.Contains(text, "ExchangeID") {
			t.Fatalf("missing JSON identity: %v", err)
		}
	}
	other := newH2Fixture(t)
	other.headers(0, 1, true, requestFields("/")...)
	other.headers(1, 1, true, ":status", "204")
	parent := strings.Repeat("b", 64)
	second := &core.ConversationInfo{NetworkScope: c.NetworkScope, ParentObservationID: parent, Data: other.data}
	(&httpReader{conversation: second}).Decode()
	if len(w.records) != 7 {
		t.Fatalf("expected one exchange on the second connection, got %d", len(w.records)-6)
	}
	last := w.records[6]
	if last.HTTP2StreamID != 1 || last.ExchangeID == "" || last.RunID != w.records[0].RunID ||
		last.ParentObservationID != parent || last.CommitSequence != w.records[5].CommitSequence+1 {
		t.Fatal("wrong identity on reused HTTP/2 stream number")
	}
	for _, r := range w.records[:6] {
		if r.ExchangeID == last.ExchangeID {
			t.Fatal("exchange identity crossed connections")
		}
	}
}
